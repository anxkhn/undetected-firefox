"""Detection self-audit.

Two design decisions matter here.

**The audit is adversarial towards this library.**  Several checks exist purely
to catch us over-reaching. ``tamper.native_tostring`` fails if any spoofing
left a non-native ``toString`` behind, and ``webdriver.location`` fails if the
flag was patched from JavaScript instead of from the binary.  A tool that grades
itself only on the things it fixes is useless.

**The audit is differential, not absolute.**  Many properties that look damning
in isolation are simply how Firefox behaves on the host.  On an Apple silicon
Mac, for instance, a *stock* Firefox reports
``UNMASKED_RENDERER_WEBGL = "Apple M1, or similar"`` and
``MAX_TEXTURE_SIZE = 8192``, because Firefox buckets renderer strings itself.
Treating that as an anti-detect artefact, as a widely circulated claim does,
produces a confident false positive.  ``ufx compare`` therefore runs the same
checks against an unmodified Firefox driven by an unmodified geckodriver, and
reports the delta.  Only the delta is attributable to automation.
"""

import json
from dataclasses import dataclass, field
from importlib import resources
from typing import Any

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "info": 3}
CATEGORY_ORDER = {"automation": 0, "consistency": 1, "environment": 2}
WEIGHTS = {"critical": 8.0, "high": 3.0, "medium": 1.0, "info": 0.0}
#: Only these categories count towards the score. "environment" describes the
#: host, not the automation, and cannot be fixed by patching a browser.
SCORED_CATEGORIES = ("automation", "consistency")

_COLOURS = {"pass": "\033[32m", "fail": "\033[31m", "warn": "\033[33m", "info": "\033[90m"}
_RESET = "\033[0m"
_GLYPHS = {"pass": "OK  ", "fail": "FAIL", "warn": "WARN", "info": "--  "}


@dataclass
class Check:
    id: str
    category: str
    severity: str
    status: str
    detail: str
    expected: str

    @property
    def failed(self) -> bool:
        return self.status == "fail"

    @property
    def scored(self) -> bool:
        return self.category in SCORED_CATEGORIES


@dataclass
class AuditResult:
    href: str
    user_agent: str
    checks: list[Check] = field(default_factory=list)
    label: str = "patched"

    def by_id(self) -> dict[str, Check]:
        return {c.id: c for c in self.checks}

    @property
    def failures(self) -> list[Check]:
        return [c for c in self.checks if c.failed]

    @property
    def critical_failures(self) -> list[Check]:
        return [c for c in self.failures if c.severity == "critical" and c.scored]

    @property
    def score(self) -> float:
        """1.0 means nothing attributable to automation leaked."""
        scored = [c for c in self.checks if c.scored]
        total = sum(WEIGHTS[c.severity] for c in scored)
        lost = sum(WEIGHTS[c.severity] for c in scored if c.failed)
        return 1.0 if total == 0 else round(1.0 - lost / total, 4)

    def to_dict(self) -> dict[str, Any]:
        return {
            "label": self.label,
            "href": self.href,
            "userAgent": self.user_agent,
            "score": self.score,
            "checks": [c.__dict__ for c in self.checks],
        }

    def render(self, *, colour: bool = True, show_passes: bool = True) -> str:
        def paint(text: str, status: str) -> str:
            return f"{_COLOURS.get(status, '')}{text}{_RESET}" if colour else text

        lines = [f"page      {self.href}", f"userAgent {self.user_agent}", ""]
        rows = sorted(
            self.checks,
            key=lambda c: (
                CATEGORY_ORDER.get(c.category, 9),
                SEVERITY_ORDER[c.severity],
                c.status != "fail",
                c.id,
            ),
        )
        current = None
        for check in rows:
            if not show_passes and check.status in ("pass", "info"):
                continue
            if check.category != current:
                current = check.category
                lines.append(f"-- {current} " + "-" * (60 - len(current)))
            lines.append(
                f"{paint(_GLYPHS.get(check.status, '?'), check.status)} "
                f"[{check.severity:<8}] {check.id:<30} {check.detail}"
            )
        scored = [c for c in self.checks if c.scored]
        lines += [
            "",
            f"score {self.score:.3f}   "
            f"{len([c for c in scored if c.failed])} failing / {len(scored)} scored checks   "
            f"{len(self.critical_failures)} critical   "
            f"({len(self.checks) - len(scored)} environment checks reported, not scored)",
        ]
        return "\n".join(lines)


@dataclass
class Comparison:
    baseline: AuditResult
    patched: AuditResult

    @property
    def fixed(self) -> list[tuple[Check, Check]]:
        base = self.baseline.by_id()
        return [
            (base[c.id], c)
            for c in self.patched.checks
            if c.id in base and base[c.id].failed and not c.failed
        ]

    @property
    def regressed(self) -> list[tuple[Check, Check]]:
        base = self.baseline.by_id()
        return [
            (base[c.id], c)
            for c in self.patched.checks
            if c.id in base and not base[c.id].failed and c.failed
        ]

    @property
    def still_failing(self) -> list[Check]:
        base = self.baseline.by_id()
        return [c for c in self.patched.checks if c.failed and c.id in base and base[c.id].failed]

    def render(self, *, colour: bool = True) -> str:
        def paint(text: str, status: str) -> str:
            return f"{_COLOURS.get(status, '')}{text}{_RESET}" if colour else text

        lines = [
            "differential audit: stock Firefox + stock geckodriver  vs  patched build",
            "",
            f"  baseline score  {self.baseline.score:.3f}",
            f"  patched  score  {self.patched.score:.3f}",
            "",
        ]
        lines.append(f"fixed by the patched build ({len(self.fixed)}):")
        for before, after in sorted(self.fixed, key=lambda p: SEVERITY_ORDER[p[1].severity]):
            lines.append(f"  {paint('FIXED', 'pass')} [{after.severity:<8}] {after.id}")
            lines.append(f"          was: {before.detail}")
            lines.append(f"          now: {after.detail}")
        if not self.fixed:
            lines.append("  (none)")

        lines += ["", f"regressions introduced by the patched build ({len(self.regressed)}):"]
        for before, after in self.regressed:
            lines.append(f"  {paint('REGRESSED', 'fail')} [{after.severity:<8}] {after.id}")
            lines.append(f"          was: {before.detail}")
            lines.append(f"          now: {after.detail}")
        if not self.regressed:
            lines.append("  (none)")

        remaining = [c for c in self.still_failing if c.scored]
        lines += ["", f"unchanged failures, inherent to the host or to Firefox ({len(remaining)}):"]
        for check in remaining:
            lines.append(
                f"  {paint('SAME', 'warn')} [{check.severity:<8}] {check.id}: {check.detail}"
            )
        if not remaining:
            lines.append("  (none)")
        return "\n".join(lines)

    def to_dict(self) -> dict[str, Any]:
        return {
            "baseline": self.baseline.to_dict(),
            "patched": self.patched.to_dict(),
            "fixed": [a.id for _, a in self.fixed],
            "regressed": [a.id for _, a in self.regressed],
            "unchanged_failures": [c.id for c in self.still_failing],
        }


def _script() -> str:
    return resources.files(__package__).joinpath("assets", "audit.js").read_text(encoding="utf-8")


def run_page_audit(driver, *, deep: bool = True, label: str = "patched") -> AuditResult:
    """Execute the audit against whatever page the driver is currently on."""
    # Several probes are focus dependent, so make sure the window is actually
    # focused before measuring, otherwise the audit reports the state of the
    # audit rather than the state of the browser.
    ensure = getattr(driver, "ensure_focus", None)
    if callable(ensure):
        ensure()
    driver.set_script_timeout(90)
    raw = driver.execute_async_script(_script())
    if isinstance(raw, str):
        raw = json.loads(raw)
    checks = [Check(**c) for c in raw["results"]]
    if deep:
        checks.extend(_deep_checks(driver))
    return AuditResult(raw["href"], raw["userAgent"], checks, label=label)


def _deep_checks(driver) -> list[Check]:
    """Checks that need a driver round-trip rather than pure page script."""
    out: list[Check] = []

    # Provoke the Selenium atom path on purpose. With the shield in place the
    # page-side trap installed by the audit script must still read zero.
    try:
        element = driver.find_element("css selector", "body")
        _ = element.text
        _ = element.is_displayed()
        hits = driver.execute_script("return window.__ufxAtomTrapHits || 0;")
        out.append(
            Check(
                "atom.trap_after_driver_use",
                "automation",
                "critical",
                "pass" if not hits else "fail",
                f"{hits} atom writes observed after the driver read element text and visibility",
                "0",
            )
        )
    except Exception as exc:  # pragma: no cover - environment dependent
        out.append(
            Check(
                "atom.trap_after_driver_use",
                "automation",
                "critical",
                "warn",
                f"probe failed: {exc}",
                "0",
            )
        )

    # Media device enumeration is focus gated: Firefox latches the focus state
    # when the promise is created and never re-checks it, so a call made while
    # the window is in the background never settles.  That state is internally
    # coherent, since document.hasFocus() is false at the same time, but a
    # fingerprinting script that awaits the promise never finishes, and a
    # fingerprint that never arrives is itself a signal.  Re-activate the window
    # from outside the page before measuring, which cannot be done from within
    # the single long-running audit script.
    try:
        focused = bool(getattr(driver, "ensure_focus", lambda: False)())
        result = driver.execute_async_script("""
            const done = arguments[arguments.length - 1];
            const started = performance.now();
            const timer = setTimeout(
              () => done({state: 'pending', focus: document.hasFocus()}), 8000);
            navigator.mediaDevices.enumerateDevices().then(list => {
              clearTimeout(timer);
              done({state: 'settled', count: list.length,
                    ms: Math.round(performance.now() - started)});
            }).catch(err => {
              clearTimeout(timer);
              done({state: 'rejected', error: String(err)});
            });
            """)
        if result.get("state") == "settled" and result.get("count", 0) > 0:
            status, detail = "pass", f"{result['count']} devices enumerated in {result['ms']}ms"
        elif result.get("state") == "pending":
            status = "fail"
            detail = (
                f"enumerateDevices() still pending after 8s "
                f"(document.hasFocus()=={str(result.get('focus')).lower()}, "
                f"window activation {'succeeded' if focused else 'failed'}); "
                "a fingerprint script awaiting this never completes"
            )
        else:
            status, detail = "fail", f"enumerateDevices() {result.get('state')}"
        out.append(Check("env.media_devices", "environment", "info", status, detail, "settles"))
    except Exception as exc:  # pragma: no cover
        out.append(
            Check("env.media_devices", "environment", "info", "warn", str(exc)[:120], "settles")
        )

    # An injected script's Error.stack must not name Marionette's default
    # "dummy file" pseudo-source.
    try:
        stack = driver.execute_script("try { null.x } catch (e) { return e.stack }") or ""
        first = stack.strip().splitlines()[0] if stack.strip() else "(no stack)"
        out.append(
            Check(
                "marionette.script_filename",
                "automation",
                "high",
                "pass" if "dummy file" not in stack else "fail",
                first,
                "no 'dummy file' frame",
            )
        )
    except Exception as exc:  # pragma: no cover
        out.append(Check("marionette.script_filename", "automation", "high", "warn", str(exc), "-"))

    return out


def run_baseline_audit(url: str, *, geckodriver: str | None = None) -> AuditResult:
    """Run the same audit under an unmodified Firefox and geckodriver."""
    from selenium import webdriver
    from selenium.webdriver.firefox.options import Options
    from selenium.webdriver.firefox.service import Service

    from .install import find_firefox, find_geckodriver

    options = Options()
    options.binary_location = str(find_firefox().binary)
    service = Service(executable_path=geckodriver or find_geckodriver())
    driver = webdriver.Firefox(options=options, service=service)
    try:
        driver.get(url)
        return run_page_audit(driver, deep=True, label="stock")
    finally:
        driver.quit()
