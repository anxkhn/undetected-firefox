"""Third-party detection suites.

The self-audit in ``audit.py`` tests what this project knows to look for, which
makes it necessarily incomplete and mildly self-serving.  This module drives
public, independently maintained detectors and reports their verdicts verbatim,
so the claims can be checked against something nobody here wrote.

Each probe is run against both a stock Firefox driven by a stock geckodriver and
the patched build, because several of these suites are Chromium oriented and
report failures that any Firefox produces.  ``bot.incolumitas.com`` computes
``webDriverAdvanced`` as ``!window.chrome ? 'FAIL' : 'OK'``, for example, so
every Firefox on earth fails it.  Only the delta between the two runs says
anything about automation.
"""

import json
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

_SANNYSOFT = """
const out = {};
for (const row of document.querySelectorAll('table tr')) {
  const cells = [...row.children].map(c => (c.innerText || '').trim());
  if (cells.length < 2 || !cells[0]) continue;
  const name = cells[0].replace(/\\s+/g, ' ');
  const value = cells[1].replace(/\\s+/g, ' ');
  if (/\\((passed|failed)\\)|^(passed|failed)$/i.test(value)) {
    out[name] = /failed/i.test(value) ? 'FAIL' : 'OK';
  }
}
return out;
"""

_INCOLUMITAS = """
const read = (sel) => {
  const el = document.querySelector(sel);
  if (!el || !el.innerText.trim()) return null;
  try { return JSON.parse(el.innerText); } catch (e) { return null; }
};
const out = {};
const flatten = (prefix, obj) => {
  for (const [k, v] of Object.entries(obj || {})) {
    if (v && typeof v === 'object') flatten(prefix + k + '.', v);
    else out[prefix + k] = String(v);
  }
};
flatten('new.', read('#new-tests'));
flatten('', read('#detection-tests'));
return out;
"""

_CREEPJS = """
const text = document.body.innerText;
const out = {};
for (const m of text.matchAll(/(\\d+)%\\s+(like headless|headless|stealth)\\s*:/g)) {
  out['creepjs.' + m[2].replace(/\\s+/g, '_')] = m[1] + '%';
}
const trust = /(\\d+(?:\\.\\d+)?)%\\s*\\n?\\s*trust score/i.exec(text);
if (trust) out['creepjs.trust_score'] = trust[1] + '%';
return out;
"""

_BROWSERSCAN = """
const text = document.body.innerText.replace(/\\s+/g, ' ');
const out = {};
const m = /(Normal|Abnormal|Robot|Human)[^a-zA-Z]{0,4}(Behavior|Browser|Detection)?/i.exec(text);
if (m) out['browserscan.verdict'] = m[0].trim();
for (const kw of ['WebDriver', 'CDP', 'UserAgent', 'Navigator']) {
  const re = new RegExp(kw + '\\\\s*(Normal|Abnormal|Detected|Not detected)', 'i');
  const hit = re.exec(text);
  if (hit) out['browserscan.' + kw.toLowerCase()] = hit[1];
}
return out;
"""


@dataclass(frozen=True)
class Probe:
    id: str
    url: str
    settle: float
    extract: str
    #: Verdicts that any Firefox produces, regardless of automation, with the
    #: reason.  Reported but never counted against the build.
    firefox_expected: dict[str, str] = field(default_factory=dict)


PROBES: tuple[Probe, ...] = (
    Probe(
        id="sannysoft",
        url="https://bot.sannysoft.com/",
        settle=7,
        extract=_SANNYSOFT,
        firefox_expected={
            "Chrome (New)": "window.chrome does not exist in Firefox",
        },
    ),
    Probe(
        id="incolumitas",
        url="https://bot.incolumitas.com/",
        settle=50,
        extract=_INCOLUMITAS,
        firefox_expected={
            "intoli.webDriverAdvanced": (
                "computed as !window.chrome ? 'FAIL' : 'OK', so every Firefox fails it"
            ),
        },
    ),
    Probe(
        id="creepjs",
        url="https://abrahamjuliot.github.io/creepjs/",
        settle=28,
        extract=_CREEPJS,
    ),
    Probe(
        id="browserscan",
        url="https://www.browserscan.net/bot-detection",
        settle=18,
        extract=_BROWSERSCAN,
    ),
)


@dataclass
class ProbeResult:
    probe: str
    url: str
    verdicts: dict[str, str] = field(default_factory=dict)
    error: str = ""

    @property
    def failures(self) -> dict[str, str]:
        return {k: v for k, v in self.verdicts.items() if v.upper() == "FAIL"}


def run_probes(
    driver,
    probes: tuple[Probe, ...] = PROBES,
    *,
    only: tuple[str, ...] | None = None,
    log: Callable[[str], None] | None = None,
) -> list[ProbeResult]:
    log = log or (lambda _: None)
    results: list[ProbeResult] = []
    for probe in probes:
        if only and probe.id not in only:
            continue
        result = ProbeResult(probe.id, probe.url)
        try:
            driver.set_page_load_timeout(120)
            driver.set_script_timeout(60)
            log(f"  {probe.id}: loading {probe.url}")
            driver.get(probe.url)
            # Several of these suites collect focus-gated data. fp-scanner, for
            # one, awaits navigator.mediaDevices.enumerateDevices(), which never
            # settles in a background window, and then publishes no results at
            # all. Claim focus before letting the page run.
            ensure = getattr(driver, "ensure_focus", None)
            if callable(ensure):
                ensure()
            time.sleep(probe.settle)
            raw = driver.execute_script(probe.extract)
            result.verdicts = {str(k): str(v) for k, v in (raw or {}).items()}
            if not result.verdicts:
                result.error = "no verdicts extracted (site layout changed or blocked)"
        except Exception as exc:  # noqa: BLE001 - third-party sites fail in many ways
            result.error = f"{type(exc).__name__}: {str(exc).splitlines()[0][:160]}"
        log(f"  {probe.id}: {len(result.verdicts)} verdicts, {len(result.failures)} FAIL")
        results.append(result)
    return results


def render(
    baseline: list[ProbeResult] | None, patched: list[ProbeResult], *, colour: bool = True
) -> str:
    red, green, grey, reset = (
        ("\033[31m", "\033[32m", "\033[90m", "\033[0m") if colour else ("", "", "", "")
    )
    expected = {p.id: p.firefox_expected for p in PROBES}
    base_by_id = {r.probe: r for r in (baseline or [])}
    lines: list[str] = []
    for result in patched:
        lines.append("")
        lines.append(f"### {result.probe}  {result.url}")
        if result.error:
            lines.append(f"    {grey}unavailable: {result.error}{reset}")
            continue
        base = base_by_id.get(result.probe)
        for name in sorted(result.verdicts):
            value = result.verdicts[name]
            before = base.verdicts.get(name) if base else None
            note = expected.get(result.probe, {}).get(name)
            if value.upper() == "FAIL" and note:
                mark = f"{grey}FAIL (expected for Firefox){reset}"
                detail = f"  {grey}{note}{reset}"
            elif value.upper() == "FAIL":
                mark = f"{red}FAIL{reset}"
                detail = ""
            else:
                mark = f"{green}{value}{reset}"
                detail = ""
            transition = ""
            if before is not None and before != value:
                colouring = green if value.upper() != "FAIL" else red
                transition = f"   {colouring}[{before} -> {value}]{reset}"
            lines.append(f"    {name:<44} {mark}{transition}{detail}")
    return "\n".join(lines)


def to_dict(baseline: list[ProbeResult] | None, patched: list[ProbeResult]) -> dict[str, Any]:
    return {
        "baseline": [r.__dict__ for r in (baseline or [])],
        "patched": [r.__dict__ for r in patched],
        "firefox_expected": {p.id: p.firefox_expected for p in PROBES},
    }


def run_baseline_probes(
    probes: tuple[Probe, ...] = PROBES,
    *,
    only: tuple[str, ...] | None = None,
    geckodriver: str | None = None,
    log: Callable[[str], None] | None = None,
) -> list[ProbeResult]:
    """Same probes, against an unmodified Firefox and geckodriver."""
    from selenium import webdriver
    from selenium.webdriver.firefox.options import Options
    from selenium.webdriver.firefox.service import Service

    from .install import find_firefox, find_geckodriver

    options = Options()
    options.binary_location = str(find_firefox().binary)
    service = Service(executable_path=geckodriver or find_geckodriver())
    driver = webdriver.Firefox(options=options, service=service)
    try:
        return run_probes(driver, probes, only=only, log=log)
    finally:
        driver.quit()


def dumps(baseline: list[ProbeResult] | None, patched: list[ProbeResult]) -> str:
    return json.dumps(to_dict(baseline, patched), indent=2)
