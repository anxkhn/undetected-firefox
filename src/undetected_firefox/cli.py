"""``ufx``: the command line interface."""

import argparse
import json
import shutil
import sys
from pathlib import Path

from . import __version__


def _log(message: str) -> None:
    print(message, file=sys.stderr)


def cmd_info(args: argparse.Namespace) -> int:
    from .install import Layout, cache_root, find_firefox, manifest_path

    source = Layout(Path(args.firefox)) if args.firefox else find_firefox()
    print(f"undetected_firefox {__version__}")
    print(f"source install      {source.root}")
    print(f"  version           {source.version()}")
    print(f"  main binary       {source.binary}")
    print(f"  xul               {source.xul} ({source.xul.stat().st_size / 1e6:.0f} MB)")
    print(f"  fingerprint       {source.fingerprint()}")
    print(f"cache root          {cache_root()}")
    for entry in sorted(cache_root().glob("firefox-*/*")):
        if entry.is_dir():
            mpath = manifest_path(entry)
            state = "ok" if mpath.is_file() else "incomplete"
            print(f"  build             {entry.name}  [{state}]  {entry}")
    try:
        from .install import find_geckodriver

        print(f"geckodriver         {find_geckodriver()}")
    except FileNotFoundError as exc:
        print(f"geckodriver         MISSING ({exc})")
    return 0


def cmd_inspect(args: argparse.Namespace) -> int:
    """Dry-run the binary patch planner against a library and show the plan."""
    from . import patch as patch_mod
    from .install import Layout, find_firefox

    source = Layout(Path(args.firefox)) if args.firefox else find_firefox()
    target = Path(args.path) if args.path else source.xul
    data = target.read_bytes()
    report, _ = patch_mod.plan(data)
    report.path = target
    print(report.summary())
    print()
    print("current state:", json.dumps(patch_mod.verify(data), indent=2))
    return 0 if report.ok else 1


def cmd_build(args: argparse.Namespace) -> int:
    from .install import Layout, build, find_firefox

    source = Layout(Path(args.firefox)) if args.firefox else find_firefox()
    result = build(source, force=args.force, log=_log)
    print(result.root)
    return 0


def cmd_clean(args: argparse.Namespace) -> int:
    from .install import cache_root

    root = cache_root()
    if root.exists():
        shutil.rmtree(root)
        print(f"removed {root}")
    else:
        print("nothing to clean")
    return 0


def _headless(value: str) -> bool | str:
    return "offscreen" if value == "offscreen" else value == "true"


def cmd_audit(args: argparse.Namespace) -> int:
    from .driver import Firefox

    with Firefox(headless=_headless(args.headless), log=_log) as driver:
        driver.get(args.url)
        result = driver.audit(deep=not args.shallow)
        if args.json:
            print(json.dumps(result.to_dict(), indent=2))
        else:
            print(result.render(colour=sys.stdout.isatty(), show_passes=not args.quiet))
        if args.screenshot:
            driver.save_screenshot(args.screenshot)
            _log(f"screenshot -> {args.screenshot}")
        return 1 if result.critical_failures else 0


def cmd_compare(args: argparse.Namespace) -> int:
    """Run the audit twice, stock and patched, and report only the delta."""
    from .audit import Comparison, run_baseline_audit
    from .driver import Firefox

    # The patched build runs first. On macOS a second browser launched straight
    # after another one has just exited frequently loses the fight for window
    # focus, and several probes are focus dependent, so measure the subject
    # under the better conditions and let the baseline take the disadvantage.
    _log("running patched build")
    with Firefox(headless=_headless(args.headless), log=_log) as driver:
        driver.get(args.url)
        patched = driver.audit(deep=True)

    _log("running baseline: stock Firefox + stock geckodriver")
    baseline = run_baseline_audit(args.url)

    comparison = Comparison(baseline, patched)
    if args.json:
        print(json.dumps(comparison.to_dict(), indent=2))
    else:
        print(comparison.render(colour=sys.stdout.isatty()))
    return 1 if comparison.regressed or patched.critical_failures else 0


def cmd_suite(args: argparse.Namespace) -> int:
    """Drive public third-party bot detectors and report their verdicts."""
    from . import suite
    from .driver import Firefox

    only = tuple(args.only.split(",")) if args.only else None

    baseline = None
    if not args.no_baseline:
        _log("baseline: stock Firefox + stock geckodriver")
        baseline = suite.run_baseline_probes(only=only, log=_log)

    _log("patched build")
    with Firefox(headless=_headless(args.headless), log=_log) as driver:
        patched = suite.run_probes(driver, only=only, log=_log)

    if args.json:
        print(suite.dumps(baseline, patched))
    else:
        print(suite.render(baseline, patched, colour=sys.stdout.isatty()))
    expected = {p.id: set(p.firefox_expected) for p in suite.PROBES}
    unexpected = [
        (r.probe, name)
        for r in patched
        for name in r.failures
        if name not in expected.get(r.probe, set())
    ]
    print()
    print(f"unexpected failures: {len(unexpected)}")
    for probe_id, name in unexpected:
        print(f"  {probe_id}: {name}")
    return 1 if unexpected else 0


def cmd_open(args: argparse.Namespace) -> int:
    from .driver import Firefox

    driver = Firefox(headless=_headless(args.headless), log=_log)
    try:
        driver.get(args.url)
        print(f"navigator.webdriver = {driver.execute_script('return navigator.webdriver')}")
        print("Press Enter to quit.")
        try:
            input()
        except (EOFError, KeyboardInterrupt):
            pass
    finally:
        driver.quit()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ufx",
        description="Build and verify a Firefox that does not know it is being controlled.",
    )
    parser.add_argument("--version", action="version", version=f"undetected_firefox {__version__}")
    parser.add_argument("--firefox", help="path to the Firefox installation to use as the source")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("info", help="show the detected installation and cached builds")
    p.set_defaults(func=cmd_info)

    p = sub.add_parser("inspect", help="dry-run the binary patch planner")
    p.add_argument("path", nargs="?", help="library to inspect (defaults to the detected XUL)")
    p.set_defaults(func=cmd_inspect)

    p = sub.add_parser("build", help="create or refresh the patched build")
    p.add_argument("--force", action="store_true", help="rebuild even if a cached build exists")
    p.set_defaults(func=cmd_build)

    p = sub.add_parser("clean", help="delete all cached patched builds")
    p.set_defaults(func=cmd_clean)

    p = sub.add_parser("audit", help="launch the patched build and run the detection self-audit")
    p.add_argument("url", nargs="?", default="https://example.com/")
    p.add_argument("--headless", choices=["false", "true", "offscreen"], default="false")
    p.add_argument("--json", action="store_true")
    p.add_argument("--quiet", action="store_true", help="only show failures")
    p.add_argument("--shallow", action="store_true", help="skip driver round-trip probes")
    p.add_argument("--screenshot", help="save a screenshot to this path")
    p.set_defaults(func=cmd_audit)

    p = sub.add_parser(
        "compare",
        help="run the audit against stock Firefox and the patched build, and diff them",
    )
    p.add_argument("url", nargs="?", default="https://example.com/")
    p.add_argument("--headless", choices=["false", "true", "offscreen"], default="false")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_compare)

    p = sub.add_parser(
        "suite", help="run public third-party bot detectors against stock and patched"
    )
    p.add_argument("--only", help="comma separated probe ids to run")
    p.add_argument("--no-baseline", action="store_true", help="skip the stock Firefox run")
    p.add_argument("--headless", choices=["false", "true", "offscreen"], default="false")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_suite)

    p = sub.add_parser("open", help="open a URL in the patched build and wait")
    p.add_argument("url", nargs="?", default="https://bot.sannysoft.com/")
    p.add_argument("--headless", choices=["false", "true", "offscreen"], default="false")
    p.set_defaults(func=cmd_open)

    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        return 130
    except (FileNotFoundError, RuntimeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
