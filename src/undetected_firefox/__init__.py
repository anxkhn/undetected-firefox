"""undetected_firefox: a surgically patched, Marionette-driven Firefox.

from undetected_firefox import Firefox

with Firefox() as driver:
    driver.get("https://example.com")
    assert driver.execute_script("return navigator.webdriver") is False
"""

__version__ = "0.1.0"

__all__ = ["Firefox", "build", "audit_page", "__version__"]


def __getattr__(name: str):
    # Lazy so that `import undetected_firefox` does not pull in selenium.
    if name == "Firefox":
        from .driver import Firefox

        return Firefox
    if name == "build":
        from .install import build

        return build
    if name == "audit_page":
        from .audit import run_page_audit

        return run_page_audit
    raise AttributeError(name)
