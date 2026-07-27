"""The public API: a Selenium ``WebDriver`` that drives a patched Firefox.

Beyond the binary patch and the profile policy, this layer removes the last
in-page artefact of Marionette: the Selenium atoms.

``WebDriver:GetElementText`` and ``WebDriver:IsElementDisplayed`` execute
compiled Selenium fragments whose wrapper ends with an assignment onto the real
content window::

    Y[Z] = eb;   // window.se_exportedFunctionSymbol = <function>

``WebDriver:ElementClick`` reaches the same code, because
``interaction.clickElement`` checks displayedness first.  A page that installs a
setter for that name catches the driver the first instant it reads any element's
text.  (This is not theoretical: installing such a trap makes Marionette's own
atom fail with *"can't access property \"apply\",
this.se_exportedFunctionSymbol is undefined"*.)

The in-browser agent shields the write, and this layer additionally routes the
three affected operations away from the atoms altogether: text and visibility
are computed with ordinary injected script, and clicks are issued as W3C pointer
actions, which is both atom-free and closer to real input.
"""

import atexit
from typing import Any

from selenium.common.exceptions import WebDriverException
from selenium.webdriver.common.action_chains import ActionChains
from selenium.webdriver.common.options import ArgOptions
from selenium.webdriver.remote.webdriver import WebDriver as RemoteWebDriver
from selenium.webdriver.remote.webelement import WebElement

from .install import Build, find_geckodriver
from .install import build as build_firefox
from .launcher import FirefoxProcess, GeckodriverProcess, LaunchOptions, offscreen_rect

#: Visibility test lifted from the WebDriver "displayedness" definition, minus
#: the Selenium atom machinery.  Deliberately conservative: it errs towards
#: reporting visible, matching the atom's behaviour for ordinary content.
_IS_DISPLAYED = """
const el = arguments[0];
if (!el || !el.isConnected) return false;
const style = getComputedStyle(el);
if (style.visibility !== "visible" || style.display === "none") return false;
if (Number(style.opacity) === 0) return false;
if (el.hasAttribute("hidden")) return false;
for (let node = el; node; node = node.parentElement) {
  const s = getComputedStyle(node);
  if (s.display === "none" || s.visibility === "hidden") return false;
}
const rects = el.getClientRects();
if (!rects.length) {
  return el.tagName === "AREA" || !!el.getClientRects().length;
}
return Array.from(rects).some(r => r.width > 0 && r.height > 0);
"""

#: innerText, with the same normalisation the atom applies.
_VISIBLE_TEXT = """
const el = arguments[0];
const text = el.innerText !== undefined ? el.innerText : el.textContent;
return (text || "").replace(/[\\u00a0]/g, " ").replace(/[ \\t]*\\n[ \\t]*/g, "\\n")
                   .replace(/\\n{3,}/g, "\\n\\n").replace(/[ \\t]{2,}/g, " ").trim();
"""


class StealthElement(WebElement):
    """A ``WebElement`` whose text, visibility and click never touch an atom."""

    @property
    def text(self) -> str:
        return self.parent.execute_script(_VISIBLE_TEXT, self)

    def is_displayed(self) -> bool:
        return bool(self.parent.execute_script(_IS_DISPLAYED, self))

    def click(self) -> None:
        driver = self.parent
        if not driver.atom_free_click:
            return super().click()
        try:
            driver.execute_script(
                "arguments[0].scrollIntoView({block:'center',inline:'center'});", self
            )
            ActionChains(driver).move_to_element(self).pause(0.04).click().perform()
        except WebDriverException:
            super().click()


class Firefox(RemoteWebDriver):
    """Drop-in replacement for ``selenium.webdriver.Firefox``.

    >>> from undetected_firefox import Firefox
    >>> with Firefox() as driver:
    ...     driver.get("https://example.com")
    ...     print(driver.execute_script("return navigator.webdriver"))
    False
    """

    _web_element_cls = StealthElement

    def __init__(
        self,
        options: ArgOptions | None = None,
        *,
        headless: bool | str = False,
        profile_dir=None,
        keep_profile: bool = False,
        window_size: tuple[int, int] = (1280, 800),
        accept_insecure_certs: bool = False,
        extra_prefs: dict[str, Any] | None = None,
        extra_args: list[str] | None = None,
        focus_window: bool | None = None,
        geckodriver: str | None = None,
        firefox_build: Build | None = None,
        atom_free_click: bool = True,
        log=None,
    ):
        self.atom_free_click = atom_free_click
        self._firefox: FirefoxProcess | None = None
        self._geckodriver: GeckodriverProcess | None = None
        self._closed = False

        self.build = firefox_build or build_firefox(log=log)
        launch = LaunchOptions(
            headless=headless,
            profile_dir=profile_dir,
            keep_profile=keep_profile,
            window_size=window_size,
            extra_prefs=extra_prefs or {},
            extra_args=extra_args or [],
            focus_window=focus_window,
            accept_insecure_certs=accept_insecure_certs,
        )
        self._firefox = FirefoxProcess(self.build, launch).start()
        try:
            self._geckodriver = GeckodriverProcess(
                geckodriver or find_geckodriver(), self._firefox.marionette_port
            ).start()
            super().__init__(
                command_executor=self._geckodriver.url,
                options=_prepare_options(options, accept_insecure_certs=accept_insecure_certs),
            )
        except Exception:
            self._teardown()
            raise

        atexit.register(self._teardown)
        if launch.is_offscreen:
            self.set_window_rect(**offscreen_rect(*window_size))
        if launch.should_focus:
            self.ensure_focus()

    # ------------------------------------------------------------------ #

    @property
    def firefox_version(self) -> str:
        return str(self.capabilities.get("browserVersion", "unknown"))

    @property
    def patched_root(self):
        return self.build.root

    def ensure_focus(self, timeout: float = 6.0) -> bool:
        """Make the window genuinely focused, and confirm it from inside the page.

        Window activation on macOS is racy: session creation and window
        placement can hand focus straight back to whatever was in front before.
        Firing an activation request and hoping is not good enough, because an
        unfocused document never settles ``enumerateDevices()``, which stalls
        any fingerprinting script that awaits it.  So activate, then verify with
        ``document.hasFocus()``, and retry until it takes.
        """
        import time

        if self._firefox is None:
            return False
        deadline = time.monotonic() + timeout
        while True:
            try:
                if self.execute_script("return document.hasFocus()"):
                    return True
            except WebDriverException:
                return False
            if time.monotonic() >= deadline:
                return False
            if not self._firefox.activate(attempts=1):
                return False
            time.sleep(0.4)

    def audit(self, *, deep: bool = False) -> dict[str, Any]:
        """Run the in-page detection self-audit against the current page."""
        from .audit import run_page_audit

        return run_page_audit(self, deep=deep)

    # ------------------------------------------------------------------ #

    def _teardown(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._geckodriver:
            self._geckodriver.stop()
            self._geckodriver = None
        if self._firefox:
            self._firefox.stop()
            self._firefox = None

    def quit(self) -> None:
        try:
            super().quit()
        except Exception:
            pass
        finally:
            self._teardown()

    def __enter__(self) -> "Firefox":
        return self

    def __exit__(self, *exc) -> None:
        self.quit()


def _default_options() -> ArgOptions:
    from selenium.webdriver.firefox.options import Options

    return Options()


def _prepare_options(options: ArgOptions | None, *, accept_insecure_certs: bool) -> ArgOptions:
    """Reconcile the requested capabilities with what the build supports.

    ``Navigator::Webdriver()`` is not the only consumer of the Marionette and
    Remote Agent contract IDs.  ``nsCertOverrideService.cpp`` contains a
    byte-for-byte identical ``IsDebugger()`` helper, and because the compiler
    emits one deduplicated literal for the contract ID, patching it disarms
    every automation probe in libxul at once, ``acceptInsecureCerts`` included.

    That is repaired by an opt-in parent-process shim (see
    ``assets/autoconfig.cfg.js``), which has to be enabled before the browser
    starts.  Selenium sets the capability by default, so a caller who did not
    ask for it explicitly gets it cleared rather than getting a failed session.
    """
    options = options or _default_options()
    requested = bool(options.capabilities.get("acceptInsecureCerts"))
    if requested and not accept_insecure_certs:
        options.set_capability("acceptInsecureCerts", False)
    elif accept_insecure_certs:
        options.set_capability("acceptInsecureCerts", True)
    return options
