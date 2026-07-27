"""Process lifecycle: profile creation, Firefox launch, geckodriver attach.

The important structural choice is that **we** launch Firefox and geckodriver
attaches to it with ``--connect-existing``.  In that mode geckodriver takes the
``Browser::Existing`` path, which never calls ``set_prefs()``: it writes no
preferences into the profile, passes no command line arguments, and sets none of
the ``MOZ_CRASHREPORTER*`` environment variables.  Every preference-derived
detection signal that normally ships with geckodriver simply never exists.
"""

import os
import plistlib
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import prefs as prefs_mod
from .install import Build


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _port_open(port: int, host: str = "127.0.0.1") -> bool:
    with socket.socket() as sock:
        sock.settimeout(0.25)
        return sock.connect_ex((host, port)) == 0


@dataclass
class LaunchOptions:
    #: ``False`` runs a real window (recommended).  ``True`` uses -headless,
    #: which is faster but measurably more detectable.  ``"offscreen"`` runs a
    #: real, fully-composited window positioned outside the visible desktop --
    #: the pointer-capability, WebGL and compositor signals all stay genuine.
    headless: bool | str = False
    profile_dir: Path | None = None
    keep_profile: bool = False
    window_size: tuple[int, int] = (1280, 800)
    quiet_telemetry: bool = True
    accept_insecure_certs: bool = False
    extra_prefs: dict[str, Any] = field(default_factory=dict)
    extra_args: list[str] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)
    startup_timeout: float = 60.0
    #: Bring the window to the front after launch.  ``None`` means auto: focus
    #: any window that is not truly headless.
    #:
    #: This matters more than it looks.  Firefox defers focus-gated APIs until
    #: the document has focus, so in a background window
    #: ``navigator.mediaDevices.enumerateDevices()`` never settles.  That state
    #: is internally coherent, because ``document.hasFocus()`` is false at the
    #: same time, but a fingerprinting script that awaits it simply never
    #: finishes, and "the fingerprint script never completed" is itself a strong
    #: bot signal.  Measured against fp-scanner on bot.incolumitas.com: with the
    #: window unfocused the fpscanner block never populates.
    #:
    #: geckodriver papers over this with ``focusmanager.testmode = true``, which
    #: pins ``document.hasFocus()`` to true and is detectable by blurring.  Real
    #: focus is the honest fix, so it is the default.
    focus_window: bool | None = None

    @property
    def is_headless(self) -> bool:
        return self.headless is True

    @property
    def is_offscreen(self) -> bool:
        return isinstance(self.headless, str) and self.headless == "offscreen"

    @property
    def should_focus(self) -> bool:
        if self.focus_window is None:
            return not self.is_headless
        return self.focus_window


class FirefoxProcess:
    """A running, patched Firefox with a Marionette listener."""

    def __init__(self, build: Build, options: LaunchOptions | None = None):
        self.build = build
        self.options = options or LaunchOptions()
        self.marionette_port = free_port()
        self.process: subprocess.Popen | None = None
        self._owns_profile = self.options.profile_dir is None
        self.profile_dir = self.options.profile_dir or Path(tempfile.mkdtemp(prefix="ufx-profile-"))

    # ------------------------------------------------------------------ #

    def write_profile(self) -> None:
        self.profile_dir.mkdir(parents=True, exist_ok=True)
        values = prefs_mod.build(
            marionette_port=self.marionette_port,
            headless=self.options.is_headless,
            quiet_telemetry=self.options.quiet_telemetry,
            accept_insecure_certs=self.options.accept_insecure_certs,
            extra=self.options.extra_prefs,
        )
        offending = prefs_mod.audit(values)
        if offending:
            details = "; ".join(f"{k} ({why})" for k, why in offending)
            raise ValueError(f"refusing to write detectable preferences: {details}")
        (self.profile_dir / "user.js").write_text(prefs_mod.render(values), encoding="utf-8")

    def command(self) -> list[str]:
        args = [
            str(self.build.binary),
            "-marionette",
            "-no-remote",
            "-profile",
            str(self.profile_dir),
        ]
        if self.options.is_headless:
            args.append("-headless")
        width, height = self.options.window_size
        args += ["-width", str(width), "-height", str(height)]
        args += self.options.extra_args
        return args

    def environment(self) -> dict[str, str]:
        env = dict(os.environ)
        # geckodriver would set these; in --connect-existing mode nobody does,
        # and we are not going to volunteer them.
        for key in (
            "MOZ_CRASHREPORTER",
            "MOZ_CRASHREPORTER_NO_REPORT",
            "MOZ_CRASHREPORTER_SHUTDOWN",
            "MOZ_REMOTE_ALLOW_SYSTEM_ACCESS",
        ):
            env.pop(key, None)
        if self.options.is_headless:
            width, height = self.options.window_size
            env.setdefault("MOZ_HEADLESS_WIDTH", str(width))
            env.setdefault("MOZ_HEADLESS_HEIGHT", str(height))
        env.update(self.options.env)
        return env

    # ------------------------------------------------------------------ #

    def start(self) -> "FirefoxProcess":
        self.write_profile()
        self.process = subprocess.Popen(
            self.command(),
            env=self.environment(),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        deadline = time.monotonic() + self.options.startup_timeout
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise RuntimeError(
                    f"Firefox exited during startup with code {self.process.returncode}"
                )
            if _port_open(self.marionette_port):
                if self.options.should_focus:
                    self.activate()
                return self
            time.sleep(0.1)
        self.stop()
        raise TimeoutError(
            f"Marionette did not listen on port {self.marionette_port} "
            f"within {self.options.startup_timeout}s"
        )

    def bundle_identifier(self) -> str | None:
        """CFBundleIdentifier of the patched .app, for window activation."""
        if sys.platform != "darwin" or not self.build.layout.is_macos_bundle:
            return None
        info = self.build.root / "Contents" / "Info.plist"
        try:
            with info.open("rb") as handle:
                return plistlib.load(handle).get("CFBundleIdentifier")
        except OSError:
            return None

    def activate(self, attempts: int = 2) -> bool:
        """Raise the browser window to the front, without relaunching it.

        Focus is not cosmetic.  Firefox latches the focus state at the moment a
        focus-gated API is called and never re-checks it, so in an unfocused
        window ``navigator.mediaDevices.enumerateDevices()`` never settles, and
        a fingerprinting script that awaits it never produces a result at all.
        Measured against fp-scanner on bot.incolumitas.com: with the window
        unfocused, the entire fpscanner block stays empty.

        Note on implementation: the obvious AppleScript,
        ``set frontmost of (first process whose unix id is PID) to true``,
        is worse than useless here.  It returns success and then leaves
        ``document.hasFocus()`` false, because the matching process is not the
        one owning the content window.  Activating by bundle identifier works.
        """
        if not self.process or sys.platform != "darwin":
            return False
        identifier = self.bundle_identifier()
        if not identifier:
            return False
        script = f'tell application id "{identifier}" to activate'
        for attempt in range(attempts):
            try:
                proc = subprocess.run(["osascript", "-e", script], capture_output=True, timeout=10)
            except subprocess.TimeoutExpired:
                continue
            if proc.returncode == 0:
                return True
            time.sleep(0.3 * (attempt + 1))
        return False

    def stop(self, timeout: float = 10.0) -> None:
        if self.process and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=timeout)
        self.process = None
        if self._owns_profile and not self.options.keep_profile:
            shutil.rmtree(self.profile_dir, ignore_errors=True)

    def __enter__(self) -> "FirefoxProcess":
        return self.start()

    def __exit__(self, *exc) -> None:
        self.stop()


class GeckodriverProcess:
    """geckodriver in ``--connect-existing`` mode."""

    def __init__(self, executable: str, marionette_port: int, port: int | None = None):
        self.executable = executable
        self.marionette_port = marionette_port
        self.port = port or free_port()
        self.process: subprocess.Popen | None = None

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self, timeout: float = 20.0) -> "GeckodriverProcess":
        self.process = subprocess.Popen(
            [
                self.executable,
                "--connect-existing",
                "--marionette-port",
                str(self.marionette_port),
                "--host",
                "127.0.0.1",
                "--port",
                str(self.port),
                "--log",
                "fatal",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise RuntimeError(f"geckodriver exited with code {self.process.returncode}")
            if _port_open(self.port):
                return self
            time.sleep(0.05)
        self.stop()
        raise TimeoutError(f"geckodriver did not listen on port {self.port}")

    def stop(self, timeout: float = 10.0) -> None:
        if self.process and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                self.process.kill()
        self.process = None


def offscreen_rect(width: int, height: int) -> dict[str, int]:
    """A window rect that is off the visible desktop but still composited."""
    if sys.platform == "darwin":
        # macOS clamps y to the menu bar, but x may go far negative.
        return {"x": -32000, "y": 0, "width": width, "height": height}
    return {"x": -32000, "y": -32000, "width": width, "height": height}
