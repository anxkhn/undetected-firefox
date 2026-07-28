"""Locating Firefox, describing its on-disk layout, and materialising an
isolated patched copy of it.

The system installation is never modified.  A copy-on-write clone is made into
a user cache directory (instant and nearly free on APFS and btrfs/XFS), the
clone is patched, and on macOS it is re-signed so the kernel will still load it.
"""

import hashlib
import json
import os
import plistlib
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

SCHEMA_VERSION = 3

#: Entitlements that a developer-ID build carries but that an ad-hoc signature
#: is not permitted to claim.  Keeping them makes the kernel SIGKILL the
#: process at exec time, which is a spectacularly confusing failure mode.
RESTRICTED_ENTITLEMENTS = (
    "com.apple.application-identifier",
    "com.apple.developer.team-identifier",
    "com.apple.developer.web-browser",
    "com.apple.developer.web-browser.public-key-credential",
    "com.apple.developer.associated-domains",
    "com.apple.developer.networking.networkextension",
    "keychain-access-groups",
)


@dataclass(frozen=True)
class Layout:
    """Where things live inside a Firefox installation, per platform."""

    root: Path

    @property
    def is_macos_bundle(self) -> bool:
        return self.root.suffix == ".app"

    @property
    def exec_dir(self) -> Path:
        return self.root / "Contents" / "MacOS" if self.is_macos_bundle else self.root

    @property
    def resource_dir(self) -> Path:
        return self.root / "Contents" / "Resources" if self.is_macos_bundle else self.root

    @property
    def binary(self) -> Path:
        if self.is_macos_bundle:
            return self.exec_dir / "firefox"
        if sys.platform == "win32":
            return self.root / "firefox.exe"
        return self.root / "firefox"

    @property
    def xul(self) -> Path:
        if self.is_macos_bundle:
            return self.exec_dir / "XUL"
        if sys.platform == "win32":
            return self.root / "xul.dll"
        return self.root / "libxul.so"

    @property
    def autoconfig_pref(self) -> Path:
        return self.resource_dir / "defaults" / "pref" / "autoconfig.js"

    @property
    def autoconfig_cfg(self) -> Path:
        return self.resource_dir / "ufx.cfg"

    @property
    def application_ini(self) -> Path:
        return self.resource_dir / "application.ini"

    def exists(self) -> bool:
        return self.binary.is_file() and self.xul.is_file()

    def version(self) -> str:
        ini = self.application_ini
        if ini.is_file():
            for line in ini.read_text(errors="replace").splitlines():
                if line.startswith("Version="):
                    return line.split("=", 1)[1].strip()
        if self.is_macos_bundle:
            info = self.root / "Contents" / "Info.plist"
            if info.is_file():
                with info.open("rb") as fh:
                    return str(plistlib.load(fh).get("CFBundleShortVersionString", "unknown"))
        return "unknown"

    def fingerprint(self) -> str:
        """Cheap identity of this exact build; changes whenever Firefox updates."""
        st = self.xul.stat()
        parts = [str(SCHEMA_VERSION), self.version(), str(st.st_size), str(st.st_mtime_ns)]
        try:
            parts.append(self.application_ini.read_text(errors="replace"))
        except OSError:
            pass
        return hashlib.sha256("\x1f".join(parts).encode()).hexdigest()[:16]


def _candidate_roots() -> list[Path]:
    env = os.environ.get("UFX_FIREFOX")
    roots = [Path(env)] if env else []
    if sys.platform == "darwin":
        roots += [
            Path("/Applications/Firefox.app"),
            Path.home() / "Applications" / "Firefox.app",
            Path("/Applications/Firefox Developer Edition.app"),
            Path("/Applications/Firefox Nightly.app"),
        ]
    elif sys.platform == "win32":
        for var in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"):
            base = os.environ.get(var)
            if base:
                roots.append(Path(base) / "Mozilla Firefox")
    else:
        roots += [
            Path("/usr/lib/firefox"),
            Path("/usr/lib64/firefox"),
            Path("/usr/lib/firefox-esr"),
            Path("/usr/lib/firefox-developer-edition"),
            Path("/opt/firefox"),
            Path("/snap/firefox/current/usr/lib/firefox"),
            Path.home() / ".local" / "share" / "firefox",
        ]
    return roots


def find_firefox() -> Layout:
    """Locate a usable Firefox installation, or raise with an actionable message."""
    for root in _candidate_roots():
        layout = Layout(root)
        if layout.exists():
            return layout

    # Fall back to whatever `firefox` resolves to on PATH, following symlinks
    # and shell wrappers to the real install directory.
    which = shutil.which("firefox") or shutil.which("firefox-bin")
    if which:
        real = Path(which).resolve()
        for candidate in (real.parent, *real.parents):
            layout = Layout(candidate)
            if layout.exists():
                return layout
    raise FileNotFoundError(
        "Could not find a Firefox installation. Install Firefox, or point "
        "UFX_FIREFOX at the installation directory (the .app bundle on macOS)."
    )


def toolchain_fingerprint() -> str:
    """Identity of *our* inputs: the patch targets and the runtime agent.

    Included in the cache key so that editing the AutoConfig hook or the patch
    rules invalidates existing builds instead of silently reusing a stale one.
    """
    from . import patch as patch_mod
    from . import runtime

    parts = [str(SCHEMA_VERSION), runtime.render_config()]
    for target in patch_mod.default_targets():
        parts.append(f"{target.id}:{target.find!r}:{target.replace!r}")
    return hashlib.sha256("\x1f".join(parts).encode()).hexdigest()[:12]


def cache_root() -> Path:
    env = os.environ.get("UFX_CACHE")
    if env:
        return Path(env)
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Caches" / "undetected_firefox"
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home())
        return Path(base) / "undetected_firefox"
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "undetected_firefox"


def _clone_tree(src: Path, dst: Path) -> str:
    """Copy a directory, preferring a copy-on-write clone."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    if sys.platform == "darwin":
        rc = subprocess.run(["cp", "-Rc", str(src), str(dst)], capture_output=True, text=True)
        if rc.returncode == 0:
            return "clonefile"
        shutil.rmtree(dst, ignore_errors=True)
    elif sys.platform.startswith("linux"):
        rc = subprocess.run(
            ["cp", "-a", "--reflink=auto", str(src), str(dst)], capture_output=True, text=True
        )
        if rc.returncode == 0:
            return "reflink"
        shutil.rmtree(dst, ignore_errors=True)
    shutil.copytree(src, dst, symlinks=True, dirs_exist_ok=False)
    return "copy"


def _entitlements(bundle: Path) -> bytes | None:
    proc = subprocess.run(
        ["codesign", "-d", "--entitlements", "-", "--xml", str(bundle)],
        capture_output=True,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    try:
        parsed = plistlib.loads(proc.stdout)
    except Exception:
        return None
    for key in RESTRICTED_ENTITLEMENTS:
        parsed.pop(key, None)
    # Firefox needs these to run its JITs under the hardened runtime.
    parsed.setdefault("com.apple.security.cs.allow-jit", True)
    parsed.setdefault("com.apple.security.cs.allow-unsigned-executable-memory", True)
    parsed.setdefault("com.apple.security.cs.disable-library-validation", True)
    return plistlib.dumps(parsed)


MACHO_MAGICS = (
    b"\xcf\xfa\xed\xfe",  # MH_MAGIC_64, little endian
    b"\xce\xfa\xed\xfe",  # MH_MAGIC, little endian
    b"\xca\xfe\xba\xbe",  # FAT_MAGIC
    b"\xbe\xba\xfe\xca",  # FAT_CIGAM
)


def _is_macho(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            return handle.read(4) in MACHO_MAGICS
    except OSError:
        return False


def _signable_targets(bundle: Path) -> tuple[list[Path], list[Path]]:
    """Nested bundles and loose Mach-O files, both ordered deepest first."""
    nested: list[Path] = []
    loose: list[Path] = []
    for path in bundle.rglob("*"):
        if path.is_symlink():
            continue
        if path.is_dir():
            if path.suffix in (".app", ".framework") and path != bundle:
                nested.append(path)
            continue
        if _is_macho(path):
            loose.append(path)
    depth = lambda p: len(p.relative_to(bundle).parts)  # noqa: E731
    nested.sort(key=depth, reverse=True)
    # Anything inside a nested bundle is covered when that bundle is signed.
    loose = [p for p in loose if not any(n in p.parents for n in nested)]
    loose.sort(key=depth, reverse=True)
    return nested, loose


def _has_hardened_runtime(target: Path) -> bool:
    """Whether the existing signature sets the hardened runtime flag (0x10000).

    This must be preserved rather than assumed.  A release Firefox is signed
    with the hardened runtime and carries ``disable-library-validation``, so
    re-signing without the flag would weaken it.  Playwright's Firefox is
    ``adhoc,linker-signed`` with no hardened runtime and no entitlements, so
    *adding* the flag switches on library validation, and dyld then refuses to
    map the ad-hoc dylibs sitting next to the executable.
    """
    proc = subprocess.run(
        ["codesign", "-dv", "--verbose=2", str(target)], capture_output=True, text=True
    )
    for line in (proc.stderr or "").splitlines():
        if "flags=" in line:
            return "runtime" in line.split("flags=", 1)[1]
    return False


def _codesign(target: Path, entitlements: Path | None = None, *, runtime: bool = False) -> None:
    cmd = ["codesign", "--force", "--sign", "-", "--timestamp=none"]
    if runtime:
        cmd += ["--options", "runtime"]
    if entitlements:
        cmd += ["--entitlements", str(entitlements)]
    cmd.append(str(target))
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"codesign failed for {target}: {proc.stderr.strip()}")


def resign_macos_bundle(bundle: Path) -> None:
    """Ad-hoc re-sign a modified .app so the kernel will exec it.

    Modifying XUL invalidates the Developer ID signature, and on Apple silicon an
    invalid signature is fatal.

    ``codesign --deep`` is not sufficient and is deprecated by Apple.  It leaves
    loose dylibs beside the main executable carrying their original team
    identity, and dyld then refuses to map them::

        Library not loaded: @rpath/libmozglue.dylib
          Reason: mapping process and mapped file (non-platform) have different
          Team IDs

    Firefox keeps roughly a dozen dylibs in ``Contents/MacOS`` next to the
    executable, so everything is signed explicitly, innermost first: nested
    bundles, then loose Mach-O files, then the outer bundle.  Only the outer
    bundle carries entitlements, and only those an ad-hoc signature is permitted
    to assert; keeping ``com.apple.application-identifier`` and friends causes an
    immediate SIGKILL at exec with no diagnostic.

    The hardened runtime flag is preserved from the original signature rather
    than assumed, because adding it to a build that did not have it turns on
    library validation and breaks dyld.
    """
    # Read the existing posture before touching anything.  Both of these are
    # derived from the main executable's current signature, so reading them
    # after re-signing it would return the values we just wrote.
    runtime = _has_hardened_runtime(bundle)
    entitlements = _entitlements(bundle)

    subprocess.run(["xattr", "-cr", str(bundle)], capture_output=True)

    tmp = None
    if entitlements:
        tmp = bundle.parent / ".ufx-entitlements.plist"
        tmp.write_bytes(entitlements)
    try:
        nested, loose = _signable_targets(bundle)
        # Under the hardened runtime every image in the process needs the same
        # entitlements, or library validation rejects the ones that lack
        # disable-library-validation.  This is what --deep did implicitly.
        for target in nested:
            _codesign(target, tmp, runtime=runtime)
        for target in loose:
            _codesign(target, tmp, runtime=runtime)
        _codesign(bundle, tmp, runtime=runtime)
    finally:
        if tmp:
            tmp.unlink(missing_ok=True)

    check = subprocess.run(
        ["codesign", "--verify", "--deep", "--strict", "--verbose=2", str(bundle)],
        capture_output=True,
        text=True,
    )
    if check.returncode != 0:
        raise RuntimeError(f"codesign verification failed: {check.stderr.strip()}")

    # A valid signature is necessary but not sufficient: a bundle can verify and
    # still fail to exec, for example when dyld refuses to map a dylib whose
    # entitlements no longer match the process. Actually run the thing.
    executable = Layout(bundle).binary
    smoke = subprocess.run(
        [str(executable), "--version"], capture_output=True, text=True, timeout=120
    )
    if smoke.returncode != 0 or "Firefox" not in smoke.stdout:
        detail = (smoke.stderr or smoke.stdout).strip().splitlines()
        raise RuntimeError(
            "patched bundle will not execute after re-signing: "
            + (detail[0] if detail else f"exit {smoke.returncode}")
        )


@dataclass
class Build:
    """A patched, isolated Firefox installation in the cache."""

    layout: Layout
    source: Layout
    manifest: dict

    @property
    def root(self) -> Path:
        return self.layout.root

    @property
    def binary(self) -> Path:
        return self.layout.binary


def manifest_path(root: Path) -> Path:
    return root.parent / (root.name + ".ufx.json")


def build(
    source: Layout | None = None,
    *,
    force: bool = False,
    log=None,
) -> Build:
    """Return a patched Firefox, creating or refreshing it if necessary."""
    from . import patch as patch_mod

    log = log or (lambda *_: None)
    source = source or find_firefox()
    fp = source.fingerprint()
    tool_fp = toolchain_fingerprint()
    root = cache_root() / f"firefox-{source.version()}-{fp}-{tool_fp}" / source.root.name
    mpath = manifest_path(root)

    if mpath.is_file() and root.exists() and not force:
        manifest = json.loads(mpath.read_text())
        if manifest.get("schema") == SCHEMA_VERSION and manifest.get("healthy"):
            log(f"using cached patched build: {root}")
            return Build(Layout(root), source, manifest)

    if root.exists():
        shutil.rmtree(root.parent, ignore_errors=True)

    log(f"cloning {source.root} -> {root}")
    method = _clone_tree(source.root, root)
    log(f"clone method: {method}")

    target = Layout(root)
    log(f"patching {target.xul.name} ({target.xul.stat().st_size / 1e6:.0f} MB)")
    report = patch_mod.patch_file(target.xul)
    log(report.summary())
    if not report.ok:
        shutil.rmtree(root.parent, ignore_errors=True)
        raise RuntimeError(
            "Firefox binary patch failed: expected automation probe strings were "
            "not found. This usually means an unsupported Firefox build."
        )
    checks = patch_mod.verify(target.xul.read_bytes())
    if not checks["healthy"]:
        shutil.rmtree(root.parent, ignore_errors=True)
        raise RuntimeError(f"post-patch verification failed: {checks}")
    log(f"verification: {checks}")

    from . import runtime

    pref_path, cfg_path = runtime.install(target)
    log(f"installed runtime agent: {cfg_path.name} + {pref_path.name}")

    if sys.platform == "darwin" and target.is_macos_bundle:
        log("re-signing bundle (ad-hoc, hardened runtime)")
        resign_macos_bundle(root)

    manifest = {
        "schema": SCHEMA_VERSION,
        "source": str(source.root),
        "version": source.version(),
        "fingerprint": fp,
        "toolchain": tool_fp,
        "clone_method": method,
        "runtime_agent": str(cfg_path),
        "patches": [
            {"target": h.target, "offset": h.offset, "arch": h.arch, "section": h.section}
            for h in report.hits
        ],
        "protected": [
            {"target": r.target, "offset": r.offset, "reason": r.reason} for r in report.rejections
        ],
        "verification": checks,
        "healthy": True,
    }
    mpath.write_text(json.dumps(manifest, indent=2))
    return Build(target, source, manifest)


def find_geckodriver() -> str:
    env = os.environ.get("UFX_GECKODRIVER")
    if env:
        return env
    found = shutil.which("geckodriver")
    if found:
        return found
    raise FileNotFoundError(
        "geckodriver not found on PATH. Install it (brew install geckodriver, or "
        "download from github.com/mozilla/geckodriver/releases) or set UFX_GECKODRIVER."
    )
