"""The binary patch engine.

Design note (this is the whole trick, so it is worth spelling out)
------------------------------------------------------------------
In current Firefox, ``navigator.webdriver`` is **not** controlled by a
preference.  ``dom.webdriver.enabled`` was removed in Firefox 88
(bug 1632821), and the WebIDL attribute carries no ``[Pref=...]`` gate at all::

    interface mixin NavigatorAutomationInformation {
      [Constant, Cached]
      readonly attribute boolean webdriver;
    };

The value comes from live XPCOM service lookups in ``dom/base/Navigator.cpp``::

    bool Navigator::Webdriver() {
    #ifdef ENABLE_WEBDRIVER
      nsCOMPtr<nsIMarionette> marionette = do_GetService(NS_MARIONETTE_CONTRACTID);
      if (marionette) { ... if (marionetteRunning) return true; }
      nsCOMPtr<nsIRemoteAgent> agent = do_GetService(NS_REMOTEAGENT_CONTRACTID);
      if (agent) { ... if (remoteAgentRunning) return true; }
    #endif
      return false;
    }

Both existing "undetected geckodriver" projects blank every occurrence of the
ASCII string ``webdriver`` in libxul.  That renames the WebIDL binding, so
``navigator.webdriver`` becomes ``undefined`` and disappears from
``Navigator.prototype``, which is itself a reliable detection signal, since
a genuine Firefox always exposes the attribute with the value ``false``.

This patcher instead corrupts the **C string literal** that
``Navigator::Webdriver()`` hands to ``do_GetService``.  The lookup then fails,
the function falls through to ``return false``, and:

  * ``navigator.webdriver`` is ``false``   (not ``undefined``)
  * ``'webdriver' in navigator`` is ``true``
  * the getter is inherited from ``Navigator.prototype``, not an own property
  * ``descriptor.get.toString()`` is ``"function webdriver() { [native code] }"``

Telling the copies apart
------------------------
Each contract ID appears in the binary twice: once as a deduplicated C++ string
literal, and once inside the static XPCOM component registry blob generated into
``StaticComponents.cpp``.  Patch the second and Marionette never registers, so
the browser can no longer be driven at all.

The discriminators available differ by platform, and measurement rather than
assumption decided which are load bearing:

* **Registry markers (universal, load bearing).**  In the registry blob each
  contract ID is immediately preceded by its command line handler category key,
  ``m-marionette`` or ``m-remote``.  Verified on Firefox 153 for both Mach-O and
  ELF.  This is the only discriminator that works everywhere.
* **Section type (Mach-O only).**  On Mach-O the literal pool is tagged
  ``S_CSTRING_LITERALS`` (``__TEXT,__cstring``) and the registry blob lands in
  ``__TEXT,__const``, so the two are trivially separable.  On ELF this is
  useless: the linker merges the string pool into the output ``.rodata``
  section, which carries ``SHF_STRINGS`` and contains *both* copies.
* **Adjacency is not portable.**  On Mach-O the compiler emits the two contract
  IDs consecutively, so the pair looks like a tempting signature.  On the
  official Linux build they are 3.6 MB apart.  Do not rely on it.

Executable sections are never touched under any circumstances.
"""

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path

from . import binfmt

MARIONETTE_CID = b"@mozilla.org/remote/marionette;1"
REMOTE_AGENT_CID = b"@mozilla.org/remote/agent;1"

#: Byte sequences that mark the *static component registry* copy.  Never patch a
#: hit that sits behind one of these; doing so unregisters Marionette.
REGISTRY_MARKERS = (
    b"m-marionette\x00",
    b"m-remote\x00",
    b"m-browser\x00",
    b"m-devtools\x00",
)


def neuter(cid: bytes) -> bytes:
    """A same-length, deliberately unregistered contract ID.

    Gecko uses ``;1`` for every contract ID it ships, so ``;0`` is guaranteed to
    miss, and a ``strings(1)`` dump of the patched library still looks entirely
    ordinary.  Keeping the length identical means nothing relocates.
    """
    if not cid.endswith(b";1"):
        raise ValueError(f"unexpected contract ID shape: {cid!r}")
    return cid[:-1] + b"0"


#: The contract IDs a patched build actually resolves.  ``runtime`` needs these
#: to register the parent-process certificate shim under the right name.
NEUTERED_MARIONETTE_CID = neuter(MARIONETTE_CID)
NEUTERED_REMOTE_AGENT_CID = neuter(REMOTE_AGENT_CID)


@dataclass(frozen=True)
class Target:
    id: str
    description: str
    find: bytes
    replace: bytes
    #: Section kinds the hit may live in, applied only for formats where the
    #: literal pool is actually distinguishable from other read-only data.
    #: Empty tuple disables the check.
    strict_kinds: tuple[str, ...] = ()
    strict_formats: tuple[str, ...] = ("macho",)
    #: Reject a hit if any of these immediately precedes it.
    deny_preceded_by: tuple[bytes, ...] = REGISTRY_MARKERS
    #: Require the hit to be a whole NUL-delimited string.
    require_nul_bounded: bool = True

    def __post_init__(self) -> None:
        if len(self.find) != len(self.replace):
            raise ValueError(f"target {self.id}: replacement changes length")


@dataclass(frozen=True)
class Hit:
    target: str
    offset: int
    arch: str
    section: str
    original: bytes
    replacement: bytes


@dataclass(frozen=True)
class Rejection:
    target: str
    offset: int
    reason: str


@dataclass
class Report:
    path: Path
    format: str
    architectures: tuple[str, ...] = ()
    hits: list[Hit] = field(default_factory=list)
    rejections: list[Rejection] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)
    source_sha256: str = ""
    patched_sha256: str = ""

    @property
    def ok(self) -> bool:
        return not self.missing and bool(self.hits)

    def summary(self) -> str:
        lines = [
            f"{self.path.name}: {self.format} [{', '.join(self.architectures) or '?'}] "
            f"{len(self.hits)} patched, {len(self.rejections)} protected"
        ]
        for hit in self.hits:
            lines.append(f"  + {hit.target:<26} 0x{hit.offset:09x}  {hit.arch:<8} {hit.section}")
        for rej in self.rejections:
            lines.append(f"  - {rej.target:<26} 0x{rej.offset:09x}  protected: {rej.reason}")
        for name in self.missing:
            lines.append(f"  ! {name:<26} REQUIRED TARGET NOT FOUND")
        return "\n".join(lines)


def default_targets() -> tuple[Target, ...]:
    return (
        Target(
            id="webdriver.probe.marionette",
            description=(
                "nsIMarionette lookup in Navigator::Webdriver() and in "
                "nsCertOverrideService's IsDebugger(); one deduplicated literal"
            ),
            find=MARIONETTE_CID,
            replace=NEUTERED_MARIONETTE_CID,
            strict_kinds=("cstring",),
        ),
        Target(
            id="webdriver.probe.agent",
            description="nsIRemoteAgent lookup in the same automation probes",
            find=REMOTE_AGENT_CID,
            replace=NEUTERED_REMOTE_AGENT_CID,
            strict_kinds=("cstring",),
        ),
    )


def _arch_of(binary: binfmt.Binary, pos: int) -> str:
    for sl in binary.slices:
        if sl.offset <= pos < sl.offset + sl.size:
            return sl.arch
    return "?"


def _slice_of(binary: binfmt.Binary, pos: int) -> int:
    for index, sl in enumerate(binary.slices):
        if sl.offset <= pos < sl.offset + sl.size:
            return index
    return -1


def plan(data: bytes, targets: tuple[Target, ...] | None = None) -> tuple[Report, list[Hit]]:
    """Locate every safe patch site without modifying anything."""
    targets = targets or default_targets()
    binary = binfmt.parse(data)
    report = Report(
        path=Path("<memory>"),
        format=binary.format,
        architectures=tuple(sl.arch for sl in binary.slices),
    )
    hits: list[Hit] = []
    expected_slices = max(len(binary.slices), 1)

    for target in targets:
        per_slice: dict[int, int] = {}
        for match in re.finditer(re.escape(target.find), data):
            start = match.start()
            section = binary.section_at(start)
            kind = section.kind if section else None
            name = section.name if section else "<unmapped>"

            # Rule 0 (universal, absolute): never rewrite executable bytes.
            if kind == "code":
                report.rejections.append(
                    Rejection(target.id, start, f"section {name} is executable")
                )
                continue

            # Rule 1 (universal, load bearing): the registry copy is preceded by
            # its command line handler category key.
            window = data[max(0, start - 32) : start]
            marker = next((m for m in target.deny_preceded_by if window.endswith(m)), None)
            if marker:
                report.rejections.append(
                    Rejection(
                        target.id,
                        start,
                        "preceded by registry marker "
                        + repr(marker.rstrip(b"\x00").decode("ascii", "replace")),
                    )
                )
                continue

            # Rule 2 (Mach-O only): the literal pool is a distinct section there.
            # On ELF the pool is merged into .rodata, which carries SHF_STRINGS
            # and holds both copies, so the check would reject everything.
            if target.strict_kinds and binary.format in target.strict_formats:
                if kind not in target.strict_kinds:
                    report.rejections.append(
                        Rejection(target.id, start, f"section {name} is {kind}, not a literal pool")
                    )
                    continue

            # Rule 3: must be a whole string, not a substring of a longer one.
            if target.require_nul_bounded:
                before_ok = start == 0 or data[start - 1] == 0
                after = start + len(target.find)
                after_ok = after >= len(data) or data[after] == 0
                if not (before_ok and after_ok):
                    report.rejections.append(
                        Rejection(target.id, start, "not a whole NUL-delimited string")
                    )
                    continue

            hits.append(
                Hit(
                    target=target.id,
                    offset=start,
                    arch=_arch_of(binary, start),
                    section=name,
                    original=target.find,
                    replacement=target.replace,
                )
            )
            index = _slice_of(binary, start)
            per_slice[index] = per_slice.get(index, 0) + 1

        # Every architecture image must yield at least one probe site, otherwise
        # that slice would still report navigator.webdriver === true.
        if len(per_slice) < expected_slices:
            report.missing.append(target.id)

    report.hits = hits
    return report, hits


def apply(data: bytes, hits: list[Hit]) -> bytes:
    out = bytearray(data)
    for hit in hits:
        end = hit.offset + len(hit.original)
        if bytes(out[hit.offset : end]) != hit.original:
            raise RuntimeError(f"patch site 0x{hit.offset:x} changed underneath us")
        out[hit.offset : end] = hit.replacement
    return bytes(out)


def verify(data: bytes) -> dict[str, object]:
    """Post-patch invariants.  All of these must hold for the build to be sane.

    ``probe_literals_remaining`` is the count of contract ID occurrences that are
    *not* accounted for by a registry entry.  It must be zero: any survivor is a
    live automation probe that would still report ``navigator.webdriver ===
    true``.
    """
    registry_marionette = data.count(b"m-marionette\x00" + MARIONETTE_CID)
    registry_agent = data.count(b"m-remote\x00" + REMOTE_AGENT_CID)
    total_marionette = data.count(MARIONETTE_CID)
    total_agent = data.count(REMOTE_AGENT_CID)
    remaining = (total_marionette - registry_marionette) + (total_agent - registry_agent)
    neutered = data.count(NEUTERED_MARIONETTE_CID) + data.count(NEUTERED_REMOTE_AGENT_CID)
    return {
        "registry_marionette_intact": registry_marionette > 0,
        "registry_agent_intact": registry_agent > 0,
        "probe_literals_remaining": remaining,
        "neutered_literals": neutered,
        "healthy": (
            registry_marionette > 0 and registry_agent > 0 and neutered > 0 and remaining == 0
        ),
    }


def patch_file(path: Path, targets: tuple[Target, ...] | None = None) -> Report:
    """Patch ``path`` in place and return a report."""
    data = path.read_bytes()
    report, hits = plan(data, targets)
    report.path = path
    report.source_sha256 = hashlib.sha256(data).hexdigest()
    if not report.ok:
        return report
    patched = apply(data, hits)
    path.write_bytes(patched)
    report.patched_sha256 = hashlib.sha256(patched).hexdigest()
    return report
