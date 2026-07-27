"""Minimal, dependency-free container parsers for Mach-O, ELF and PE.

The patcher only needs one thing from a binary: a map of file ranges that hold
read-only data, and in particular the ranges that hold *deduplicated C string
literals*.  That distinction matters a great deal on Firefox: the string
``@mozilla.org/remote/marionette;1`` appears both as a C++ string literal (used
by ``Navigator::Webdriver()``) and inside the static XPCOM component registry
blob.  Patching the first disables the automation probe; patching the second
breaks Marionette outright.
"""

import struct
from dataclasses import dataclass
from typing import Literal

SectionKind = Literal["cstring", "rodata", "code", "other"]

# Mach-O
FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF
MH_MAGIC_64 = 0xFEEDFACF
MH_MAGIC_32 = 0xFEEDFACE
LC_SEGMENT = 0x01
LC_SEGMENT_64 = 0x19
S_CSTRING_LITERALS = 0x02
S_ATTR_PURE_INSTRUCTIONS = 0x80000000

# ELF
SHT_PROGBITS = 1
SHF_STRINGS = 0x20
SHF_EXECINSTR = 0x4

CPU_TYPE_NAMES = {
    7: "i386",
    0x01000007: "x86_64",
    12: "arm",
    0x0100000C: "arm64",
    0x0200000C: "arm64_32",
}


@dataclass(frozen=True)
class Section:
    name: str
    offset: int
    size: int
    kind: SectionKind

    @property
    def end(self) -> int:
        return self.offset + self.size

    def contains(self, pos: int) -> bool:
        return self.offset <= pos < self.end


@dataclass(frozen=True)
class Slice:
    """One architecture image inside a container (the whole file if not fat)."""

    arch: str
    offset: int
    size: int
    sections: tuple[Section, ...]

    def section_at(self, pos: int) -> Section | None:
        for section in self.sections:
            if section.contains(pos):
                return section
        return None


@dataclass(frozen=True)
class Binary:
    format: Literal["macho", "elf", "pe", "unknown"]
    slices: tuple[Slice, ...]

    @property
    def sections(self) -> tuple[Section, ...]:
        return tuple(s for sl in self.slices for s in sl.sections)

    def section_at(self, pos: int) -> Section | None:
        for sl in self.slices:
            found = sl.section_at(pos)
            if found is not None:
                return found
        return None

    def kind_at(self, pos: int) -> SectionKind | None:
        section = self.section_at(pos)
        return section.kind if section else None


def _macho_sections(data: bytes, base: int) -> tuple[str, tuple[Section, ...]]:
    magic = struct.unpack_from("<I", data, base)[0]
    if magic not in (MH_MAGIC_64, MH_MAGIC_32):
        raise ValueError(f"not a little-endian Mach-O image at {base}")
    wide = magic == MH_MAGIC_64
    # mach_header[_64]: magic, cputype, cpusubtype, filetype, ncmds,
    #                   sizeofcmds, flags[, reserved]
    cputype = struct.unpack_from("<i", data, base + 4)[0]
    ncmds = struct.unpack_from("<I", data, base + 16)[0]
    arch = CPU_TYPE_NAMES.get(cputype, f"cpu{cputype}")
    pos = base + (32 if wide else 28)
    sections: list[Section] = []
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, pos)
        if cmdsize == 0:
            break
        if cmd in (LC_SEGMENT, LC_SEGMENT_64):
            wide_seg = cmd == LC_SEGMENT_64
            segname = data[pos + 8 : pos + 24].rstrip(b"\0").decode("ascii", "replace")
            if wide_seg:
                nsects = struct.unpack_from("<I", data, pos + 64)[0]
                sec_pos, sec_size = pos + 72, 80
            else:
                nsects = struct.unpack_from("<I", data, pos + 48)[0]
                sec_pos, sec_size = pos + 56, 68
            for i in range(nsects):
                s = sec_pos + i * sec_size
                sectname = data[s : s + 16].rstrip(b"\0").decode("ascii", "replace")
                if wide_seg:
                    _, size = struct.unpack_from("<QQ", data, s + 32)
                    foff, flags = (
                        struct.unpack_from("<I", data, s + 48)[0],
                        struct.unpack_from("<I", data, s + 64)[0],
                    )
                else:
                    _, size = struct.unpack_from("<II", data, s + 32)
                    foff, flags = (
                        struct.unpack_from("<I", data, s + 40)[0],
                        struct.unpack_from("<I", data, s + 56)[0],
                    )
                if (flags & 0xFF) == S_CSTRING_LITERALS:
                    kind: SectionKind = "cstring"
                elif flags & S_ATTR_PURE_INSTRUCTIONS:
                    kind = "code"
                elif sectname in ("__const", "__cfstring", "__objc_methname"):
                    kind = "rodata"
                else:
                    kind = "other"
                sections.append(Section(f"{segname},{sectname}", base + foff, size, kind))
        pos += cmdsize
    return arch, tuple(sections)


def _parse_macho(data: bytes) -> Binary:
    magic = struct.unpack_from(">I", data, 0)[0]
    if magic in (FAT_MAGIC, FAT_MAGIC_64):
        wide = magic == FAT_MAGIC_64
        count = struct.unpack_from(">I", data, 4)[0]
        step = 32 if wide else 20
        slices = []
        for i in range(count):
            pos = 8 + i * step
            if wide:
                _, _, off, size = struct.unpack_from(">iiQQ", data, pos)
            else:
                _, _, off, size = struct.unpack_from(">iiII", data, pos)
            arch, sections = _macho_sections(data, off)
            slices.append(Slice(arch, off, size, sections))
        return Binary("macho", tuple(slices))
    arch, sections = _macho_sections(data, 0)
    return Binary("macho", (Slice(arch, 0, len(data), sections),))


def _parse_elf(data: bytes) -> Binary:
    is64 = data[4] == 2
    little = data[5] == 1
    end = "<" if little else ">"
    machine = struct.unpack_from(end + "H", data, 18)[0]
    arch = {0x3E: "x86_64", 0xB7: "aarch64", 0x03: "i386", 0x28: "arm"}.get(
        machine, f"elf{machine}"
    )
    if is64:
        e_shoff = struct.unpack_from(end + "Q", data, 0x28)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(end + "HHH", data, 0x3A)
    else:
        e_shoff = struct.unpack_from(end + "I", data, 0x20)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(end + "HHH", data, 0x2E)
    if not e_shoff or not e_shnum:
        return Binary("elf", (Slice(arch, 0, len(data), ()),))

    def shdr(i: int):
        base = e_shoff + i * e_shentsize
        if is64:
            name, sh_type, flags = struct.unpack_from(end + "IIQ", data, base)
            offset, size = struct.unpack_from(end + "QQ", data, base + 0x18)
        else:
            name, sh_type, flags = struct.unpack_from(end + "III", data, base)
            offset, size = struct.unpack_from(end + "II", data, base + 0x10)
        return name, sh_type, flags, offset, size

    _, _, _, str_off, _ = shdr(e_shstrndx)
    sections: list[Section] = []
    for i in range(e_shnum):
        name_off, sh_type, flags, offset, size = shdr(i)
        raw = data[str_off + name_off :]
        name = raw[: raw.index(b"\0")].decode("ascii", "replace")
        if sh_type != SHT_PROGBITS or not size:
            continue
        if flags & SHF_EXECINSTR:
            kind: SectionKind = "code"
        elif flags & SHF_STRINGS:
            kind = "cstring"
        elif name.startswith(".rodata") or name in (".data.rel.ro", ".rdata"):
            kind = "rodata"
        else:
            kind = "other"
        sections.append(Section(name, offset, size, kind))
    return Binary("elf", (Slice(arch, 0, len(data), tuple(sections)),))


def _parse_pe(data: bytes) -> Binary:
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    machine, nsections = struct.unpack_from("<HH", data, pe_off + 4)
    opt_size = struct.unpack_from("<H", data, pe_off + 20)[0]
    arch = {0x8664: "x86_64", 0xAA64: "aarch64", 0x14C: "i386"}.get(machine, f"pe{machine:x}")
    table = pe_off + 24 + opt_size
    sections: list[Section] = []
    for i in range(nsections):
        base = table + i * 40
        name = data[base : base + 8].rstrip(b"\0").decode("ascii", "replace")
        vsize, _, rawsize, rawptr = struct.unpack_from("<IIII", data, base + 8)
        characteristics = struct.unpack_from("<I", data, base + 36)[0]
        if characteristics & 0x20000000:  # IMAGE_SCN_MEM_EXECUTE
            kind: SectionKind = "code"
        elif name == ".rdata":
            kind = "rodata"
        else:
            kind = "other"
        sections.append(Section(name, rawptr, min(rawsize, vsize or rawsize), kind))
    return Binary("pe", (Slice(arch, 0, len(data), tuple(sections)),))


def parse(data: bytes) -> Binary:
    """Best-effort container parse.  Never raises for unknown formats."""
    try:
        if len(data) < 64:
            return Binary("unknown", ())
        if data[:4] == b"\x7fELF":
            return _parse_elf(data)
        if data[:2] == b"MZ":
            return _parse_pe(data)
        magic_be = struct.unpack_from(">I", data, 0)[0]
        magic_le = struct.unpack_from("<I", data, 0)[0]
        if magic_be in (FAT_MAGIC, FAT_MAGIC_64) or magic_le in (MH_MAGIC_64, MH_MAGIC_32):
            return _parse_macho(data)
    except (struct.error, ValueError, IndexError):
        pass
    return Binary("unknown", ())
