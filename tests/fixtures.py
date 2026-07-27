"""Minimal but structurally valid container builders.

The cross-platform claims in this project are only credible if they are tested,
and the real libraries are 175 to 343 MB, so the layouts observed on Firefox 153
are reproduced here in miniature.  Each builder emits a container that the
parser in ``binfmt`` walks exactly as it walks the real thing.

Observed layouts, measured on Firefox 153:

* **Mach-O** (macOS universal, ``Contents/MacOS/XUL``): the deduplicated string
  literals live in ``__TEXT,__cstring`` (``S_CSTRING_LITERALS``) and the static
  component registry blob lives in ``__TEXT,__const``.  The two contract IDs are
  emitted adjacently.  Two architecture slices, x86_64 and arm64.
* **ELF** (official linux64 tarball, ``libxul.so``): the linker merges the string
  pool into the output ``.rodata`` section, which carries ``SHF_STRINGS`` and
  therefore contains *both* the literals and the registry blob.  The two contract
  IDs are 3.6 MB apart.  Section type carries no signal here.
* **PE** (official win64 installer, ``xul.dll``): both copies live in ``.rdata``.
"""

import struct

from undetected_firefox.patch import MARIONETTE_CID, REMOTE_AGENT_CID

REGISTRY_BLOB = (
    b"\x00m-devtools\x00@mozilla.org/devtools/startup-clh;1\x00"
    b"m-marionette\x00" + MARIONETTE_CID + b"\x00"
    b"m-remote\x00" + REMOTE_AGENT_CID + b"\x00m-sps\x00"
)

ADJACENT_LITERALS = (
    b"\x00@mozilla.org/addon-web-api/manager;1\x00"
    + MARIONETTE_CID
    + b"\x00"
    + REMOTE_AGENT_CID
    + b"\x00"
)

SPLIT_LITERAL_A = (
    b"\x00AbridgedCerts: Brotli Decoder failed\x00" + MARIONETTE_CID + b"\x00padding\x00"
)
SPLIT_LITERAL_B = b"\x00XPCOM shutdown notification\x00" + REMOTE_AGENT_CID + b"\x00last-resort\x00"


def build_elf(*, split_literals: bool = True) -> bytes:
    """ELF64 little-endian with one SHF_STRINGS .rodata holding both copies."""
    literals = (
        SPLIT_LITERAL_A + b"\x00" * 512 + SPLIT_LITERAL_B if split_literals else ADJACENT_LITERALS
    )
    text = b"\x90" * 64
    rodata = literals + b"\x00" * 64 + REGISTRY_BLOB
    shstrtab = b"\x00.shstrtab\x00.text\x00.rodata\x00"

    ehsize, shentsize = 64, 64
    text_off = ehsize
    rodata_off = text_off + len(text)
    shstrtab_off = rodata_off + len(rodata)
    shoff = shstrtab_off + len(shstrtab)

    header = bytearray(ehsize)
    header[0:4] = b"\x7fELF"
    header[4] = 2  # ELFCLASS64
    header[5] = 1  # ELFDATA2LSB
    header[6] = 1  # EV_CURRENT
    struct.pack_into("<HH", header, 16, 3, 62)  # ET_DYN, EM_X86_64
    struct.pack_into("<I", header, 20, 1)
    struct.pack_into("<Q", header, 0x28, shoff)
    struct.pack_into("<HHH", header, 0x3A, shentsize, 4, 3)

    def section(name_off, sh_type, flags, offset, size):
        return struct.pack("<IIQQQQIIQQ", name_off, sh_type, flags, 0, offset, size, 0, 0, 1, 0)

    SHT_NULL, SHT_PROGBITS, SHT_STRTAB = 0, 1, 3
    SHF_ALLOC, SHF_EXECINSTR, SHF_MERGE, SHF_STRINGS = 0x2, 0x4, 0x10, 0x20
    sections = b"".join(
        [
            section(0, SHT_NULL, 0, 0, 0),
            section(
                shstrtab.index(b".text"),
                SHT_PROGBITS,
                SHF_ALLOC | SHF_EXECINSTR,
                text_off,
                len(text),
            ),
            # This is the load-bearing detail: the real .rodata carries
            # SHF_STRINGS and holds the registry blob as well.
            section(
                shstrtab.index(b".rodata"),
                SHT_PROGBITS,
                SHF_ALLOC | SHF_MERGE | SHF_STRINGS,
                rodata_off,
                len(rodata),
            ),
            section(shstrtab.index(b".shstrtab"), SHT_STRTAB, 0, shstrtab_off, len(shstrtab)),
        ]
    )
    return bytes(header) + text + rodata + shstrtab + sections


def build_pe(*, split_literals: bool = True) -> bytes:
    """PE32+ with both copies in .rdata."""
    literals = (
        SPLIT_LITERAL_A + b"\x00" * 256 + SPLIT_LITERAL_B if split_literals else ADJACENT_LITERALS
    )
    rdata = literals + b"\x00" * 32 + REGISTRY_BLOB
    text = b"\x90" * 64

    pe_off = 0x80
    opt_size = 240
    table_off = pe_off + 24 + opt_size
    headers_size = table_off + 2 * 40
    text_off = (headers_size + 0x1FF) & ~0x1FF
    rdata_off = text_off + ((len(text) + 0x1FF) & ~0x1FF)
    total = rdata_off + ((len(rdata) + 0x1FF) & ~0x1FF)

    out = bytearray(total)
    out[0:2] = b"MZ"
    struct.pack_into("<I", out, 0x3C, pe_off)
    out[pe_off : pe_off + 4] = b"PE\x00\x00"
    struct.pack_into("<HH", out, pe_off + 4, 0x8664, 2)  # machine, nsections
    struct.pack_into("<H", out, pe_off + 20, opt_size)
    struct.pack_into("<H", out, pe_off + 24, 0x20B)  # PE32+

    def put_section(index, name, offset, size, characteristics):
        base = table_off + index * 40
        out[base : base + 8] = name.ljust(8, b"\x00")
        struct.pack_into("<IIII", out, base + 8, size, 0x1000 * (index + 1), size, offset)
        struct.pack_into("<I", out, base + 36, characteristics)

    put_section(0, b".text", text_off, len(text), 0x60000020)  # CODE|EXECUTE|READ
    put_section(1, b".rdata", rdata_off, len(rdata), 0x40000040)  # INITIALIZED|READ
    out[text_off : text_off + len(text)] = text
    out[rdata_off : rdata_off + len(rdata)] = rdata
    return bytes(out)


def _build_macho_thin(cputype: int) -> bytes:
    """Mach-O 64 with __TEXT,__cstring literals and a __TEXT,__const registry."""
    cstring = ADJACENT_LITERALS
    const = REGISTRY_BLOB
    text = b"\x90" * 64

    ncmds = 1
    seg_size = 72 + 3 * 80
    header_size = 32 + seg_size
    text_off = header_size
    cstring_off = text_off + len(text)
    const_off = cstring_off + len(cstring)
    total = const_off + len(const)

    out = bytearray(total)
    struct.pack_into("<IiiIIII", out, 0, 0xFEEDFACF, cputype, 0, 6, ncmds, seg_size, 0)

    struct.pack_into("<II", out, 32, 0x19, seg_size)  # LC_SEGMENT_64
    out[40:56] = b"__TEXT".ljust(16, b"\x00")
    struct.pack_into("<I", out, 32 + 64, 3)  # nsects

    S_CSTRING_LITERALS = 0x2
    S_ATTR_PURE_INSTRUCTIONS = 0x80000000
    for index, (name, offset, size, flags) in enumerate(
        [
            (b"__text", text_off, len(text), S_ATTR_PURE_INSTRUCTIONS),
            (b"__cstring", cstring_off, len(cstring), S_CSTRING_LITERALS),
            (b"__const", const_off, len(const), 0),
        ]
    ):
        base = 32 + 72 + index * 80
        out[base : base + 16] = name.ljust(16, b"\x00")
        out[base + 16 : base + 32] = b"__TEXT".ljust(16, b"\x00")
        struct.pack_into("<QQ", out, base + 32, 0x1000 * (index + 1), size)
        struct.pack_into("<I", out, base + 48, offset)
        struct.pack_into("<I", out, base + 64, flags)

    out[text_off : text_off + len(text)] = text
    out[cstring_off : cstring_off + len(cstring)] = cstring
    out[const_off : const_off + len(const)] = const
    return bytes(out)


def build_macho_fat() -> bytes:
    """Universal binary with x86_64 and arm64 slices, as macOS Firefox ships."""
    CPU_X86_64, CPU_ARM64 = 0x01000007, 0x0100000C
    slices = [_build_macho_thin(CPU_X86_64), _build_macho_thin(CPU_ARM64)]
    align = 0x4000
    header_size = 8 + len(slices) * 20
    offsets = []
    cursor = (header_size + align - 1) // align * align
    for image in slices:
        offsets.append(cursor)
        cursor = (cursor + len(image) + align - 1) // align * align

    out = bytearray(cursor)
    struct.pack_into(">II", out, 0, 0xCAFEBABE, len(slices))
    for index, (image, offset) in enumerate(zip(slices, offsets, strict=True)):
        cputype = CPU_X86_64 if index == 0 else CPU_ARM64
        struct.pack_into(">iiIII", out, 8 + index * 20, cputype, 0, offset, len(image), 14)
        out[offset : offset + len(image)] = image
    return bytes(out)
