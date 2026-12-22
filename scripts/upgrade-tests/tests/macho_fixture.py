"""Byte-built fixtures for the native helper preflight, never launched.

The layouts follow Apple's <mach-o/loader.h> and `otool -l`: Xcode's arm64
swift-plugin-server uses LC_BUILD_VERSION with Swift metadata after __text;
the Intel Rust toolchain's rustc uses LC_VERSION_MIN_MACOSX. Both map the
header at the start of __TEXT and put LC_MAIN inside __TEXT,__text, not
necessarily at the start of the section. Only the preflight layout is modeled.
"""

import struct

ARM64 = 0x0100000C
X86_64 = 0x01000007
TEXT_VM = 0x100000000
TEXT_OFFSET = 0x800
ENTRY_OFFSET = TEXT_OFFSET + 8


def macho_bytes(arch="arm64", *, filetype=2, fat=False, tag=b"", change=None):
    if fat:
        return struct.pack(">II", 0xCAFEBABE, 1) + bytes(28)
    arm = arch == "arm64"
    page = 0x4000 if arm else 0x1000

    def section(name, offset, size, flags):
        return struct.pack("<16s16sQQ8I", name, b"__TEXT", TEXT_VM + offset,
                           size, offset, 2, 0, 0, flags, 0, 0, 0)

    def segment(name, vmaddr, vmsize, offset, size, prot, *sections):
        return struct.pack("<II16s4Q4I", 0x19, 72 + 80 * len(sections), name,
                           vmaddr, vmsize, offset, size, prot, prot,
                           len(sections), 0) + b"".join(sections)

    def load_path(cmd, path, dylib=False):
        fields = struct.pack("<4I", 24, 0, 0, 0) if dylib else struct.pack("<I", 12)
        size = (8 + len(fields) + len(path) + 8) & ~7  # include NUL and alignment
        return struct.pack("<II", cmd, size) + (fields + path).ljust(size - 8, b"\0")

    text = section(b"__text", TEXT_OFFSET, 16, 0x80000400)
    metadata = section(b"__swift5_entry", TEXT_OFFSET + 16, 8, 0)
    commands = {
        "pagezero": segment(b"__PAGEZERO", 0, TEXT_VM, 0, 0, 0),
        "text": segment(b"__TEXT", TEXT_VM, page, 0, page, 5,
                        *((text, metadata) if arm else (text,))),
        "linkedit": segment(b"__LINKEDIT", TEXT_VM + page, page, page, 8, 1),
        "platform": (struct.pack("<8I", 0x32, 32, 1, 0xC0000, 0xF0000, 1, 3, 0)
                     if arm else struct.pack("<4I", 0x24, 16, 0xC0000, 0xF0000)),
        "dylinker": load_path(0xE, b"/usr/lib/dyld"),
        "dylib": load_path(0xC, b"/usr/lib/libSystem.B.dylib", dylib=True),
        "main": struct.pack("<IIQQ", 0x80000028, 24, ENTRY_OFFSET, 0),
        "function_starts": struct.pack("<4I", 0x26, 16, page, 8),
    }
    if change is not None:
        change(commands)
    table = b"".join(commands.values())
    header = struct.pack("<8I", 0xFEEDFACF, ARM64 if arm else X86_64,
                         0 if arm else 3, filetype, len(commands), len(table), 0x200085, 0)
    code = (bytes.fromhex("1f2003d5 1f2003d5 00008052 c0035fd6") if arm
            else b"\x90" * 8 + b"\x31\xc0\xc3" + b"\x90" * 5)
    # The fixture label keeps the manifest digests distinct without changing the layout.
    return ((header + table).ljust(TEXT_OFFSET, b"\0") + code + tag).ljust(page, b"\0") + (
        b"\x88\x10" + bytes(6)  # ULEB128 offset of the first function, then terminator
    )
