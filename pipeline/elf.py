"""Read-only data of an ELF file, taken from its program headers."""
from __future__ import annotations

import struct
from pathlib import Path

_PT_LOAD = 1
_PF_W = 2


def read_only_segments(path: Path, shift: int = 0) -> list[tuple[int, bytes]]:
    """Return (address, content) of each loaded segment the program cannot write.

    ``shift`` is added to the addresses, for files analysed at another base.
    Anything that is not an ELF file has no known read-only data.
    """
    data = path.read_bytes()
    if data[:4] != b"\x7fELF":
        return []
    is_64bit = data[4] == 2
    endian = "<" if data[5] == 1 else ">"
    table, = struct.unpack_from(endian + ("Q" if is_64bit else "I"), data, 32 if is_64bit else 28)
    entry_size, count = struct.unpack_from(endian + "HH", data, 54 if is_64bit else 42)

    segments = []
    for index in range(count):
        entry = table + index * entry_size
        if is_64bit:
            kind, flags, offset, address, _, size = struct.unpack_from(endian + "IIQQQQ", data, entry)
        else:
            kind, offset, address, _, size, _, flags = struct.unpack_from(endian + "7I", data, entry)
        if kind == _PT_LOAD and not flags & _PF_W:
            segments.append((address + shift, data[offset:offset + size]))
    return segments
