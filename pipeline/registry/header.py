from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path

from pipeline.c_source import strip_non_code
from pipeline.paths import (
    GLOBALS_HEADER_FILENAME,
    MACROS_HEADER_FILENAME,
    STUB_HEADER_FILENAME,
    SYSROOT,
    TYPES_HEADER_FILENAME,
)

_TYPE_SIZE = {
    "char": 1, "uchar": 1, "byte": 1, "bool": 1, "_BYTE": 1,
    "undefined": 1, "undefined1": 1, "int8_t": 1, "uint8_t": 1,
    "short": 2, "ushort": 2, "word": 2, "_WORD": 2,
    "undefined2": 2, "int16_t": 2, "uint16_t": 2,
    "int": 4, "uint": 4, "long": 4, "ulong": 4, "float": 4, "dword": 4, "_DWORD": 4,
    "undefined4": 4, "int32_t": 4, "uint32_t": 4, "code": 4,
    "longlong": 8, "ulonglong": 8, "double": 8, "qword": 8, "_QWORD": 8,
    "undefined8": 8, "int64_t": 8, "uint64_t": 8,
}

_ARRAY_RE = re.compile(r"^(.*?)\s*\[\s*(\d+)\s*\]$")


def _sizeof(type_str: str) -> int | None:
    type_str = type_str.strip()
    array = _ARRAY_RE.match(type_str)
    if array:
        elem = _sizeof(array.group(1))
        return elem * int(array.group(2)) if elem is not None else None
    if "(*)" in type_str or type_str.endswith("*"):
        return 4
    return _TYPE_SIZE.get(type_str.rstrip())


def _field_decl(type_str: str, name: str) -> str:
    type_str = type_str.strip()
    if "(*)" in type_str:
        return type_str.replace("(*)", f"(*{name})", 1)
    array = _ARRAY_RE.match(type_str)
    if array:
        return f"{array.group(1).strip()} {name}[{array.group(2)}]"
    if type_str.endswith("[]"):
        return f"{type_str[:-2].strip()} {name}[1]"
    return f"{type_str} {name}"


def _value_struct_deps(entry: dict) -> set[str]:
    deps: set[str] = set()
    for field in entry.get("fields", []):
        type_str = field["type"].strip()
        array = _ARRAY_RE.match(type_str)
        if array:
            type_str = array.group(1).strip()
        if type_str.endswith("*"):
            continue
        match = re.fullmatch(r"struct\s+(\w+)", type_str)
        if match:
            deps.add(match.group(1))
    return deps


def _topo_order(structs: dict[str, dict]) -> list[str]:
    order: list[str] = []
    seen: set[str] = set()

    def visit(name: str, stack: set[str]) -> None:
        if name in seen or name not in structs or name in stack:
            return
        stack.add(name)
        for dep in sorted(_value_struct_deps(structs[name])):
            visit(dep, stack)
        stack.discard(name)
        seen.add(name)
        order.append(name)

    for name in sorted(structs):
        visit(name, set())
    return order


def _render_struct(name: str, entry: dict) -> str:
    fields = entry.get("fields") or []
    lines = [f"struct {name} {{"]
    cursor = 0
    pad = 0
    for field in fields:
        offset = field["offset"]
        if offset > cursor:
            lines.append(f"    unsigned char _pad{pad}[{offset - cursor}];")
            pad += 1
            cursor = offset
        elif offset < cursor:
            lines.append(f"    /* WARNING: field {field['name']} at offset 0x{offset:x} overlaps the previous field (cursor 0x{cursor:x}); review manually */")
            cursor = offset
        lines.append(f"    {_field_decl(field['type'], field['name'])};  /* +0x{offset:x} */")
        size = field.get("size") or _sizeof(field["type"]) or 0
        cursor = offset + size
    total = entry.get("size") or 0
    if total > cursor:
        lines.append(f"    unsigned char _pad_end[{total - cursor}];")
    lines.append("};")
    return "\n".join(lines)


# Library structs that Ghidra may name. Only used for the typedefs: whether a
# struct already has a definition is read from the headers themselves.
STANDARD_LIB_STRUCTS: frozenset[str] = frozenset({
    # <sys/stat.h>
    "stat", "stat64", "statvfs", "statvfs64",
    # <netinet/in.h>
    "sockaddr_in", "sockaddr_in6", "in_addr", "in6_addr",
    "ip_mreq", "ipv6_mreq", "in_pktinfo",
    # <sys/socket.h>
    "sockaddr", "sockaddr_storage", "sockaddr_un", "sockaddr_dl",
    "linger", "msghdr", "cmsghdr", "iovec",
    # <sys/time.h>
    "timeval", "timezone", "itimerval",
    # <time.h>
    "tm", "timespec", "itimerspec", "tms",
    # <sys/select.h>
    "fd_set",
    # <signal.h>
    "sigaction", "siginfo", "siginfo_t", "sigevent", "sigevent_t",
    # <pwd.h>
    "passwd",
    # <netdb.h>
    "addrinfo", "hostent", "servent", "protoent", "netent",
    # <sys/wait.h> / <sys/resource.h>
    "rusage", "rlimit", "rlimit64",
    # <sys/file.h> (defensive — not currently #included in stubs.h)
    "flock", "flock64",
    # <shadow.h> (defensive — not currently #included in stubs.h)
    "spwd",
    # <dirent.h>
    "dirent", "dirent64",
    # <sys/utsname.h>
    "utsname",
    # <sys/uio.h> (overlap with <sys/socket.h>)
    # already covered: iovec, msghdr
    # <poll.h>
    "pollfd",
    # <sys/epoll.h>
    "epoll_event",
    # <sys/mman.h>
    # (no struct names commonly reconstructed)
    # <termios.h>
    "termios", "termios2", "winsize",
    # <net/if.h>
    "ifreq", "ifconf", "ifaddrs",
    # <sys/sem.h> / <sys/shm.h> / <sys/msg.h>
    "sembuf", "shmid_ds", "msqid_ds",
    # <sched.h>
    "sched_param",
})

# Names that the C library also uses for a function, a variable or a typedef.
_NOT_TAG_ONLY = frozenset({
    "stat", "stat64", "statvfs", "statvfs64", "sigaction", "flock", "timezone",
    "fd_set", "siginfo_t", "sigevent_t",
})


@lru_cache(maxsize=1)
def _header_structs() -> frozenset[str]:
    """Names of the structs that the bundled library headers define."""
    text = "\n".join(path.read_text(encoding="utf-8") for path in SYSROOT.rglob("*.h"))
    return frozenset(re.findall(r"\bstruct\s+(\w+)\s*\{", strip_non_code(text)))


def render_types_header(structs: dict[str, dict]) -> str:
    body = [
        "#ifndef RECOPILOT_TYPES_H",
        "#define RECOPILOT_TYPES_H",
        "",
        f'#include "{STUB_HEADER_FILENAME}"',
        f'#include "{MACROS_HEADER_FILENAME}"',
        "",
        "/* Auto-generated from StructRegistry; offset-anchored, padding reproduces the layout. */",
        "/* Structs that the library headers included by stubs.h define are skipped here. */",
        "",
    ]
    body.append("/* Ghidra writes library structs without the struct keyword. */")
    body += [f"typedef struct {n} {n};" for n in sorted(STANDARD_LIB_STRUCTS - _NOT_TAG_ONLY)]
    body.append("")
    provided = _header_structs()
    if not structs:
        body.append("/* (no reconstructed structs yet) */")
    else:
        skipped = [name for name in sorted(structs) if name in provided]
        for name in sorted(structs):
            if name in provided:
                continue
            body.append(f"struct {name};")
        if skipped:
            body.append("")
            body.append(
                "/* Skipped (provided by standard headers in stubs.h via #include): "
                + ", ".join(skipped)
                + " */"
            )
        body.append("")
        for name in _topo_order(structs):
            if name in provided:
                continue
            body.append(_render_struct(name, structs[name]))
            body.append("")
    body += [f'#include "{GLOBALS_HEADER_FILENAME}"', "", "#endif /* RECOPILOT_TYPES_H */", ""]
    return "\n".join(body)


def _write_header(codeql_dir: Path, filename: str, content: str) -> Path:
    codeql_dir.mkdir(parents=True, exist_ok=True)
    path = codeql_dir / filename
    path.write_text(content, encoding="utf-8")
    return path


def write_types_header(codeql_dir: Path, structs: dict[str, dict]) -> Path:
    return _write_header(codeql_dir, TYPES_HEADER_FILENAME, render_types_header(structs))


def render_macros_header(entries: dict[str, dict]) -> str:
    body = ["#ifndef RECOPILOT_MACROS_H", "#define RECOPILOT_MACROS_H", ""]
    constants = sorted(
        (e for e in entries.values() if e["kind"] == "constant" and e.get("value")),
        key=lambda e: e["canonical_name"],
    )
    if not constants:
        body.append("/* No constants reconstructed yet. */")
    else:
        body.append("/* Auto-generated from NamingRegistry (kind=constant). */")
        body.append("")
        seen: set[str] = set()
        for entry in constants:
            name = entry["canonical_name"]
            if name in seen:
                continue
            seen.add(name)
            body.append(f"#define {name} {entry['value']}")
    body += ["", "#endif /* RECOPILOT_MACROS_H */", ""]
    return "\n".join(body)


def write_macros_header(codeql_dir: Path, entries: dict[str, dict]) -> Path:
    return _write_header(codeql_dir, MACROS_HEADER_FILENAME, render_macros_header(entries))


# Ghidra labels unnamed data <prefix>_<address>; these prefixes label code.
_DATA_LABEL_RE = re.compile(
    r"\b(?!(?:thunk_)?FUN_|LAB_|SUB_|switchD_|caseD_)\w+_[0-9a-f]{8}\b(?!\s*\()"
)


def _type_from_use(name: str, code: str) -> str:
    """Type that lets the uses of a global parse when nothing better is known."""
    if re.search(rf"\(\*{name}\)\s*\(", code):
        return "code *"
    if re.search(rf"\*{name}\b|\b{name}\[", code):
        return "undefined4 *"
    return "uint32_t"


def render_globals_header(entries: dict[str, dict], code: str = "") -> str:
    """Declare the registered globals and every data label left in ``code``."""
    macros = {e["canonical_name"] for e in entries.values() if e["kind"] == "constant" and e.get("value")}
    types = {
        e["canonical_name"]: e.get("inferred_type") or ""
        for e in entries.values()
        if e["kind"] != "function" and e["canonical_name"] not in macros
    }
    for label in _DATA_LABEL_RE.findall(strip_non_code(code)):
        types.setdefault(label, "")

    body = ["#ifndef RECOPILOT_GLOBALS_H", "#define RECOPILOT_GLOBALS_H", ""]
    if not types:
        body.append("/* No globals reconstructed yet. */")
    else:
        body.append("/* Auto-generated from NamingRegistry and leftover Ghidra data labels. */")
        body.append("")
        for name, type_str in sorted(types.items()):
            trailer = "" if type_str else "  /* type unknown */"
            decl = _field_decl(type_str or _type_from_use(name, code), name)
            body.append(f"extern {decl};{trailer}")
    body += ["", "#endif /* RECOPILOT_GLOBALS_H */", ""]
    return "\n".join(body)


def write_globals_header(codeql_dir: Path, entries: dict[str, dict], code: str = "") -> Path:
    return _write_header(codeql_dir, GLOBALS_HEADER_FILENAME, render_globals_header(entries, code))
