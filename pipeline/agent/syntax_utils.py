"""Syntax checking of exported C sources with a local C compiler.

Every check compiles one in-memory translation unit: the function file with the
generated ``recopilot_*.h`` headers inlined. Forward declarations (and, during
review, struct layouts) come from the current state rather than from headers on
disk, which are only rewritten once the review has finished.

Linux libc headers are required. When the compiler has none (e.g. MinGW on
Windows) the bundled declarations in ``pipeline/codeql/sysroot`` are used.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from pipeline.codeql.builder import render_decls_header
from pipeline.codeql.stubs import STUB_HEADER
from pipeline.paths import (
    DECLS_HEADER_FILENAME,
    GLOBALS_HEADER_FILENAME,
    MACROS_HEADER_FILENAME,
    STUB_HEADER_FILENAME,
    SYSROOT,
    TYPES_HEADER_FILENAME,
)
from pipeline.registry.header import render_types_header

_TIMEOUT_SECONDS = 30
_SWEEP_WORKERS = 8
_COMPILERS = ("gcc", "clang", "cc")
_DISK_HEADERS = (
    STUB_HEADER_FILENAME,
    MACROS_HEADER_FILENAME,
    GLOBALS_HEADER_FILENAME,
    TYPES_HEADER_FILENAME,
)
# Decompiled C mixes ints and pointers freely. CodeQL accepts that, and so did
# compilers before GCC 14 / Clang 16, so only report what breaks parsing.
_FLAGS = (
    "-fsyntax-only",
    "-std=gnu11",
    "-Wno-implicit-function-declaration",
    "-Wno-implicit-int",
    "-Wno-int-conversion",
    "-Wno-incompatible-pointer-types",
    "-Wno-incompatible-function-pointer-types",
    "-Wno-return-mismatch",
    "-Wno-return-type",
)
_INCLUDE_RE = re.compile(r'\s*#\s*include\s+"([^"]+)"')
_ERROR_RE = re.compile(r"^(?P<file>.+?):\d+(?::\d+)?: (?P<fatal>fatal )?error: ")
_MISSING_HEADER_RE = re.compile(r"No such file or directory|file not found")


@dataclass(frozen=True)
class SyntaxResult:
    """Outcome of one check; a check that could not run is never a pass.

    status: ok | errors | timeout | unavailable. ``errors`` are located in the
    function file, ``header_errors`` in the generated headers shared by all files.
    """

    status: str
    errors: tuple[str, ...] = ()
    header_errors: tuple[str, ...] = ()
    detail: str = ""


# The call check wants the conversions that the syntax check ignores.
_CALL_FLAGS = (
    "-fsyntax-only",
    "-std=gnu11",
    "-Wno-error=int-conversion",
    "-Wno-error=incompatible-pointer-types",
)
_CALL_RE = re.compile(
    r"^(?P<file>.+?):(?P<line>\d+)(?::\d+)?: (?:warning|error): "
    r"(?P<text>.*\b(?:arguments?|parameter)\b.*)$"
)


def _compile(
    command: tuple[str, ...], source: str, flags: tuple[str, ...] = _FLAGS
) -> subprocess.CompletedProcess:
    return subprocess.run(
        [*command, *flags, "-x", "c", "-"],
        input=source,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=_TIMEOUT_SECONDS,
        # Error parsing relies on untranslated diagnostics.
        env={**os.environ, "LC_ALL": "C", "LANGUAGE": "C"},
    )


@lru_cache(maxsize=1)
def find_compiler() -> tuple[tuple[str, ...] | None, str]:
    """Return (command prefix, "") for a compiler that accepts the stub header.

    Native headers are preferred, then the bundled sysroot. Returns
    (None, reason) when no combination works.
    """
    reason = "no C compiler found (tried " + ", ".join(_COMPILERS) + ")"
    for name in _COMPILERS:
        path = shutil.which(name)
        if path is None:
            continue
        for extra in ((), ("-nostdinc", "-isystem", str(SYSROOT))):
            command = (path, *extra)
            try:
                result = _compile(command, STUB_HEADER)
            except (OSError, subprocess.TimeoutExpired) as exc:
                reason = f"{name} failed to run: {exc}"
                continue
            if result.returncode == 0:
                return command, ""
            lines = [line for line in result.stderr.splitlines() if _ERROR_RE.match(line)]
            reason = f"{name} cannot compile the stub header: {(lines or ['unknown error'])[0]}"
    return None, reason


def load_headers(codeql_dir: Path, structs: dict[str, dict] | None = None) -> dict[str, str]:
    """Snapshot the generated headers; ``structs`` overrides the types header."""
    headers = {
        name: (codeql_dir / name).read_text(encoding="utf-8", errors="replace")
        for name in _DISK_HEADERS
        if (codeql_dir / name).is_file()
    }
    if structs is not None:
        headers[TYPES_HEADER_FILENAME] = render_types_header(structs)
    headers[DECLS_HEADER_FILENAME] = render_decls_header(codeql_dir)[0]
    return headers


def _inline_headers(name: str, text: str, headers: dict[str, str], seen: set[str]) -> str:
    """Expand known headers once each, keeping file/line info for diagnostics."""
    out = [f'# 1 "{name}"']
    for number, line in enumerate(text.splitlines(), 1):
        match = _INCLUDE_RE.match(line)
        header = match.group(1) if match else ""
        if header not in headers:
            out.append(line)
            continue
        if header not in seen:
            seen.add(header)
            out.append(_inline_headers(header, headers[header], headers, seen))
        out.append(f'# {number + 1} "{name}"')
    return "\n".join(out)


def _diagnose(
    filename: str, text: str, headers: dict[str, str], flags: tuple[str, ...]
) -> subprocess.CompletedProcess | SyntaxResult:
    """Compile one function file; a SyntaxResult says why it could not be checked."""
    command, reason = find_compiler()
    if command is None:
        return SyntaxResult("unavailable", detail=reason)
    try:
        result = _compile(command, _inline_headers(filename, text, headers, set()) + "\n", flags)
    except subprocess.TimeoutExpired:
        return SyntaxResult("timeout", detail=f"compiler exceeded {_TIMEOUT_SECONDS}s")
    except OSError as exc:
        return SyntaxResult("unavailable", detail=f"compiler failed to run: {exc}")
    for line in map(str.strip, result.stderr.splitlines()):
        match = _ERROR_RE.match(line)
        if match and match.group("fatal") and _MISSING_HEADER_RE.search(line):
            return SyntaxResult("unavailable", detail=f"missing header: {line}")
    return result


def check_calls(
    filename: str, text: str, headers: dict[str, str]
) -> tuple[list[tuple[int, str]], str]:
    """Return ((line, message) per argument mismatch, reason if not checked).

    Mismatches are hints about types, not syntax errors.
    """
    result = _diagnose(filename, text, headers, _CALL_FLAGS)
    if isinstance(result, SyntaxResult):
        return [], result.detail
    matches = map(_CALL_RE.match, result.stderr.splitlines())
    return [(int(m["line"]), m["text"]) for m in matches if m and m["file"] == filename], ""


def check_source(filename: str, text: str, headers: dict[str, str]) -> SyntaxResult:
    """Check one function file given its text and a header snapshot."""
    result = _diagnose(filename, text, headers, _FLAGS)
    if isinstance(result, SyntaxResult):
        return result

    own: list[str] = []
    shared: list[str] = []
    for line in map(str.strip, result.stderr.splitlines()):
        match = _ERROR_RE.match(line)
        if not match:
            continue
        (own if match.group("file") == filename else shared).append(line)
    if own or shared:
        return SyntaxResult("errors", tuple(own), tuple(shared))
    if result.returncode != 0:
        tail = (result.stderr.strip().splitlines() or ["no output"])[-1]
        return SyntaxResult("unavailable", detail=f"compiler exit {result.returncode}: {tail}")
    return SyntaxResult("ok")


def check_all_files(codeql_dir: Path) -> dict:
    """Check every exported function file as it is on disk; JSON-ready report."""
    paths = sorted(codeql_dir.glob("0x*.c"))
    headers = load_headers(codeql_dir)

    def check(path: Path) -> SyntaxResult:
        text = path.read_text(encoding="utf-8", errors="replace")
        return check_source(path.name, text, headers)

    find_compiler()  # resolve once, before the worker threads start
    with ThreadPoolExecutor(max_workers=_SWEEP_WORKERS) as pool:
        results = list(pool.map(check, paths))

    counts = Counter(r.status for r in results)
    unchecked = counts["unavailable"] + counts["timeout"]
    if results and unchecked == len(results):
        status = "unavailable"
    elif counts["errors"]:
        status = "errors"
    elif unchecked:
        status = "incomplete"
    else:
        status = "ok"
    return {
        "status": status,
        "total_files": len(results),
        "unchecked_files": unchecked,
        "files_with_errors": sum(1 for r in results if r.errors),
        "header_errors": list(dict.fromkeys(e for r in results for e in r.header_errors)),
        "details": [
            {"file": p.name, "status": r.status, "errors": list(r.errors), "detail": r.detail}
            for p, r in zip(paths, results)
            if r.errors or r.detail
        ],
    }
