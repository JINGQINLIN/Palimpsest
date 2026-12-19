"""Shared helpers for tool builders (argument validation and cross-file replacement)."""
from __future__ import annotations

import re
from pathlib import Path

from pipeline.agent.session import ReviewSession
from pipeline.paths import GLOBALS_HEADER_FILENAME, MACROS_HEADER_FILENAME


def _require(tool: str, args: list[tuple[str, str]]) -> str:
    """Return an error message if any required argument is empty, else empty string."""
    for name, value in args:
        if not value:
            required = ", ".join(n for n, _ in args)
            return f"{tool} requires '{name}'. Provide all of: {required}."
    return ""


def _replace_across_files(session: ReviewSession, pattern: re.Pattern, replacement: str) -> tuple[int, int]:
    """Apply a regex substitution across all function files in the call graph.

    Writes to BOTH the codeql/src file (node.path) AND the reconstruction
    artifact (node.named_c_path) when the latter exists, so the human-readable
    named.c stays consistent with what CLARIS consumes. Without this mirror
    write, batch_resolve_symbols / rename_symbol would leave named.c with stale
    FUN_ placeholders at call sites and function definitions.

    The generated globals/macros headers declare names used by the sources, so
    they are renamed too. Runs under the source lock; see CallGraph.source_lock.

    Returns (occurrence_count, file_count). file_count counts distinct files
    touched (a node counts once even if both codeql/src and named.c changed).
    """
    occurrences = files = 0

    def rename_in(path: Path | None) -> int:
        if path is None or not path.is_file():
            return 0
        new_text, n = pattern.subn(
            replacement, path.read_text(encoding="utf-8", errors="ignore")
        )
        if n:
            path.write_text(new_text, encoding="utf-8")
        return n

    with session.graph.source_lock:
        nodes = list(session.graph.nodes.values())
        for node in nodes:
            for path in (node.path, node.named_c_path):
                if n := rename_in(path):
                    occurrences += n
                    files += 1
                    session.source_changed(node.addr)
        if nodes:
            for header in (GLOBALS_HEADER_FILENAME, MACROS_HEADER_FILENAME):
                if n := rename_in(nodes[0].path.parent / header):
                    occurrences += n
                    files += 1
    return occurrences, files
