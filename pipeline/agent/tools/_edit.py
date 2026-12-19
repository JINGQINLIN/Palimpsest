"""Modification tools for the agent review loop.

Five tools that let the agent verify syntax, edit/rewrite function bodies, and
rename symbols or structs across the whole code set.
"""
from __future__ import annotations

import re
from pathlib import Path

from anthropic import beta_tool

from pipeline.agent.session import ReviewSession
from pipeline.registry.coherence import (
    check_field_coherence,
    format_coherence_violations,
)
from pipeline.agent.syntax_utils import check_source, load_headers
from pipeline.agent.tools._shared import _replace_across_files, _require
from pipeline.c_source import removed_content
from pipeline.paths import DECLS_HEADER_FILENAME, TYPES_HEADER_FILENAME


def _rejection(before: str, after: str) -> str:
    """Error message if an edit drops something that exists in the binary."""
    removed = removed_content(before, after)
    if not removed:
        return ""
    return (
        "Rejected, nothing was changed: the edit removes "
        + ", ".join(removed)
        + ". Keep every string literal and call exactly as in the binary; "
        "use rename_symbol to rename a function."
    )


def build_edit_tools(
    session: ReviewSession, graph, catalog, codeql_dir: Path
) -> list:
    """Build the 5 modification tools closed over ``session``."""

    @beta_tool
    def check_syntax(address: str = "") -> str:
        """Check that a function file still parses as C.

        Errors in shared headers are listed separately: they cannot be fixed by
        editing this function. "could not run" means neither pass nor failure.

        Args:
            address: function address, e.g. "0xeb08".

        Example output (success)::

            0xeb08 (handle_request): ok.

        Example output (failure)::

            0xeb08 (handle_request): 2 syntax error(s):
            error: expected ';' after expression
            ...
        """
        if err := _require("check_syntax", [("address", address)]):
            return err
        node, err = session.node_or_error(address)
        if err:
            return err
        registry = session.struct_registry
        with graph.source_lock:
            text = graph.read_source(node)
            headers = load_headers(codeql_dir, registry.get_all() if registry else None)
        result = check_source(node.path.name, text, headers)
        label = f"0x{node.addr} ({node.name})"
        if result.status == "ok":
            return f"{label}: ok."
        if result.status != "errors":
            return (
                f"{label}: syntax check could not run ({result.detail}). "
                "This says nothing about the code; do not edit because of it."
            )
        shared = ""
        if result.header_errors:
            shared = (
                f"\n{len(result.header_errors)} error(s) in shared generated headers "
                "(not fixable by editing this function):\n"
                + "\n".join(result.header_errors[:5])
            )
        errors = result.errors
        if not errors:
            return f"{label}: no errors in this function." + shared
        shown = errors[:10]
        more = len(errors) - len(shown)
        suffix = f"\n... ({more} more)" if more else ""
        session.record_change({"tool": "check_syntax", "address": f"0x{node.addr}"})
        return (
            f"{label}: {len(errors)} syntax error(s):\n"
            + "\n".join(shown)
            + suffix
            + shared
        )

    @beta_tool
    def edit_function(address: str = "", old_str: str = "", new_str: str = "") -> str:
        """Exact string replace in one function file (must be unique).

        Edits that drop or alter a string literal or a call are rejected.

        Args:
            address: target function address.
            old_str: text to replace.
            new_str: replacement text.

        Example output::

            Edited 0xeb08 (handle_request).
        """
        if err := _require(
            "edit_function",
            [("address", address), ("old_str", old_str), ("new_str", new_str)],
        ):
            return err
        node, err = session.node_or_error(address)
        if err:
            return err
        with graph.source_lock:
            if err := session.stale_names(new_str):
                return err
            already_owned = session.owns_edit(node.addr)
            if not session.acquire_edit(node.addr):
                return f"0x{node.addr} ({node.name}): locked by another agent — skip."
            text = graph.read_source(node)
            count = text.count(old_str)
            new_text = text.replace(old_str, new_str)
            rejected = _rejection(text, new_text) if count == 1 else ""
            if (count != 1 or rejected) and not already_owned:
                # Nothing was changed, so do not keep other agents out.
                session.release_edit(node.addr)
            if count == 0:
                return "old_str not found; use read_function or get_call_sites to confirm text."
            if count > 1:
                return f"old_str occurs {count} times; add more context."
            if rejected:
                return rejected
            node.path.write_text(new_text, encoding="utf-8")
            # Mirror the edit to the reconstruction artifact so named.c stays
            # consistent with codeql/src. Without this, human-readable named.c
            # would retain the old_str while CLARIS sees the new_str.
            if node.named_c_path and node.named_c_path.is_file():
                named_text = node.named_c_path.read_text(encoding="utf-8", errors="ignore")
                if old_str in named_text:
                    node.named_c_path.write_text(
                        named_text.replace(old_str, new_str), encoding="utf-8"
                    )
            session.source_changed(node.addr)
        session.record_change(
            {"tool": "edit_function", "address": f"0x{node.addr}", "old": old_str, "new": new_str}
        )
        msg = f"Edited 0x{node.addr} ({node.name})."
        if session.struct_registry is not None:
            report = check_field_coherence(new_text, session.struct_registry.get_all())
            if not report.ok:
                msg += (
                    "\nWARNING field coherence — typed `->`/`.` access missing "
                    "on declared struct; prefer bare offsets or fix the type:\n"
                    + format_coherence_violations(report)
                )
        return msg

    @beta_tool
    def rewrite_function(address: str = "", new_code: str = "") -> str:
        """Rewrite a whole function (semantically equivalent; prefer edit_function).

        Rewrites that drop or alter a string literal or a call are rejected.

        Args:
            address: target function address.
            new_code: new full C source for the function.

        Example output::

            Rewrote 0xeb08 (handle_request).
        """
        if err := _require(
            "rewrite_function",
            [("address", address), ("new_code", new_code)],
        ):
            return err
        node, err = session.node_or_error(address)
        if err:
            return err
        includes = [
            line
            for line in (
                f'#include "{TYPES_HEADER_FILENAME}"',
                f'#include "{DECLS_HEADER_FILENAME}"',
            )
            if line not in new_code
        ]
        body = new_code
        if includes:
            body = "\n".join(includes) + "\n\n" + new_code.lstrip()
        if not body.endswith("\n"):
            body += "\n"
        with graph.source_lock:
            if err := session.stale_names(new_code):
                return err
            already_owned = session.owns_edit(node.addr)
            if not session.acquire_edit(node.addr):
                return f"0x{node.addr} ({node.name}): locked by another agent — skip."
            old = graph.read_source(node)
            if rejected := _rejection(old, body):
                if not already_owned:
                    session.release_edit(node.addr)
                return rejected
            node.path.write_text(body, encoding="utf-8")
            # Mirror the rewrite to the reconstruction artifact. rewrite_function
            # replaces the whole file content, so named.c gets the same new body
            # (minus the codeql-specific #include header that named.c does not use).
            if node.named_c_path and node.named_c_path.is_file():
                named_body = new_code
                if not named_body.endswith("\n"):
                    named_body += "\n"
                node.named_c_path.write_text(named_body, encoding="utf-8")
            session.source_changed(node.addr)
        session.record_change(
            {"tool": "rewrite_function", "address": f"0x{node.addr}", "old": old, "new": body}
        )
        msg = f"Rewrote 0x{node.addr} ({node.name})."
        if session.struct_registry is not None:
            report = check_field_coherence(body, session.struct_registry.get_all())
            if not report.ok:
                msg += (
                    "\nWARNING field coherence — typed `->`/`.` access missing "
                    "on declared struct; prefer bare offsets or fix the type:\n"
                    + format_coherence_violations(report)
                )
        return msg

    @beta_tool
    def rename_symbol(old_name: str = "", new_name: str = "") -> str:
        """Rename an identifier across the whole code set (word boundaries).

        Args:
            old_name: existing identifier.
            new_name: new identifier.

        Example output::

            Renamed FUN_0000f550 -> handle_request: 12 hits in 5 files.
        """
        if err := _require("rename_symbol", [("old_name", old_name), ("new_name", new_name)]):
            return err
        if not re.fullmatch(r"[A-Za-z_]\w*", new_name):
            return f"new_name {new_name!r} is not a valid C identifier."
        pattern = re.compile(rf"\b{re.escape(old_name)}\b")
        if old_name == new_name:
            return "old_name equals new_name; nothing to do."
        with graph.source_lock:
            occurrences, files = _replace_across_files(session, pattern, new_name)
            if occurrences == 0:
                return f"Identifier {old_name!r} not found."
            session.retire_name(old_name, new_name)
        session.record_change(
            {"tool": "rename_symbol", "old": old_name, "new": new_name,
             "occurrences": occurrences, "files": files}
        )
        return f"Renamed {old_name} -> {new_name}: {occurrences} hits in {files} files."

    @beta_tool
    def rename_struct(old_name: str = "", new_name: str = "") -> str:
        """Rename or merge a struct type across all .c files.

        Args:
            old_name: existing struct name.
            new_name: target name (merge if it already exists).

        Example output::

            struct struct_1 renamed to struct conn_state: 8 hits in 3 files.
        """
        if err := _require("rename_struct", [("old_name", old_name), ("new_name", new_name)]):
            return err
        if not re.fullmatch(r"[A-Za-z_]\w*", new_name):
            return f"new_name {new_name!r} is not a valid C identifier."
        reg = session.struct_registry
        with graph.source_lock:
            source = reg.lookup(old_name)
            if source is None:
                return f"Struct {old_name!r} not found."
            if old_name == new_name:
                return "old_name equals new_name; nothing to do."

            merging = reg.lookup(new_name) is not None
            if not merging:
                reg.update(
                    name=new_name,
                    fields=source["fields"],
                    size=source.get("size", 0),
                    confidence=source.get("confidence", "medium"),
                    evidence=source.get("evidence", ""),
                    source_file=source.get("source_file", ""),
                )
            reg.delete(old_name)

            pattern = re.compile(rf"\bstruct\s+{re.escape(old_name)}\b")
            occurrences, files = _replace_across_files(session, pattern, f"struct {new_name}")
            session.retire_name(f"struct {old_name}", f"struct {new_name}")
        verb = "merged into" if merging else "renamed to"
        session.record_change(
            {"tool": "rename_struct", "old": old_name, "new": new_name,
             "merged": merging, "code_occurrences": occurrences, "files": files}
        )
        return f"struct {old_name} {verb} struct {new_name}: {occurrences} hits in {files} files."

    return [
        check_syntax,
        edit_function,
        rewrite_function,
        rename_symbol,
        rename_struct,
    ]
