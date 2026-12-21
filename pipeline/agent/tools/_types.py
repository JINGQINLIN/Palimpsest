"""Specialist tool for the Types agent: batch signature checking."""
from __future__ import annotations

import json
import re
from pathlib import Path

from anthropic import beta_tool

from pipeline.agent.session import ReviewSession
from pipeline.agent.syntax_utils import check_calls, load_headers
from pipeline.registry.coherence import (
    check_field_coherence as run_field_coherence,
    format_coherence_violations,
)


def build_types_tools(session: ReviewSession, codeql_dir: Path) -> list:
    """Build types-specific tools."""

    @beta_tool
    def batch_check_signatures(function_names_json: str = "") -> str:
        """Check call-site arguments against the declared parameters of callees.

        Compiles every caller of each function and reports calls whose argument
        types or count do not match the declaration. The compiler cannot tell
        which side is wrong: fix the caller, the callee or a global's type.

        Args:
            function_names_json: JSON array of function names to check,
                e.g. ["handle_http_request", "process_cgi"].

        Returns:
            JSON array of mismatches, each with caller, address, site_line,
            message and snippet. Callers with "unchecked" could not be compiled.
        """
        if not function_names_json or not function_names_json.strip():
            return "error: function_names_json is required"

        try:
            names = json.loads(function_names_json)
        except json.JSONDecodeError as e:
            return f"error: invalid JSON — {e}"
        if not isinstance(names, list):
            return "error: expected a JSON array of function names"
        names = [name.strip() for name in names if isinstance(name, str) and name.strip()]

        graph = session.graph
        registry = session.struct_registry
        findings: list[dict] = []
        callers = {}
        with graph.source_lock:
            for name in names:
                addr = graph.addr_of(name)
                if not addr:
                    findings.append({"callee": name, "error": "function not found in graph"})
                    continue
                callers.update((node.addr, node) for node in graph.callers(addr))
            headers = load_headers(codeql_dir, registry.get_all() if registry else None)
            sources = {addr: graph.read_source(node) for addr, node in callers.items()}

        for addr, node in sorted(callers.items()):
            caller = {"caller": node.name, "address": f"0x{addr}"}
            mismatches, problem = check_calls(node.path.name, sources[addr], headers)
            if problem:
                findings.append({**caller, "unchecked": problem})
            lines = sources[addr].splitlines()
            for lineno, message in mismatches:
                # GCC names the callee; keep messages that do not name one.
                callee = re.search(r"\b(?:of|function) '(\w+)'", message)
                if callee is None or callee[1] in names:
                    findings.append({
                        **caller,
                        "site_line": lineno,
                        "message": message,
                        "snippet": lines[lineno - 1].strip()[:120],
                    })

        if not findings:
            return "No signature mismatches found."
        return json.dumps(findings, ensure_ascii=False, indent=2)

    @beta_tool
    def check_field_coherence(address: str = "") -> str:
        """Check that typed `base->field` / `base.field` exist on the declared struct.

        Use after struct edits or when a function mixes several struct types.
        Unbound bases (no declared struct type) are allowed; clear mismatches
        fail. Prefer bare offsets over inventing a field that is not in
        `get_structs` / `recopilot_types.h`.

        Args:
            address: function address to check.

        Returns:
            Pass/fail summary with violating accesses.
        """
        if not address or not address.strip():
            return "error: address is required"
        node, err = session.node_or_error(address)
        if err:
            return err
        if session.struct_registry is None:
            return "error: struct registry not available"
        text = session.graph.read_source(node)
        report = run_field_coherence(text, session.struct_registry.get_all())
        if report.ok:
            return f"0x{node.addr} ({node.name}): {report.summary()}"
        return (
            f"0x{node.addr} ({node.name}): FAIL\n"
            + format_coherence_violations(report)
            + "\nAction: revert wrong typed fields to bare offsets, or align "
            "the variable's struct type / registry fields so names match."
        )

    return [batch_check_signatures, check_field_coherence]
