"""Specialist tool for the Syntax agent: batch syntax checking."""
from __future__ import annotations

import json
from pathlib import Path

from anthropic import beta_tool

from pipeline.agent.session import ReviewSession
from pipeline.agent.syntax_utils import check_source, load_headers


def build_syntax_tools(session: ReviewSession, codeql_dir: Path) -> list:
    """Build syntax-specific tools."""

    @beta_tool
    def batch_check_syntax(addresses_json: str = "") -> str:
        """Check syntax for multiple files in one call.

        Args:
            addresses_json: JSON array of function addresses to check,
                e.g. ["0x00410880", "0x00410d44"].
                Pass "all" to check every file touched by other agents.

        Returns:
            JSON with passed, failed and unchecked counts, per-file error details,
            and errors located in the shared generated headers. "unchecked" files
            are neither passed nor failed: the checker could not run on them.
        """
        if not addresses_json or not addresses_json.strip():
            return "error: addresses_json is required (or use 'all')"

        graph = session.graph

        if addresses_json.strip().lower() == "all":
            # Check files referenced in session's edit lock
            targets = list(session._edit_lock) if session._edit_lock else []
            if not targets:
                return "no files have been edited by other agents"
        else:
            try:
                targets = json.loads(addresses_json)
            except json.JSONDecodeError as e:
                return f"error: invalid JSON — {e}"
            if not isinstance(targets, list):
                return "error: expected a JSON array of addresses"

        passed = 0
        failed = 0
        unchecked = 0
        errors_list: list[dict] = []
        header_errors: dict[str, None] = {}
        registry = session.struct_registry
        with graph.source_lock:
            headers = load_headers(codeql_dir, registry.get_all() if registry else None)

        for addr in targets:
            if not isinstance(addr, str):
                continue
            node, err = session.node_or_error(addr)
            if err:
                errors_list.append({"address": addr, "error": err})
                failed += 1
                continue

            checked = check_source(node.path.name, graph.read_source(node), headers)
            header_errors.update(dict.fromkeys(checked.header_errors))
            file_errors = checked.errors
            if checked.status in ("timeout", "unavailable"):
                unchecked += 1
                errors_list.append({"address": f"0x{node.addr}", "unchecked": checked.detail})
                continue
            if not file_errors:
                passed += 1
            else:
                failed += 1
                errors_list.append({
                    "address": f"0x{node.addr}",
                    "name": node.name,
                    "file": node.path.name,
                    "error_count": len(file_errors),
                    "errors": file_errors[:5],
                })
            session.record_change({"tool": "batch_check_syntax", "address": f"0x{node.addr}"})

        result = {
            "passed": passed,
            "failed": failed,
            "unchecked": unchecked,
            "header_errors": list(header_errors)[:10],
            "details": errors_list,
        }
        return json.dumps(result, ensure_ascii=False, indent=2)

    return [batch_check_syntax]
