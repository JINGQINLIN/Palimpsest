"""Regression tests: syntax checking, rename/edit exclusion, and the final source check."""
from __future__ import annotations

import io
import json
import re
import subprocess
import threading
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from rich.console import Console

import main as main_module
from pipeline.agent import syntax_utils
from pipeline.agent.catalog import FunctionCatalog
from pipeline.agent.graph import CallGraph
from pipeline.agent.session import ReviewSession
from pipeline.agent.tools._edit import build_edit_tools
from pipeline.agent.tools._explore import build_explore_tools
from pipeline.agent.tools._naming import build_naming_tools
from pipeline.agent.tools._syntax import build_syntax_tools
from pipeline.agent.tools._types import build_types_tools
from pipeline.codeql.stubs import STUB_HEADER, write_stub_header
from pipeline.registry import (
    NamingRegistry,
    StructRegistry,
    write_globals_header,
    write_macros_header,
    write_types_header,
)

INCLUDES = '#include "recopilot_types.h"\n#include "recopilot_decls.h"\n\n'
HAVE_COMPILER = syntax_utils.find_compiler()[0] is not None
needs_compiler = unittest.skipUnless(HAVE_COMPILER, "no usable C compiler")
UNAVAILABLE = patch.object(syntax_utils, "find_compiler", return_value=(None, "no compiler"))


class SourceTestCase(unittest.TestCase):
    """Package with two functions: f (0x1000) and its caller g (0x2000)."""

    sources = {
        "0x00001000_FUN_00001000.c": "int FUN_00001000(int a) {\n  return a;\n}\n",
        "0x00002000_g.c": "int g(void) {\n  return FUN_00001000(g_mode);\n}\n",
    }

    def setUp(self) -> None:
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.package = Path(tmp.name)
        self.src = self.package / "codeql" / "src"
        self.src.mkdir(parents=True)
        (self.package / "reconstruction").mkdir()
        for name, text in self.sources.items():
            (self.src / name).write_text(INCLUDES + text, encoding="utf-8")

        self.registry = NamingRegistry(self.package / "names.sqlite3")
        self.addCleanup(self.registry.close)
        self.registry.update(symbol="DAT_00009000", canonical_name="g_mode", kind="global_var",
                             inferred_type="int", confidence="high", evidence="")
        self.structs = StructRegistry(self.package / "structs.sqlite3")
        self.addCleanup(self.structs.close)
        self.structs.update(name="ctx", fields=[{"offset": 0, "name": "fd", "type": "int", "size": 4}])
        entries = self.registry.get_all()
        write_stub_header(self.src)
        write_macros_header(self.src, entries)
        write_globals_header(self.src, entries)
        write_types_header(self.src, self.structs.get_all())

        graph = CallGraph(self.src)
        catalog = FunctionCatalog(graph, self.package)
        self.session = ReviewSession(graph=graph, catalog=catalog, registry=self.registry,
                                     struct_registry=self.structs)
        built = (
            build_edit_tools(self.session, graph, catalog, self.src)
            + build_explore_tools(self.session, graph, catalog, self.src)
            + build_naming_tools(self.session)
            + build_syntax_tools(self.session, self.src)
            + build_types_tools(self.session, self.src)
        )
        self.tools = {tool.name: tool.func for tool in built}

    def call(self, name: str, *args: str) -> str:
        return self.tools[name](*args)

    def close_thread_connections(self) -> None:
        """Worker threads own their SQLite connections; Windows needs them closed."""
        self.registry.close()
        self.structs.close()

    def call_as(self, agent: str, name: str, *args: str) -> str:
        result: list[str] = []

        def work() -> None:
            self.session.set_agent(agent)
            result.append(self.call(name, *args))
            self.close_thread_connections()

        thread = threading.Thread(target=work)
        thread.start()
        thread.join()
        return result[0]

    def text(self, prefix: str) -> str:
        return next(self.src.glob(f"{prefix}_*.c")).read_text(encoding="utf-8")


@needs_compiler
class SyntaxCheckTests(SourceTestCase):
    def test_bundled_sysroot_compiles_the_stub_header(self) -> None:
        path = syntax_utils.find_compiler()[0][0]
        command = (path, "-nostdinc", "-isystem", str(syntax_utils.SYSROOT))
        result = syntax_utils._compile(command, STUB_HEADER)
        self.assertEqual((result.returncode, result.stderr), (0, ""))

    def test_valid_and_broken_code_are_told_apart(self) -> None:
        self.assertTrue(self.call("check_syntax", "0x1000").endswith("ok."))
        self.call("edit_function", "0x1000", "return a;", "return a")
        message = self.call("check_syntax", "0x1000")
        self.assertIn("syntax error(s)", message)
        self.assertIn("0x00001000_FUN_00001000.c:5:", message)  # real file and line

    def test_decompiler_style_conversions_are_not_errors(self) -> None:
        self.call("rewrite_function", "0x1000",
                  "int FUN_00001000(int a) { char *p = a; unknown_fn(p); return p; }")
        self.assertTrue(self.call("check_syntax", "0x1000").endswith("ok."))

    def test_ghidra_bool_is_known(self) -> None:
        self.call("rewrite_function", "0x1000", "bool FUN_00001000(int a) { return a ? true : false; }")
        self.assertTrue(self.call("check_syntax", "0x1000").endswith("ok."))

    def test_signature_edit_is_not_reported_as_conflicting_with_old_declaration(self) -> None:
        self.call("check_syntax", "0x1000")
        self.call("edit_function", "0x1000", "int FUN_00001000(int a)", "char *FUN_00001000(int a, int b)")
        self.assertTrue(self.call("check_syntax", "0x1000").endswith("ok."))

    def test_renames_are_visible_to_the_checker_before_headers_are_rewritten(self) -> None:
        self.call("rewrite_function", "0x1000",
                  "int FUN_00001000(int a) { struct ctx *c = a; return c->fd; }")
        self.call("rename_struct", "ctx", "conn")
        self.call("rename_symbol", "g_mode", "g_run_mode")
        self.assertTrue(self.call("check_syntax", "0x1000").endswith("ok."))
        self.assertTrue(self.call("check_syntax", "0x2000").endswith("ok."))

    def test_header_errors_are_not_blamed_on_the_function(self) -> None:
        self.structs.update(name="bad", fields=[{"offset": 0, "name": "x", "type": "no_such_t", "size": 4}])
        message = self.call("check_syntax", "0x1000")
        self.assertIn("no errors in this function", message)
        self.assertIn("shared generated headers", message)
        batch = json.loads(self.call("batch_check_syntax", '["0x1000", "0x2000"]'))
        self.assertEqual((batch["passed"], batch["failed"]), (2, 0))
        self.assertTrue(batch["header_errors"])


class SyntaxUnavailableTests(SourceTestCase):
    def test_missing_compiler_is_neither_pass_nor_failure(self) -> None:
        with UNAVAILABLE:
            message = self.call("check_syntax", "0x1000")
            batch = json.loads(self.call("batch_check_syntax", '["0x1000"]'))
            report = syntax_utils.check_all_files(self.src)
        self.assertIn("could not run (no compiler)", message)
        self.assertEqual((batch["passed"], batch["failed"], batch["unchecked"]), (0, 0, 1))
        self.assertEqual((report["status"], report["unchecked_files"]), ("unavailable", 2))

    @needs_compiler
    @needs_compiler
    def test_call_mismatches_are_found_without_becoming_syntax_errors(self) -> None:
        self.assertIn("No signature mismatches", self.call("batch_check_signatures", '["FUN_00001000"]'))
        body = """int g(char *text) {
  strlen(5);
  FUN_00001000(FUN_00001000(1) + FUN_00001000(text));
  return FUN_00001000(g_mode,
                      text);
}
"""
        path = next(self.src.glob("0x00002000_*.c"))
        path.write_text(INCLUDES + body, encoding="utf-8")
        found = json.loads(self.call("batch_check_signatures", '["FUN_00001000", "nothing"]'))
        self.assertEqual(found[0], {"callee": "nothing", "error": "function not found in graph"})
        self.assertEqual([f["snippet"][:6] for f in found[1:]], ["FUN_00", "return"])
        path.write_text(INCLUDES + body.replace(",\n                      text", ""), encoding="utf-8")
        self.assertIn(": ok.", self.call("check_syntax", "0x2000"))
        with UNAVAILABLE:
            self.assertIn("unchecked", self.call("batch_check_signatures", '["FUN_00001000"]'))

    def test_timeout_is_reported_as_timeout(self) -> None:
        with patch.object(syntax_utils, "_compile", side_effect=subprocess.TimeoutExpired("gcc", 30)):
            result = syntax_utils.check_source("x.c", "int x;", {})
        self.assertEqual(result.status, "timeout")

    @needs_compiler
    def test_missing_system_header_is_an_environment_problem(self) -> None:
        result = syntax_utils.check_source("x.c", "#include <no_such_header.h>\n", {})
        self.assertEqual(result.status, "unavailable")


class RenameExclusionTests(SourceTestCase):
    def test_edit_waits_for_a_rename_in_progress(self) -> None:
        started, finished = threading.Event(), threading.Event()

        def edit() -> None:
            started.set()
            self.call("edit_function", "0x1000", "return a;", "return a + 1;")
            self.close_thread_connections()
            finished.set()

        thread = threading.Thread(target=edit)
        with self.session.graph.source_lock:
            thread.start()
            started.wait(5)
            self.assertFalse(finished.wait(0.2))
            self.assertIn("Renamed", self.call("rename_symbol", "FUN_00001000", "parse"))
        thread.join(5)
        self.assertIn("int parse(int a)", self.text("0x00001000"))
        self.assertIn("return a + 1;", self.text("0x00001000"))

    def test_concurrent_renames_and_edits_lose_nothing(self) -> None:
        barrier = threading.Barrier(2)

        def edits() -> None:
            barrier.wait(5)
            for i in range(60):
                self.call("edit_function", "0x1000", "{\n", f"{{\n  step{i}();\n")
            self.close_thread_connections()

        def renames() -> None:
            barrier.wait(5)
            for i in range(60):
                self.call("rename_symbol", f"v{i}" if i else "a", f"v{i + 1}")

        threads = [threading.Thread(target=t) for t in (edits, renames)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        text = self.text("0x00001000")
        self.assertEqual([i for i in range(60) if f"step{i}();" not in text], [])
        self.assertIn("int FUN_00001000(int v60)", text)
        self.assertIn("return v60;", text)

    def test_edits_cannot_drop_strings_or_calls(self) -> None:
        body = 'int g(void) {\n  if (g_mode) {\n    puts("len %d");\n  }\n  return CONCAT11(FUN_00001000(1), 2);\n}\n'
        path = next(self.src.glob("0x00002000_*.c"))
        path.write_text(INCLUDES + body, encoding="utf-8")
        for old, new, lost in (
            ('"len %d"', '"len %zd"', '"len %d"'),
            ("FUN_00001000(1)", "1", "FUN_00001000"),
        ):
            self.assertIn(lost, self.call("edit_function", "0x2000", old, new))
            self.assertIn(lost, self.call("rewrite_function", "0x2000", body.replace(old, new)))
        self.assertEqual(path.read_text(encoding="utf-8"), INCLUDES + body)
        # A rejected edit must not keep the file locked for the other agents.
        self.assertIn("Edited", self.call_as("Other", "edit_function", "0x2000",
                                             "CONCAT11(FUN_00001000(1), 2)", "FUN_00001000(1)"))

    def test_code_written_before_a_rename_cannot_undo_it(self) -> None:
        self.call("rename_symbol", "FUN_00001000", "parse")
        self.call("rename_symbol", "parse", "parse_packet")
        for tool, args in (
            ("rewrite_function", ("0x2000", "int g(void) { return FUN_00001000(1); }")),
            ("edit_function", ("0x2000", "g_mode", "FUN_00001000(2)")),
        ):
            with self.subTest(tool=tool):
                message = self.call(tool, *args)
                self.assertIn("FUN_00001000 -> parse_packet", message)
        self.assertNotIn("FUN_00001000", self.text("0x00002000"))

    def test_batch_and_struct_renames_also_retire_old_names(self) -> None:
        self.call("batch_resolve_symbols",
                  '[{"placeholder": "FUN_00001000", "canonical_name": "parse"}]')
        self.call("rename_struct", "ctx", "conn")
        self.assertIn("FUN_00001000 -> parse",
                      self.call("rewrite_function", "0x2000", "int g(void) { return FUN_00001000(1); }"))
        self.assertIn("struct ctx -> struct conn",
                      self.call("rewrite_function", "0x2000", "int g(struct  ctx *c) { return 1; }"))
        self.assertIn("Rewrote",
                      self.call("rewrite_function", "0x2000", "int g(struct conn *ctx) { return parse(1); }"))

    def test_renaming_back_allows_the_original_name_again(self) -> None:
        self.call("rename_symbol", "FUN_00001000", "parse")
        self.call("rename_symbol", "parse", "FUN_00001000")
        self.assertIn("Rewrote",
                      self.call("rewrite_function", "0x2000", "int g(void) { return FUN_00001000(1); }"))

    def test_reads_are_tracked_per_agent_and_reset_by_renames(self) -> None:
        self.assertIn("return a;", self.call_as("A", "read_function", "0x1000"))
        self.assertIn("Already read", self.call_as("A", "read_function", "0x1000"))
        self.assertIn("return a;", self.call_as("B", "read_function", "0x1000"))
        self.call_as("B", "rename_symbol", "FUN_00001000", "parse")
        self.assertIn("int parse(int a)", self.call_as("A", "read_function", "0x1000"))


class CallGraphFreshnessTests(SourceTestCase):
    def test_call_sites_follow_a_renamed_callee(self) -> None:
        self.assertIn("FUN_00001000(g_mode)", self.call("get_call_sites", "0x1000"))
        self.call("rename_symbol", "FUN_00001000", "parse")
        self.assertIn("return parse(g_mode)", self.call("get_call_sites", "0x1000"))
        self.assertIn("| g", self.call("get_callers", "0x1000"))
        self.assertIn("| parse", self.call("get_callees", "0x2000"))

    def test_catalog_shows_new_names_and_drops_resolved_placeholders(self) -> None:
        self.assertIn("FUN_00001000", self.call("browse_functions", "placeholders"))
        self.call("batch_resolve_symbols",
                  '[{"placeholder": "FUN_00001000", "canonical_name": "parse"}]')
        self.assertIn("no functions match", self.call("browse_functions", "placeholders"))
        self.assertIn("int parse(int a)", self.call("get_function_info", "0x1000"))
        self.assertIn("parse | L", self.call("search_code", "return a;"))
        graph = self.session.graph
        self.assertEqual((graph.addr_of("parse"), graph.addr_of("FUN_00001000")), ("1000", None))

    def test_edits_update_call_edges_and_signatures(self) -> None:
        self.assertIn("No static caller", self.call("get_callers", "0x2000"))
        self.call("edit_function", "0x1000", "return a;", "return a + g();")
        self.assertIn("| FUN_00001000", self.call("get_callers", "0x2000"))
        self.call("edit_function", "0x1000", "(int a)", "(int a, int b)")
        self.assertIn("int a, int b", self.call("browse_functions"))

    def test_unparsable_edit_keeps_the_last_known_name(self) -> None:
        self.call("rename_symbol", "FUN_00001000", "parse")
        self.call("rewrite_function", "0x1000", "not a function")
        self.assertIn("(parse)", self.call("get_call_sites", "0x1000").replace("parse (0x1000)", "(parse)"))


class FinalSyntaxCheckTests(SourceTestCase):
    def finalize(self) -> tuple[dict, dict]:
        with patch.object(main_module, "console", Console(file=io.StringIO())):
            summary = main_module._finalize_and_check_syntax(self.package)
        path = self.package / "reconstruction" / "syntax_report.json"
        return summary, json.loads(path.read_text(encoding="utf-8"))

    @needs_compiler
    def test_final_check_covers_finalized_sources(self) -> None:
        self.call("rename_symbol", "FUN_00001000", "parse")
        self.call("edit_function", "0x2000", "g_mode);", "g_mode)")
        summary, report = self.finalize()
        self.assertTrue((self.src / "0x00001000_parse.c").is_file())
        self.assertIn("int parse(int a);", (self.src / "recopilot_decls.h").read_text(encoding="utf-8"))
        self.assertEqual(summary, {"status": "errors", "total_files": 2, "unchecked_files": 0,
                                   "files_with_errors": 1, "header_error_count": 0})
        self.assertEqual([d["file"] for d in report["details"]], ["0x00002000_g.c"])

    def test_exported_sources_carry_every_header_codeql_needs(self) -> None:
        included = re.findall(r"#include <([^>]+)>", STUB_HEADER)
        self.assertTrue(included)
        self.assertEqual([h for h in included if not (self.src / "sysroot" / h).is_file()], [])

    @needs_compiler
    def test_clean_sources_are_ok(self) -> None:
        self.assertEqual(self.finalize()[0]["status"], "ok")

    def test_unavailable_checker_is_visible_in_the_summary(self) -> None:
        with UNAVAILABLE:
            summary, _ = self.finalize()
        self.assertEqual((summary["status"], summary["unchecked_files"]), ("unavailable", 2))


if __name__ == "__main__":
    unittest.main()
