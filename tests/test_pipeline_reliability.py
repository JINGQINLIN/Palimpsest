"""Regression tests: edit ownership, concurrent registries, failure reporting, raw pinning."""
from __future__ import annotations

import io
import json
import sys
import threading
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from rich.console import Console

import main as main_module
from config import AblationConfig, PipelineConfig
from pipeline.agent.graph import CallGraph
from pipeline.agent.runner import _SPECIALIST_AGENTS, run_agent_review
from pipeline.agent.session import ReviewSession
from pipeline.agent.tools._edit import build_edit_tools
from pipeline.llm import OutputLimitError, TokenUsage
from pipeline.registry import NamingRegistry, StructRegistry
from pipeline.stages.ghidra import FunctionContext


def quiet_console() -> Console:
    return Console(file=io.StringIO())


def run_threads(count: int, target) -> list[BaseException]:
    """Start ``target(index)`` on ``count`` threads at once; return their errors."""
    barrier = threading.Barrier(count)
    errors: list[BaseException] = []

    def work(index: int) -> None:
        try:
            barrier.wait(timeout=10)
            target(index)
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=work, args=(i,)) for i in range(count)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return errors


class EditOwnershipTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        src = Path(tmp.name) / "codeql" / "src"
        src.mkdir(parents=True)
        self.path = src / "0x00001000_f.c"
        self.path.write_text("int f(int a) { return a; }\n", encoding="utf-8")
        graph = CallGraph(src)
        self.session = ReviewSession(graph=graph, catalog=Mock())
        tools = {t.name: t for t in build_edit_tools(self.session, graph, Mock(), src)}
        self.edit = tools["edit_function"].func
        self.rewrite = tools["rewrite_function"].func

    def edit_as(self, agent: str, old: str, new: str) -> str:
        """Run edit_function on a separate thread bound to ``agent``."""
        result: list[str] = []

        def work() -> None:
            self.session.set_agent(agent)
            result.append(self.edit("0x1000", old, new))

        thread = threading.Thread(target=work)
        thread.start()
        thread.join()
        return result[0]

    def test_single_agent_can_edit_the_same_function_repeatedly(self) -> None:
        self.assertIn("Edited", self.edit("0x1000", "return a;", "return b;"))
        self.assertIn("Edited", self.edit("0x1000", "return b;", "return a + 1;"))
        self.assertIn("Rewrote", self.rewrite("0x1000", "int f(int a) { return 2; }"))
        self.assertIn("return 2;", self.path.read_text(encoding="utf-8"))

    def test_owner_can_edit_again_but_other_agents_are_locked_out(self) -> None:
        self.assertIn("Edited", self.edit_as("A", "return a;", "return b;"))
        self.assertIn("locked by another agent", self.edit_as("B", "return b;", "return c;"))
        self.assertIn("Edited", self.edit_as("A", "return b;", "return d;"))
        self.assertIn("return d;", self.path.read_text(encoding="utf-8"))

    def test_failed_match_does_not_claim_the_function(self) -> None:
        self.assertIn("not found", self.edit_as("A", "missing", "x"))
        self.assertIn("occurs", self.edit_as("A", "a", "x"))
        self.assertIn("Edited", self.edit_as("B", "return a;", "return b;"))

    def test_failed_match_keeps_an_existing_claim(self) -> None:
        self.assertIn("Edited", self.edit_as("A", "return a;", "return b;"))
        self.assertIn("not found", self.edit_as("A", "missing", "x"))
        self.assertIn("locked by another agent", self.edit_as("B", "return b;", "return c;"))


class ConcurrentRegistryTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_concurrent_struct_merges_keep_every_field(self) -> None:
        registry = StructRegistry(self.root / "structs.sqlite3")
        self.addCleanup(registry.close)

        def merge(index: int) -> None:
            self.addCleanup(registry._conn.close)
            registry.update(
                name="ctx",
                fields=[{"offset": 4 * index, "name": f"f{index}", "type": "int", "size": 4}],
            )

        errors = run_threads(16, merge)
        self.assertEqual(errors, [])
        offsets = [f["offset"] for f in registry.lookup("ctx")["fields"]]
        self.assertEqual(offsets, [4 * i for i in range(16)])

    def test_concurrent_first_names_keep_one_and_log_the_rest(self) -> None:
        registry = NamingRegistry(self.root / "names.sqlite3")
        self.addCleanup(registry.close)

        def propose(index: int) -> None:
            self.addCleanup(registry._conn.close)
            registry.update(
                symbol="FUN_00001000", canonical_name=f"name_{index}",
                confidence="high", evidence="",
            )

        errors = run_threads(16, propose)
        self.assertEqual(errors, [])
        self.assertEqual(registry.get_conflict_count(), 15)

    def test_failed_update_rolls_back_and_releases_the_write_lock(self) -> None:
        registry = NamingRegistry(self.root / "names.sqlite3")
        self.addCleanup(registry.close)
        with self.assertRaises(ValueError):
            registry.update(symbol="s", canonical_name="n", confidence="high",
                            evidence="", kind="bogus")
        status = registry.update(symbol="s", canonical_name="n", confidence="high", evidence="")
        self.assertEqual(status, "inserted")


def make_llm(fail_when) -> Mock:
    """LLM whose tool_runner raises when ``fail_when(kwargs)`` is true."""
    def tool_runner(**kwargs):
        if fail_when(kwargs):
            raise RuntimeError("provider down")
        return iter(())

    llm = Mock(model="test-model")
    llm.thinking_kwargs.return_value = {}
    llm.client.beta.messages.tool_runner.side_effect = tool_runner
    return llm


class ReviewFailureTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.package = Path(tmp.name)
        src = self.package / "codeql" / "src"
        src.mkdir(parents=True)
        (src / "0x00001000_f.c").write_text("int f(int a) { return a; }\n", encoding="utf-8")
        self.registry = NamingRegistry(self.package / "names.sqlite3")
        self.addCleanup(self.registry.close)
        self.structs = StructRegistry(self.package / "structs.sqlite3")
        self.addCleanup(self.structs.close)

    def review(self, llm, **flags):
        console = quiet_console()
        _, failures = run_agent_review(
            package_dir=self.package, registry=self.registry,
            struct_registry=self.structs, llm=llm, console=console, **flags,
        )
        return failures, console.file.getvalue()

    def test_single_agent_failure_is_returned(self) -> None:
        failures, _ = self.review(make_llm(lambda kw: True))
        self.assertEqual(failures, ["Review-Agent: provider down"])

    def test_clean_review_reports_no_failures(self) -> None:
        for multi in (False, True):
            with self.subTest(multi=multi):
                failures, _ = self.review(make_llm(lambda kw: False), enable_multi_agent=multi)
                self.assertEqual(failures, [])

    def test_failed_specialist_is_reported_and_others_still_run(self) -> None:
        llm = make_llm(lambda kw: "Types-Agent" in kw["messages"][0]["content"])
        with self.assertLogs("pipeline", "WARNING"):
            failures, output = self.review(llm, enable_multi_agent=True)
        self.assertEqual(failures, ["Types-Agent: provider down"])
        self.assertIn("Types-Agent failed", output)
        self.assertEqual(
            llm.client.beta.messages.tool_runner.call_count, len(_SPECIALIST_AGENTS)
        )

    def test_prescan_failure_is_reported(self) -> None:
        llm = make_llm(lambda kw: "Survey this firmware" in kw["messages"][0]["content"])
        failures, _ = self.review(llm, enable_prescan=True)
        self.assertEqual(failures, ["Pre-Scan: provider down"])

    def test_prescan_without_summary_says_why_it_stopped(self) -> None:
        _, output = self.review(make_llm(lambda kw: False), enable_prescan=True)
        self.assertIn("did not produce a summary", output)
        self.assertIn("stopped by the model", output)


class MainFlowTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.package = self.root / "out"
        self.config = PipelineConfig(
            anthropic_api_key="test", anthropic_base_url="http://localhost",
            reconstruction_model="test-model", codeql_exe="codeql",
            ablation=AblationConfig(
                skip_structure=True, skip_naming=True, skip_codeql_build=True,
            ),
        )
        patcher = patch.object(main_module, "console", quiet_console())
        patcher.start()
        self.addCleanup(patcher.stop)

    def write_raw(self, raw: Path) -> Path:
        raw.mkdir(parents=True)
        ctx = FunctionContext(
            address="00001000", ghidra_name="f", code="int f(int a) { return a; }",
        )
        path = raw / "00001000.json"
        path.write_text(ctx.to_json(), encoding="utf-8")
        return path

    def run_main(self, llm) -> tuple[int, dict]:
        pin = self.root / "pin"
        self.write_raw(pin)
        argv = ["main.py", "fw.bin", "--output-dir", str(self.package), "--pin-raw-from", str(pin)]
        with (
            patch.object(sys, "argv", argv),
            patch.object(main_module, "load_config", return_value=self.config),
            patch.object(main_module, "client_from_config", return_value=llm),
        ):
            code = main_module.main()
        manifest = self.package / "reconstruction" / "completeness_manifest.json"
        return code, json.loads(manifest.read_text(encoding="utf-8"))

    def test_review_failure_is_not_a_full_success(self) -> None:
        code, manifest = self.run_main(make_llm(lambda kw: True))
        self.assertEqual(code, 4)
        self.assertFalse(manifest["full_success"])
        self.assertEqual(manifest["agent_review_failures"], ["Review-Agent: provider down"])

    def test_clean_run_is_a_full_success(self) -> None:
        code, manifest = self.run_main(make_llm(lambda kw: False))
        self.assertEqual(code, 0)
        self.assertTrue(manifest["full_success"])
        self.assertEqual(manifest["agent_review_failures"], [])

    def pin(self, raw: Path, source: Path) -> bool:
        return main_module.ensure_raw_package(
            Path("fw.bin"), raw, self.config, pin_raw_from=source
        )

    def test_pinning_the_output_raw_dir_keeps_it(self) -> None:
        raw = self.package / "raw"
        path = self.write_raw(raw)
        before = path.read_bytes()
        self.assertTrue(self.pin(raw, raw))
        self.assertEqual(path.read_bytes(), before)

    def test_invalid_or_overlapping_pin_leaves_existing_raw_untouched(self) -> None:
        raw = self.package / "raw"
        path = self.write_raw(raw)
        (raw / "nested").mkdir()
        for source in (self.root / "missing", self.package, raw / "nested"):
            with self.subTest(source=source.name):
                self.assertFalse(self.pin(raw, source))
                self.assertTrue(path.is_file())

    def test_pinning_another_package_replaces_old_raw(self) -> None:
        raw = self.package / "raw"
        self.write_raw(raw)
        (raw / "stale.json").write_text("{}", encoding="utf-8")
        source = self.root / "pin"
        self.write_raw(source)
        self.assertTrue(self.pin(raw, source))
        self.assertEqual([p.name for p in raw.iterdir()], ["00001000.json"])

    def test_missing_ghidra_config_leaves_existing_raw_untouched(self) -> None:
        raw = self.package / "raw"
        path = self.write_raw(raw)
        self.assertFalse(main_module.ensure_raw_package(Path("fw.bin"), raw, self.config))
        self.assertTrue(path.is_file())


class ResumeTests(unittest.TestCase):
    """main() with a model that answers with the code it was given."""

    codes = {
        "00001000": "int FUN_00001000(int param_1)\n{\n  return param_1;\n}",
        "00002000": "int FUN_00002000(void)\n{\n  return FUN_00001000(7);\n}",
    }

    def setUp(self) -> None:
        tmp = TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        self.package = Path(tmp.name) / "out"
        self.pin = Path(tmp.name) / "pin"
        self.pin.mkdir()
        for addr, code in self.codes.items():
            ctx = FunctionContext(address=addr, ghidra_name=f"FUN_{addr}", code=code)
            (self.pin / f"{addr}.json").write_text(ctx.to_json(), encoding="utf-8")
        self.calls: list[tuple[str, int]] = []

    def llm(self, limit_needed: int, scale: int = 1) -> Mock:
        def complete(prompt, max_tokens):
            addr = "00002000" if "int FUN_00002000(" in prompt else "00001000"
            self.calls.append((addr, scale))
            if addr == "00002000" and scale < limit_needed:
                raise OutputLimitError(scale, "hmm", "", TokenUsage(output=1000))
            return f"<structured>{self.codes[addr]}</structured>", TokenUsage(output=1)

        llm = Mock(model="test-model")
        llm.complete.side_effect = complete
        llm.with_more_output.side_effect = lambda: self.llm(limit_needed, scale * 2)
        return llm

    def run_main(self, llm, *flags: str) -> tuple[int, str]:
        config = PipelineConfig(
            anthropic_api_key="test", anthropic_base_url="http://localhost",
            reconstruction_model="test-model", codeql_exe="codeql",
            ablation=AblationConfig(
                skip_naming=True, skip_agent_review=True, skip_codeql_build=True,
            ),
        )
        console = quiet_console()
        self.calls.clear()
        argv = ["main.py", "fw.bin", "--output-dir", str(self.package), *flags]
        with (
            patch.object(sys, "argv", argv),
            patch.object(main_module, "console", console),
            patch.object(main_module, "load_config", return_value=config),
            patch.object(main_module, "client_from_config", return_value=llm),
        ):
            return main_module.main(), console.file.getvalue()

    def test_retry_after_the_output_limit_gets_more_room_and_counts_both(self) -> None:
        code, output = self.run_main(self.llm(limit_needed=2), "--pin-raw-from", str(self.pin))
        self.assertEqual(code, 0)
        self.assertEqual(self.calls, [("00001000", 1), ("00002000", 1), ("00002000", 2)])
        self.assertIn("out 1.0K", output)
        partial = self.package / "reconstruction" / "truncated" / "0x00002000.txt"
        self.assertIn("hmm", partial.read_text(encoding="utf-8"))

    def test_resume_runs_only_what_is_missing(self) -> None:
        self.assertEqual(
            self.run_main(self.llm(limit_needed=9), "--pin-raw-from", str(self.pin))[0], 2
        )
        code, _ = self.run_main(self.llm(limit_needed=1), "--resume")
        self.assertEqual(code, 0)
        self.assertEqual(self.calls, [("00002000", 1)])
        self.assertEqual(len(list((self.package / "codeql" / "src").glob("0x*.c"))), 2)

    def test_resume_without_a_partial_run_changes_nothing(self) -> None:
        self.run_main(self.llm(limit_needed=1), "--pin-raw-from", str(self.pin))
        sources = self.package / "codeql" / "src"
        code, output = self.run_main(self.llm(limit_needed=1), "--resume")
        self.assertEqual((code, self.calls), (1, []))
        self.assertIn("2/2 functions are done", output)
        self.assertEqual(len(list(sources.glob("0x*.c"))), 2)


if __name__ == "__main__":
    unittest.main()
