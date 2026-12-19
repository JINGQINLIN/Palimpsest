"""Which exported Ghidra functions count as code of the binary."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from pipeline.stages.ghidra import (
    FunctionContext,
    dedup_overlap_entries,
    filter_runtime_contexts,
    remove_old_project,
)


def contexts(*functions: tuple[str, str, str, str]) -> dict[str, FunctionContext]:
    return {a: FunctionContext(a, name, code, pcode) for a, name, code, pcode in functions}


def ops(*addresses: int) -> str:
    return "\n".join(f"{a:08x}: COPY((const, 0x0, 4))" for a in addresses)


class ImportStubTests(unittest.TestCase):
    def kept(self, *functions: tuple[str, str, str]) -> list[str]:
        found = contexts(*((a, name, "code", pcode) for a, name, pcode in functions))
        return [c.ghidra_name for c in filter_runtime_contexts(found).values()]

    def test_plt_stubs_and_startup_code_are_dropped(self) -> None:
        self.assertEqual(self.kept(
            ("00008ce8", "_init", "00008cf4: RETURN((const, 0x0, 4))"),
            ("00008d18", "strcpy", "00008d20: BRANCH((ram, 0x8d18, 1))"),
            ("0000a214", "FUN_0000a214", "0000a21c: CALL((ram, 0x8d18, 8))"),
        ), ["FUN_0000a214"])

    def test_real_code_with_a_similar_shape_is_kept(self) -> None:
        functions = (
            ("00009000", "hang", "00009000: BRANCH((ram, 0x9000, 1))"),
            ("00009100", "FUN_00009100", "00009108: BRANCH((ram, 0x9100, 1))"),
            ("00009300", "no_pcode", ""),
        )
        self.assertEqual(self.kept(*functions), ["hang", "FUN_00009100", "no_pcode"])


class DedupTests(unittest.TestCase):
    def dropped(self, found: dict[str, FunctionContext]) -> list[str]:
        kept, report = dedup_overlap_entries(found)
        self.assertEqual(len(kept) + len(report), len(found))
        return [entry["dropped_name"] for entry in report]

    def test_unreferenced_entry_inside_another_function_is_dropped(self) -> None:
        found = contexts(
            ("00001000", "read_client", "", ops(0x1000, 0x100C, 0x1010)),
            ("0000100c", "FUN_0000100c", "", ops(0x100C, 0x1010)),
        )
        self.assertEqual(self.dropped(found), ["FUN_0000100c"])

    def test_only_one_of_two_identical_entries_is_dropped(self) -> None:
        found = contexts(("00001000", "a", "", ops(0x1010)), ("00001004", "b", "", ops(0x1010)))
        self.assertEqual(len(self.dropped(found)), 1)

    def test_adjacent_code_call_targets_and_empty_exports_are_kept(self) -> None:
        self.assertEqual(self.dropped(contexts(
            ("00001000", "close", "", ops(0x1000)),
            ("0000100c", "main", "shared();", ops(0x100C, 0x2000)),
            ("00002000", "shared", "", ops(0x2000)),
            ("00003000", "no_pcode", "", ""),
        )), [])


class ProjectDirTests(unittest.TestCase):
    def test_old_project_is_deleted_or_reported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp) / "ghidra"
            remove_old_project(project)  # nothing to delete on a first run
            (project / "db").mkdir(parents=True)
            (project / "x.lock~").touch()
            with mock.patch.object(Path, "unlink", side_effect=PermissionError("in use")):
                with self.assertRaisesRegex(RuntimeError, "close it in Ghidra"):
                    remove_old_project(project)
            self.assertTrue((project / "db").is_dir())
            remove_old_project(project)
            self.assertFalse(project.exists())


if __name__ == "__main__":
    unittest.main()
