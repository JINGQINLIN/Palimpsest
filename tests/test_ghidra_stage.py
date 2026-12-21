"""Which exported Ghidra functions count as code of the binary."""
from __future__ import annotations

import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from pipeline.elf import read_only_segments
from pipeline.stages.ghidra import (
    callees_first,
    FunctionContext,
    dedup_overlap_entries,
    filter_runtime_contexts,
    known_prototype,
    remove_old_project,
    restore_short_strings,
    rewrite_partial_accesses,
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


class ShortStringTests(unittest.TestCase):
    read_only = [(0x1000, b"0\0ti\r\n\0\0\t\0\0\0\xff\xfe\0\0a\"\\\0open")]

    def restored(self, code: str) -> str:
        return restore_short_strings(code, self.read_only)

    def test_text_arguments_become_literals(self) -> None:
        self.assertEqual(
            self.restored("f(&DAT_00001000); f(x,&DAT_00001004,&DAT_00001010);"),
            'f("0"); f(x,"\\r\\n","a\\"\\\\");',
        )

    def test_anything_else_is_left_alone(self) -> None:
        for code in (
            "f(&DAT_00001007);",  # empty
            "f(&DAT_00001008);",  # the number 9
            "f(&DAT_0000100c);",  # binary
            "f(&DAT_00001014);",  # not terminated
            "f(&DAT_00009000);",  # writable or unmapped
            "f(DAT_00001000); x = (&DAT_00001000)[i]; y = a + (&DAT_00001000)[i];",
        ):
            self.assertEqual(self.restored(code), code)

    def elf(self, endian: str, is_64bit: bool) -> bytes:
        segments = ((1, 5, b"code"), (1, 6, b"data"), (4, 4, b"note"))
        header = 64 if is_64bit else 52
        size = 56 if is_64bit else 32
        table, body = b"", b""
        for index, (kind, flags, content) in enumerate(segments):
            offset, address = header + 3 * size + len(body), 0x1000 * (index + 1)
            if is_64bit:
                table += struct.pack(endian + "IIQQQQQQ", kind, flags, offset, address, 0, 4, 4, 4)
            else:
                table += struct.pack(endian + "8I", kind, offset, address, 0, 4, 4, flags, 4)
            body += content
        ident = b"\x7fELF" + bytes([2 if is_64bit else 1, 1 if endian == "<" else 2]) + bytes(10)
        rest = struct.pack(
            endian + ("HHIQQQIHHH" if is_64bit else "HHIIIIIHHH"),
            2, 0, 1, 0, header, 0, 0, header, size, len(segments),
        )
        return (ident + rest).ljust(header, b"\0") + table + body

    def test_only_loaded_segments_that_are_not_writable_are_read(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "binary"
            for endian in "<>":
                for is_64bit in (False, True):
                    path.write_bytes(self.elf(endian, is_64bit))
                    self.assertEqual(read_only_segments(path, 0x10000), [(0x11000, b"code")])
            path.write_bytes(b"not an ELF file")
            self.assertEqual(read_only_segments(path), [])


class PrototypeTests(unittest.TestCase):
    def test_callees_come_before_callers_even_with_recursion(self) -> None:
        bodies = {"1": "FUN_2(); FUN_3();", "2": "FUN_3(); FUN_2();", "3": "puts();", "4": "FUN_5();", "5": "FUN_4();"}
        order = callees_first({
            addr: FunctionContext(addr, f"FUN_{addr}", f"void FUN_{addr}(void) {{ {body} }}", "")
            for addr, body in bodies.items()
        })
        self.assertEqual(sorted(order), sorted(bodies))
        self.assertLess(order.index("3"), order.index("2"))
        self.assertLess(order.index("2"), order.index("1"))

    def test_only_what_the_decompiler_saw_is_fixed(self) -> None:
        for signature, expected in (
            ("int FUN_1(int param_1,byte *param_2);", "int FUN_1(int param_1,byte *param_2)"),
            ("void FUN_1(int param_1);", "undefined FUN_1(int param_1)"),
            ("void *FUN_1(int param_1);", "void *FUN_1(int param_1)"),
            ("int FUN_1(void);", ""),
            ("", ""),
        ):
            self.assertEqual(known_prototype(signature, ""), expected)

    def test_functions_that_build_an_argument_list_are_variadic(self) -> None:
        signature = "int send(int param_1,char *param_2,undefined4 param_3);"
        for call, expected in (
            ("vsnprintf(buf,0x1000,param_2,&uStack_4);", "int send(int param_1,char *param_2,...)"),
            ("vsyslog(4,(char *)param_2,&stack0x00000000);", "int send(int param_1,char *param_2,...)"),
            ("vfprintf(stderr,local_8,&uStack_4);", ""),
            # The caller's list is only passed on.
            ("vsnprintf(buf,0x1000,param_2,param_3);", signature.rstrip(";")),
        ):
            self.assertEqual(known_prototype(signature, "{ " + call + " }"), expected)


class PartialAccessTests(unittest.TestCase):
    def test_partial_accesses_become_valid_c(self) -> None:
        for code, expected in (
            ("x._0_2_ = 1;", "(*(undefined2 *)&x) = 1;"),
            ("f(a.sa_data._2_4_);", "f((*(undefined4 *)((char *)&a.sa_data + 2)));"),
            ("p->b[i + 1]._1_1_", "(*(undefined1 *)((char *)&p->b[i + 1] + 1))"),
            ("a[b._0_1_]._2_2_", "(*(undefined2 *)((char *)&a[(*(undefined1 *)&b)] + 2))"),
        ):
            self.assertEqual(rewrite_partial_accesses(code), expected)

    def test_sizes_without_a_c_type_are_left_alone(self) -> None:
        for code in ("x._0_3_", "x._0_16_", "x._field", "f()._0_4_"):
            self.assertEqual(rewrite_partial_accesses(code), code)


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
