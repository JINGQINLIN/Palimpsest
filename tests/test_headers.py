"""Generated headers must let Ghidra's own spelling parse unchanged."""
from __future__ import annotations

import unittest

from pipeline.agent.syntax_utils import check_source, find_compiler
from pipeline.codeql.stubs import STUB_HEADER
from pipeline.registry.header import (
    render_globals_header,
    render_macros_header,
    render_types_header,
)


def entry(name: str, kind: str, type_: str = "", value: str = "") -> dict:
    return {"canonical_name": name, "kind": kind, "inferred_type": type_, "value": value}


class GlobalsHeaderTests(unittest.TestCase):
    def declared(self, entries: dict[str, dict], code: str) -> list[str]:
        return [
            line.split(";")[0].removeprefix("extern ")
            for line in render_globals_header(entries, code).splitlines()
            if line.startswith("extern ")
        ]

    def test_registered_names_and_leftover_labels_are_declared_once(self) -> None:
        entries = {
            "DAT_00001000": entry("g_mode", "global_var", "int"),
            "DAT_00001004": entry("g_name", "global_var", "char[16]"),
            "DAT_00001008": entry("MAX_LEN", "constant", value="16"),
            "DAT_0000100c": entry("DEFAULT_TTL", "constant"),
        }
        code = "g_mode = MAX_LEN; x = DAT_00002000 + *PTR_DAT_00002004; x = DAT_00002000;"
        self.assertEqual(self.declared(entries, code), [
            "uint32_t DAT_00002000", "uint32_t DEFAULT_TTL", "undefined4 * PTR_DAT_00002004",
            "int g_mode", "char g_name[16]",
        ])

    def test_code_labels_calls_locals_and_text_are_not_data(self) -> None:
        code = 'FUN_00001000(1); p = FUN_00001004; goto LAB_00001008; f_0000100c(); local_18 = 0; /* DAT_00001010 */ s = "DAT_00001014";'
        self.assertEqual(self.declared({}, code), [])


class TypesHeaderTests(unittest.TestCase):
    def test_only_structs_defined_by_the_library_headers_are_skipped(self) -> None:
        fields = [{"offset": 0, "name": "first", "type": "int", "size": 4}]
        names = ("sockaddr_in", "ifreq", "session")
        header = render_types_header({name: {"fields": fields, "size": 4} for name in names})
        self.assertEqual([n for n in names if f"struct {n} {{" in header], ["ifreq", "session"])


@unittest.skipIf(find_compiler()[0] is None, "no C compiler")
class GhidraSpellingTests(unittest.TestCase):
    def test_raw_ghidra_code_parses(self) -> None:
        code = """
int f(sockaddr *addr, int arg)
{
  tm *now;
  struct stat info;
  __pid_t pid;
  now = (tm *)0x0;
  pid = stat("/tmp", &info);
  arg = (*DAT_00001000)(arg) + DAT_00001004[2] + (&DAT_00001008)[arg];
  (**(code **)(arg + 4))(arg, pid);
  return now->tm_hour + addr->sa_family;
}
"""
        headers = {
            "recopilot_stubs.h": STUB_HEADER,
            "recopilot_macros.h": render_macros_header({}),
            "recopilot_globals.h": render_globals_header({}, code),
            "recopilot_types.h": render_types_header({}),
        }
        result = check_source("f.c", '#include "recopilot_types.h"\n' + code, headers)
        self.assertEqual((result.status, result.errors, result.header_errors), ("ok", (), ()))


if __name__ == "__main__":
    unittest.main()
