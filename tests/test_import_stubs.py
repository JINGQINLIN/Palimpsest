"""PLT stubs must not reach the LLM or the CodeQL sources."""
from __future__ import annotations

import unittest

from pipeline.stages.ghidra import FunctionContext, filter_runtime_contexts

GOT_JUMP = (
    "{0}: (ram, 0x141ec, 4) = INDIRECT((ram, 0x141ec, 4), (const, 0x13, 4))\n"
    "{0}: (register, 0x20, 4) = CALLIND((ram, 0x141ec, 4), (register, 0x20, 4))\n"
    "{0}: (ram, 0x141ec, 4) = COPY((ram, 0x141ec, 4))\n"
    "{0}: RETURN((const, 0x1, 4), (register, 0x20, 4))"
)


class ImportStubTests(unittest.TestCase):
    def kept(self, *functions: tuple[str, str, str]) -> list[str]:
        contexts = {a: FunctionContext(a, name, "code", pcode) for a, name, pcode in functions}
        return [c.ghidra_name for c in filter_runtime_contexts(contexts).values()]

    def test_plt_stubs_and_startup_code_are_dropped(self) -> None:
        self.assertEqual(self.kept(
            ("00008ce8", "_init", "00008cf4: RETURN((const, 0x0, 4))"),
            ("00008d18", "strcpy", "00008d20: BRANCH((ram, 0x8d18, 1))"),
            ("00008d24", "close", GOT_JUMP.format("00008d2c")),
            ("0000a214", "FUN_0000a214", "0000a21c: CALL((ram, 0x8d18, 8))"),
        ), ["FUN_0000a214"])

    def test_real_code_with_a_similar_shape_is_kept(self) -> None:
        functions = (
            ("00008d18", "strcpy", "00008d20: BRANCH((ram, 0x8d18, 1))"),
            ("00009000", "hang", "00009000: BRANCH((ram, 0x9000, 1))"),
            ("00009100", "FUN_00009100", "00009108: BRANCH((ram, 0x9100, 1))"),
            ("00009200", "run_callback", GOT_JUMP.format("00009208")),
            ("00009300", "no_pcode", ""),
        )
        self.assertEqual(self.kept(*functions), ["hang", "FUN_00009100", "run_callback", "no_pcode"])


if __name__ == "__main__":
    unittest.main()
