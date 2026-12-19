"""Ghidra export stage.

Drives pyghidra-mcp (Ghidra Headless) to decompile every function and dumps the
raw pseudo-C as per-function JSON. By design it exports ONLY decompiled code,
not the Data Type Manager: struct layouts are re-inferred later by the LLM
(structure phase) instead of trusting Ghidra's often-incomplete type database.
"""
from __future__ import annotations

import asyncio
import json
import re
import shutil
from dataclasses import dataclass
from pathlib import Path

from rich.console import Console

from config import ghidra_settings, load_config
from pipeline.addresses import normalize_address
from pipeline.console import make_progress, print_item, print_step
from pipeline.elf import read_only_segments


@dataclass
class FunctionContext:
    address: str
    ghidra_name: str
    code: str = ""
    pcode: str = ""

    def to_json(self) -> str:
        return json.dumps(
            {
                "address": self.address,
                "ghidra_name": self.ghidra_name,
                "code": self.code,
                "pcode": self.pcode,
            },
            ensure_ascii=False,
            indent=2,
        )

    @classmethod
    def from_json(cls, text: str) -> "FunctionContext":
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(
                f"invalid function JSON: {exc}; first 200 chars: {text[:200]!r}"
            ) from exc
        return cls(
            address=normalize_address(data.get("address")),
            ghidra_name=str(data.get("ghidra_name") or ""),
            code=str(data.get("code") or ""),
            pcode=str(data.get("pcode") or ""),
        )


def load_raw_package(raw_dir: Path) -> dict[str, FunctionContext]:
    if not raw_dir.is_dir():
        raise FileNotFoundError(f"raw package not found: {raw_dir}")

    contexts: dict[str, FunctionContext] = {}
    for path in sorted(raw_dir.glob("*.json")):
        # Skip metadata files (e.g. _dedup_report.json) — they are not
        # FunctionContext payloads and would break from_json.
        if path.name.startswith("_"):
            continue
        ctx = FunctionContext.from_json(path.read_text(encoding="utf-8"))
        if ctx.address:
            contexts[ctx.address] = ctx

    if not contexts:
        raise RuntimeError(f"no *.json files found in raw package: {raw_dir}")
    return contexts


_SELF_LOOP_RE = re.compile(r"([0-9a-f]+): BRANCH\(\(ram, 0x([0-9a-f]+), \d+\)\)")


def _is_import_stub(ctx: FunctionContext) -> bool:
    """``char *strcpy(...) { do {} while (true); }``: an unresolved PLT jump.

    Keeping these would spend LLM calls on fake bodies, and would give CodeQL a
    wrong definition of library functions. A real ``while (1);`` is one
    instruction jumping to itself; here a later instruction jumps to the entry.
    """
    match = _SELF_LOOP_RE.fullmatch(ctx.pcode.strip())
    if not match or ctx.ghidra_name.startswith("FUN_"):
        return False
    source, target = (int(value, 16) for value in match.groups())
    return source != target == int(ctx.address, 16)


def filter_runtime_contexts(contexts: dict[str, FunctionContext]) -> dict[str, FunctionContext]:
    """Drop startup code and import stubs; the raw package on disk keeps them."""
    def is_runtime_stub(name: str) -> bool:
        return name in ("_start", "_init", "_fini") or name.startswith(
            ("_INIT", "_FINI", "_DT_INIT", "_DT_FINI")
        )

    return {
        addr: ctx
        for addr, ctx in contexts.items()
        if not _is_import_stub(ctx) and not is_runtime_stub(ctx.ghidra_name)
    }


def load_ghidra_config(config=None) -> tuple[str, str]:
    """Return Ghidra settings from the pipeline's already-loaded config.

    The optional fallback preserves standalone callers, while ``main.py``
    passes its explicit ``--config`` result so behavior never depends on the
    shell's current working directory.
    """
    return ghidra_settings(config if config is not None else load_config())


_PCODE_ADDRESS_RE = re.compile(r"^([0-9a-f]+): ", re.MULTILINE)


def dedup_overlap_entries(
    contexts: dict[str, FunctionContext],
) -> tuple[dict[str, FunctionContext], list[dict]]:
    """Drop extra entry points that Ghidra created inside another function.

    An entry is redundant only if a kept function contains all its instructions
    and no other function refers to it, so dropping it loses neither code nor a
    call target. Returns (kept contexts, report of dropped entries).
    """
    instructions = {
        addr: set(_PCODE_ADDRESS_RE.findall(ctx.pcode)) for addr, ctx in contexts.items()
    }
    owners: dict[str, set[str]] = {}
    references: dict[str, set[str]] = {}
    for addr, ctx in contexts.items():
        for instruction in instructions[addr]:
            owners.setdefault(instruction, set()).add(addr)
        for word in set(re.findall(r"\w+", ctx.code)):
            references.setdefault(word, set()).add(addr)

    kept = dict(contexts)
    report: list[dict] = []
    for addr in sorted(contexts, key=lambda a: (len(instructions[a]), a)):
        name = contexts[addr].ghidra_name
        if not instructions[addr] or references.get(name, set()) - {addr}:
            continue
        containers = set.intersection(*(owners[i] for i in instructions[addr]))
        containers = (containers & kept.keys()) - {addr}
        if containers:
            container = min(containers)
            del kept[addr]
            report.append({
                "dropped": addr,
                "dropped_name": name,
                "kept": container,
                "kept_name": contexts[container].ghidra_name,
            })
    return kept, report


_LABEL_ARGUMENT_RE = re.compile(
    r"(?P<before>(?:\w\(|,)\s*)&DAT_(?P<address>[0-9a-f]{8,16})(?=\s*[,)])"
)
# One control character alone is more likely a number than text.
_TEXT_RE = re.compile(rb"(?![\t\r\n]\0)([\x20-\x7e\t\r\n]+)\0")


def restore_short_strings(code: str, read_only: list[tuple[int, bytes]]) -> str:
    """Write ``f(&DAT_0000ba49)`` as ``f("0")`` when that address holds text.

    Ghidra leaves strings too short for its string search as data labels. Only
    read-only data is used: the initial content of a writable buffer is not its
    value at run time.
    """
    def literal(match: re.Match[str]) -> str:
        address = int(match["address"], 16)
        for start, content in read_only:
            if start <= address < start + len(content):
                if text := _TEXT_RE.match(content, address - start):
                    return match["before"] + json.dumps(text[1].decode("ascii"))
        return match[0]

    return _LABEL_ARGUMENT_RE.sub(literal, code)


# An object, then any [index], .field or ->field, then ._<offset>_<size>_
_PART_RE = re.compile(
    r"(?P<object>\b[A-Za-z_]\w*(?:\[[^][]*\]|(?:\.|->)(?!_\d+_\d+_)\w+)*)"
    r"\._(?P<offset>\d+)_(?P<size>[1248])_(?!\w)"
)


def rewrite_partial_accesses(code: str) -> str:
    """Write ``x._2_4_``, Ghidra's "4 bytes of x at offset 2", as valid C."""
    def access(match: re.Match[str]) -> str:
        address = f"&{match['object']}"
        if offset := int(match["offset"]):
            address = f"((char *){address} + {offset})"
        return f"(*(undefined{match['size']} *){address})"

    while (rewritten := _PART_RE.sub(access, code)) != code:
        code = rewritten
    return code


async def _address_shift(session, binary: str) -> int:
    """Distance between the addresses in the ELF file and those Ghidra uses."""
    metadata = await _call(session, "list_project_binary_metadata", binary_name=binary)
    original = metadata.get("ELF Original Image Base")
    return int(metadata["Minimum Address"], 16) - int(original, 16) if original else 0


def _normalize_code(text: str) -> str:
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = re.sub(r"\n{2,}", "\n", text)
    return text.strip()


async def _call(session, tool: str, **args) -> dict:
    result = await session.call_tool(tool, args)
    text = "".join(item.text for item in result.content if hasattr(item, "text") and item.text)
    if getattr(result, "isError", False):
        raise RuntimeError(f"{tool} error: {text[:300] or '(empty)'}")
    if not text.strip():
        raise RuntimeError(f"{tool} returned empty content")
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise RuntimeError(
            f"{tool} returned non-JSON response: {exc}; first 200 chars: {text[:200]!r}"
        ) from exc


async def _wait_until_ready(session, binary: str, timeout: float = 300.0) -> None:
    waited = 0.0
    while waited < timeout:
        programs = (await _call(session, "list_project_binaries")).get("programs") or []
        ready = any(
            item.get("name", "").lstrip("/") == binary and item.get("analysis_complete")
            for item in programs
        )
        if ready:
            return
        await asyncio.sleep(3.0)
        waited += 3.0
    raise TimeoutError(f"Ghidra analysis not complete within {timeout}s")


async def _list_functions(session, binary: str) -> list[dict]:
    functions: list[dict] = []
    seen: set[str] = set()
    offset = 0
    page_size = 500

    while True:
        data = await _call(
            session,
            "search_symbols_by_name",
            binary_name=binary,
            query=".",
            functions_only=True,
            offset=offset,
            limit=page_size,
        )
        symbols = data.get("symbols") or []
        if not symbols:
            break

        for item in symbols:
            if item.get("external") or item.get("is_thunk"):
                continue
            addr = normalize_address(item.get("address"))
            if not addr or addr in seen:
                continue
            seen.add(addr)
            functions.append({"address": addr, "name": item.get("name") or f"FUN_{addr}"})

        if len(symbols) < page_size:
            break
        offset += page_size

    return functions


async def _decompile(session, binary: str, address: str) -> dict:
    # Ghidra expects unpadded hex addresses (e.g. 0xa14c, not 0x0000a14c).
    return await _call(
        session,
        "decompile_function",
        binary_name=binary,
        name_or_address="0x" + (address.lstrip("0") or "0"),
    )


def callees_first(contexts: dict[str, FunctionContext]) -> list[str]:
    """Order addresses so that functions come after the ones they mention."""
    by_name = {ctx.ghidra_name: addr for addr, ctx in contexts.items()}
    order: dict[str, None] = {}
    entered: set[str] = set()
    stack = [(addr, False) for addr in sorted(contexts, reverse=True)]
    while stack:
        addr, done = stack.pop()
        if done:
            order[addr] = None
        elif addr not in entered:
            entered.add(addr)
            stack.append((addr, True))
            words = set(re.findall(r"\w+", contexts[addr].code))
            stack += [(by_name[word], False) for word in sorted(words & by_name.keys())]
    return list(order)


# vprintf and its relatives end in (..., format, va_list). Passing the address of
# an own argument list means that the function itself takes "format, ...".
_OWN_VA_LIST_RE = re.compile(
    r"\bv\w*(?:printf|scanf|syslog)\s*\([^;]*?,\s*(?:\([^()]*\)\s*)?(\w+)\s*,\s*&\w+\s*\)"
)


def known_prototype(signature: str, code: str) -> str:
    """The part of a decompiled signature that is safe to fix, or "".

    "No parameters" and "no result" only mean that the decompiler saw none, and
    fixing them would hide real ones from the callers.
    """
    signature = signature.strip().rstrip(";")
    if not signature or re.search(r"\(\s*(?:void)?\s*\)$", signature):
        return ""
    if variadic := _OWN_VA_LIST_RE.search(code):
        signature, found = re.subn(rf"\b{variadic[1]}\b.*\)$", f"{variadic[1]},...)", signature)
        if not found:
            return ""
    return re.sub(r"^void(?=\s+\w+\s*\()", "undefined", signature)


async def _fix_prototypes(session, binary: str, functions: list[dict], console: Console) -> None:
    """Tell Ghidra the parameters of the program's own functions.

    Ghidra guesses the arguments of a call to a function without a prototype
    and often leaves them out. Import stubs have no body to learn from; their
    calls keep the arguments Ghidra finds at the call site.
    """
    contexts = {}
    for func in functions:
        data = await _decompile(session, binary, func["address"])
        contexts[func["address"]] = FunctionContext(
            func["address"], func["name"], data.get("code") or "", data.get("pcode") or ""
        )
    contexts = {addr: ctx for addr, ctx in contexts.items() if not _is_import_stub(ctx)}

    fixed, refused = 0, 0
    for addr in callees_first(contexts):
        # Decompiled again, because the prototypes of its callees are known now.
        data = await _decompile(session, binary, addr)
        prototype = known_prototype(data.get("signature") or "", data.get("code") or "")
        if not prototype:
            continue
        try:
            await _call(
                session,
                "set_function_prototype",
                binary_name=binary,
                function_name_or_address="0x" + (addr.lstrip("0") or "0"),
                prototype=prototype,
            )
            fixed += 1
        except RuntimeError:
            refused += 1
    print_item(console, "prototypes", f"{fixed} set, {refused} not accepted by Ghidra")


async def _decompile_all(
    session,
    binary: str,
    functions: list[dict],
    read_only: list[tuple[int, bytes]],
    output_dir: Path,
    console: Console,
) -> tuple[int, list[tuple[str, str]]]:
    """Decompile every function and write it as <addr>.json.

    Returns (ok_count, failed) where failed is a list of (address, error).
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    ok = 0
    failed: list[tuple[str, str]] = []

    with make_progress(console) as progress:
        task = progress.add_task("fetching...", total=len(functions))
        for func in functions:
            addr = func["address"]
            progress.update(task, description=f"0x{addr}  {func['name']}")
            try:
                data = await _decompile(session, binary, addr)
                code = _normalize_code(data.get("code") or "")
                code = rewrite_partial_accesses(restore_short_strings(code, read_only))
                if code:
                    pcode = str(data.get("pcode") or "")
                    ctx = FunctionContext(address=addr, ghidra_name=func["name"], code=code, pcode=pcode)
                    (output_dir / f"{addr}.json").write_text(ctx.to_json(), encoding="utf-8")
                    ok += 1
            except Exception as exc:
                failed.append((addr, str(exc)))
                console.print(f"  [red]failed[/red] 0x{addr}: {exc}")
            progress.advance(task)

    return ok, failed


def remove_old_project(project_dir: Path) -> None:
    """Delete the previous Ghidra project; projects are rebuilt, never reused."""
    if not project_dir.exists():
        return
    try:
        # Ghidra holds this file open, so an open project fails here intact.
        for lock in project_dir.rglob("*.lock~"):
            lock.unlink()
        shutil.rmtree(project_dir)
    except OSError as exc:
        raise RuntimeError(
            f"cannot delete the old Ghidra project {project_dir}; "
            f"close it in Ghidra and run again ({exc})"
        ) from exc


async def fetch(
    binary_path: Path,
    output_dir: Path,
    project_dir: Path,
    ghidra_dir: str,
    mcp_exe: str,
    console: Console,
) -> int:
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    print_step(console, "Ghidra fetch")
    print_item(console, "binary", binary_path)
    print_item(console, "output", output_dir)
    print_item(console, "project", project_dir)

    params = StdioServerParameters(
        command=mcp_exe,
        args=[
            "--wait-for-analysis",
            "--project-path", str(project_dir),
            "--project-name", binary_path.name,
            str(binary_path),
        ],
        env={"GHIDRA_INSTALL_DIR": ghidra_dir},
    )

    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            programs = (await _call(session, "list_project_binaries")).get("programs") or []
            if not programs:
                raise RuntimeError("pyghidra-mcp has no loaded binaries")

            binary = programs[0]["name"].lstrip("/")
            print_item(console, "program", binary)
            print_item(console, "status", "waiting for analysis")
            await _wait_until_ready(session, binary)

            functions = await _list_functions(session, binary)
            print_item(console, "functions", len(functions))

            await _fix_prototypes(session, binary, functions, console)

            read_only = read_only_segments(binary_path, await _address_shift(session, binary))
            ok, failed = await _decompile_all(
                session, binary, functions, read_only, output_dir, console
            )

    contexts = load_raw_package(output_dir)
    filtered, dedup_report = dedup_overlap_entries(contexts)
    for entry in dedup_report:
        dropped_path = output_dir / f"{entry['dropped']}.json"
        if dropped_path.exists():
            dropped_path.unlink()
    # Write the report to the parent directory (not raw/) so it doesn't
    # pollute the function JSON set consumed by load_raw_package.
    dedup_report_path = output_dir.parent / "_dedup_report.json"
    dedup_report_path.write_text(
        json.dumps(dedup_report, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    print_item(console, "dedup", f"{len(dedup_report)} redundant entries removed")

    print_step(console, "[green]Ghidra fetch done[/green]")
    print_item(console, "functions", f"{ok} ok, {len(failed)} failed")
    print_item(console, "output", output_dir)
    return 0 if not failed else 2
