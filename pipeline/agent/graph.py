from __future__ import annotations

import re
import threading
from dataclasses import dataclass, field
from pathlib import Path

from pipeline.addresses import addr_key, normalize_address
from pipeline.c_source import first_function_name
from pipeline.paths import FUNCTIONS_SUBDIR
from pipeline.registry import PLACEHOLDER_RE


_CALL_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\(")


@dataclass
class FunctionNode:
    addr: str
    name: str
    path: Path
    callees: set[str] = field(default_factory=set)
    placeholders: set[str] = field(default_factory=set)
    # Path to the reconstruction artifact named.c. Multi-agent edits to
    # codeql/src must be mirrored here so the human-readable artifact stays
    # consistent with what CLARIS sees. None when the named.c file does not
    # exist (e.g. source mode, or reconstruction was skipped).
    named_c_path: Path | None = None
    # Every identifier followed by "(" in the source; callees is the known subset.
    called_names: set[str] = field(default_factory=set)


class CallGraph:
    def __init__(self, codeql_dir: Path) -> None:
        self.nodes: dict[str, FunctionNode] = {}
        self._name_to_addr: dict[str, str] = {}
        # Held for every read-modify-write of the source files, so a rename that
        # sweeps all files and an edit of one file cannot overwrite each other,
        # and for reads, so no tool sees a half-written file. Acquire it before
        # ReviewSession._state_lock, never the other way round.
        self.source_lock = threading.RLock()
        # Nodes whose source changed since they were last parsed. Queries re-parse
        # them first, so names and edges always match the current files.
        self._dirty: set[str] = set()
        self.version = 0
        self._build(codeql_dir)

    def read_source(self, node: FunctionNode) -> str:
        with self.source_lock:
            return node.path.read_text(encoding="utf-8", errors="ignore")

    def _build(self, codeql_dir: Path) -> None:
        # reconstruction/functions sits at package_dir/reconstruction/functions,
        # while codeql/src sits at package_dir/codeql/src. Derive the functions
        # dir from codeql_dir so CallGraph stays self-contained.
        package_dir = codeql_dir.parent.parent
        functions_dir = package_dir / FUNCTIONS_SUBDIR
        for path in sorted(codeql_dir.glob("0x*.c")):
            head = path.stem[2:] if path.stem.startswith("0x") else path.stem
            addr = addr_key(head.split("_", 1)[0])
            text = path.read_text(encoding="utf-8", errors="ignore")
            name = first_function_name(text)
            if not name:
                if "_" in head:
                    name = head.split("_", 1)[1]
                else:
                    name = f"FUN_{addr}"
            # Locate the corresponding reconstruction artifact. The functions
            # dir uses 8-digit zero-padded lowercase hex addresses as directory
            # names (e.g. 0x0040326c). addr_key strips leading zeros, so we
            # re-normalize via normalize_address which zero-pads to 8 digits.
            named_c_path: Path | None = None
            if functions_dir.is_dir():
                addr_padded = normalize_address(addr)  # e.g. "0040326c"
                candidate = functions_dir / f"0x{addr_padded}" / "named.c"
                if candidate.is_file():
                    named_c_path = candidate
            self.nodes[addr] = FunctionNode(
                addr=addr, name=name, path=path, named_c_path=named_c_path
            )
            self._scan(self.nodes[addr], text)
        self._link()

    @staticmethod
    def _scan(node: FunctionNode, text: str) -> None:
        node.called_names = set(_CALL_RE.findall(text))
        node.placeholders = set(PLACEHOLDER_RE.findall(text))

    def _link(self) -> None:
        """Rebuild the name index and call edges from the scanned nodes."""
        self._name_to_addr = {}
        for addr, node in self.nodes.items():
            self._name_to_addr.setdefault(node.name, addr)
        for addr, node in self.nodes.items():
            node.callees = {
                name for name in node.called_names
                if self._name_to_addr.get(name, addr) != addr
            }

    def mark_changed(self, address: str) -> None:
        with self.source_lock:
            self._dirty.add(address)

    def refresh(self) -> int:
        """Re-parse changed sources; return a version that grows with each change."""
        with self.source_lock:
            if self._dirty:
                for addr in self._dirty:
                    node = self.nodes[addr]
                    text = self.read_source(node)
                    # Keep the last known name while an edit leaves the file unparsable.
                    node.name = first_function_name(text) or node.name
                    self._scan(node, text)
                self._dirty.clear()
                self._link()
                self.version += 1
            return self.version

    def resolve(self, address: str) -> FunctionNode | None:
        self.refresh()
        return self.nodes.get(addr_key(address))

    def addr_of(self, name: str) -> str | None:
        self.refresh()
        return self._name_to_addr.get(name)

    def callers(self, address: str) -> list[FunctionNode]:
        node = self.resolve(address)
        if node is None:
            return []
        return [n for n in self.nodes.values() if node.name in n.callees]

    def callee_nodes(self, address: str) -> list[FunctionNode]:
        node = self.resolve(address)
        if node is None:
            return []
        out = []
        for callee_name in sorted(node.callees):
            callee_addr = self._name_to_addr.get(callee_name)
            if callee_addr and callee_addr in self.nodes:
                out.append(self.nodes[callee_addr])
        return out
