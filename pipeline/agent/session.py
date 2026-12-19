from __future__ import annotations

import re
import threading
from dataclasses import dataclass, field
from typing import Any

from pipeline.agent.catalog import FunctionCatalog
from pipeline.agent.graph import CallGraph
from pipeline.registry import NamingRegistry, StructRegistry


@dataclass
class ReviewSession:
    graph: CallGraph
    catalog: FunctionCatalog
    registry: NamingRegistry | None = None       # None during pre-scan
    struct_registry: StructRegistry | None = None  # None during pre-scan
    changes: list[dict[str, Any]] = field(default_factory=list)
    # (agent, address) pairs whose current source the agent has already seen
    _reads: set[tuple[str, str]] = field(default_factory=set)
    # identifier (or "struct X") that a global rename removed -> its new name
    _retired: dict[str, str] = field(default_factory=dict)

    # Multi-agent support
    # address -> name of the agent that owns edits to it ('' in single-agent mode)
    _edit_lock: dict[str, str] = field(default_factory=dict)
    changes_by_agent: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    # Per-thread agent name. threading.local ensures each specialist agent
    # running in the ThreadPoolExecutor has its own _agent_name, so concurrent
    # record_change calls are attributed to the correct agent. The previous
    # shared-string implementation caused all changes to be attributed to
    # whichever agent last called set_agent (the "attribution bug").
    _agent_name: threading.local = field(
        default_factory=threading.local, repr=False, compare=False
    )

    # Serialises all mutations of the multi-agent accumulators above
    # (changes, changes_by_agent, _edit_lock). Without this, four concurrent
    # specialist agents racing on changes.append() can lose entries and two
    # agents can simultaneously pass the ``address in _edit_lock`` check and
    # both edit the same function.
    _state_lock: threading.Lock = field(
        default_factory=threading.Lock, repr=False, compare=False
    )

    def set_agent(self, name: str) -> None:
        """Set the active agent name for change attribution.

        Binds the name to the calling thread via threading.local, so each
        concurrent specialist agent in the ThreadPoolExecutor has its own
        attribution context.
        """
        with self._state_lock:
            self._agent_name.name = name  # type: ignore[attr-defined]
            if name not in self.changes_by_agent:
                self.changes_by_agent[name] = []

    def _current_agent(self) -> str:
        """Return the agent name bound to the calling thread (or '')."""
        return getattr(self._agent_name, "name", "")

    def record_change(self, change: dict[str, Any]) -> None:
        """Record a change, attributed to the current agent.

        All mutations of ``changes`` and ``changes_by_agent`` must go through
        this method so they are serialised by ``_state_lock``. Direct
        ``self.changes.append(...)`` calls from tool code bypass the lock and
        reintroduce the race this method exists to prevent.
        """
        with self._state_lock:
            self.changes.append(change)
            agent = self._current_agent()
            if agent:
                self.changes_by_agent.setdefault(agent, []).append(change)

    def acquire_edit(self, address: str) -> bool:
        """Try to acquire exclusive edit rights for a function.

        Returns True if the calling agent now owns (or already owned) the
        function, False if another agent owns it.  Ownership lasts for the
        session, so the owner can keep refining its edit while other agents
        skip the function.

        The ownership check and the claim are performed atomically under
        ``_state_lock``; without it, two agents can both observe the address
        as unlocked and both proceed to edit.
        """
        agent = self._current_agent()
        with self._state_lock:
            return self._edit_lock.setdefault(address, agent) == agent

    def owns_edit(self, address: str) -> bool:
        """Return True if the calling agent already owns ``address``."""
        with self._state_lock:
            return self._edit_lock.get(address) == self._current_agent()

    def release_edit(self, address: str) -> None:
        """Give up ownership of a function the calling agent did not change."""
        agent = self._current_agent()
        with self._state_lock:
            if self._edit_lock.get(address) == agent:
                del self._edit_lock[address]

    def first_read(self, address: str) -> bool:
        """Mark ``address`` as read; True if the calling agent must see the source.

        Tracked per agent: each one has its own conversation, so source shown to
        one agent is not visible to the others.
        """
        key = (self._current_agent(), address)
        with self._state_lock:
            if key in self._reads:
                return False
            self._reads.add(key)
            return True

    def source_changed(self, address: str) -> None:
        """Let every agent read ``address`` again and have the graph re-parse it."""
        self.graph.mark_changed(address)
        with self._state_lock:
            self._reads = {key for key in self._reads if key[1] != address}

    def retire_name(self, old: str, new: str) -> None:
        """Remember that a global rename replaced ``old`` with ``new``."""
        with self._state_lock:
            self._retired.pop(new, None)
            self._retired[old] = new

    def stale_names(self, code: str) -> str:
        """Return an error message if ``code`` brings back a renamed identifier.

        An agent may submit code written from source it read before another agent
        renamed a symbol; accepting it would silently undo that rename.
        """
        with self._state_lock:
            retired = dict(self._retired)
        found = []
        for old, new in retired.items():
            if re.search(r"\b" + r"\s+".join(map(re.escape, old.split())) + r"\b", code):
                while new in retired:
                    new = retired[new]
                found.append(f"{old} -> {new}")
        if not found:
            return ""
        return (
            "Rejected: the new code uses names that were renamed across the code set: "
            + ", ".join(found)
            + ". Use the new names (read_function shows the current source)."
        )

    def node_or_error(self, address: str):
        node = self.graph.resolve(address)
        if node is None:
            known = ", ".join(f"0x{a}" for a in sorted(self.graph.nodes)[:12])
            return None, f"No function at {address!r}. Examples: {known} ..."
        return node, ""
