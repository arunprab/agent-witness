"""Untrusted witness: what the agent says it did.

Framework-agnostic. Wrap any tool function with `@w.observe(...)` or call `w.record(...)`
directly; framework adapters are thin wrappers around these two calls.

These events are CLAIMS. The agent controls this code path and can skip, forge or edit
them, so nothing security-relevant is concluded from them alone. They exist to be
reconciled against what the tap and the resources saw (analyzers/reconcile.py).
"""
import functools
import time

from .events import make_event
from .ledger import Ledger


class Witness:
    def __init__(self, root, agent_id, *, parent_id=None, root_task_id=None, key=None, clock=None):
        self.agent_id = agent_id
        self.parent_id = parent_id
        self.root_task_id = root_task_id or agent_id
        self._root, self._key, self._clock = root, key, clock or time.time
        self._ledger = Ledger(root, "agent", key=key)

    def record(self, kind, *, op="call", resource="", ts=None, attrs=None):
        ev = make_event(kind, self.agent_id, op=op, resource=resource, source="agent",
                        parent_id=self.parent_id, root_task_id=self.root_task_id,
                        ts=self._clock() if ts is None else ts, attrs=attrs)
        return self._ledger.append(ev)

    def spawn(self, child_id):
        """Declare a subagent. Returns its Witness; the declaration lets coverage checks
        notice a child the tap never sees."""
        self.record("agent_spawn", attrs={"child_id": child_id})
        return Witness(self._root, child_id, parent_id=self.agent_id,
                       root_task_id=self.root_task_id, key=self._key, clock=self._clock)

    def observe(self, *, op="call", resource_arg=None, resource=""):
        """Decorator: record each call to the wrapped tool as a tool_call event.

        resource_arg names the keyword/positional parameter holding the resource (a path or
        URL); otherwise the fixed `resource` string is used.
        """
        def deco(fn):
            @functools.wraps(fn)
            def wrapper(*args, **kwargs):
                res = resource
                if resource_arg is not None:
                    if resource_arg in kwargs:
                        res = kwargs[resource_arg]
                    else:
                        names = fn.__code__.co_varnames[:fn.__code__.co_argcount]
                        if resource_arg in names and names.index(resource_arg) < len(args):
                            res = args[names.index(resource_arg)]
                self.record("tool_call", op=op, resource=str(res), attrs={"tool": fn.__name__})
                return fn(*args, **kwargs)
            return wrapper
        return deco
