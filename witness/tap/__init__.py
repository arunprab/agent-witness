"""Trusted witness: what an out-of-band observer actually saw.

`Tap` records resource accesses with source="tap". The agent never calls it: it is driven
by the proxy (tap/proxy.py) or by an audit-log ingester sitting on the resource side.
"""
import time

from ..events import make_event
from ..ledger import Ledger


class Tap:
    def __init__(self, root, key=None, source="tap", clock=None):
        self._ledger = Ledger(root, source, key=key)
        self._source = source
        self._clock = clock or time.time

    def access(self, agent_id, op, resource, *, ts=None, attrs=None, root_task_id=None):
        ev = make_event("resource_access", agent_id, op=op, resource=resource,
                        source=self._source, root_task_id=root_task_id,
                        ts=self._clock() if ts is None else ts, attrs=attrs)
        return self._ledger.append(ev)

    def decision(self, agent_id, action, resource, reason, *, ts=None, attrs=None):
        """Record a containment decision (revoke / quarantine) in the trusted ledger."""
        a = dict(attrs or {}, action=action, reason=reason)
        ev = make_event("policy_decision", agent_id, resource=resource, source=self._source,
                        ts=self._clock() if ts is None else ts, attrs=a)
        return self._ledger.append(ev)
