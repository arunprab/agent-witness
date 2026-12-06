"""Response: turn a finding into containment, and record that it happened.

Detection is not containment. An alert nobody acts on protects nothing, and the interesting
number is how long misbehavior ran before it was actually stopped. `Containment` keeps
what is currently blocked and when each block took effect, so that delay is measurable.

Two actions:
    revoke(agent)        block every request from this agent
    quarantine(prefix)   block every request to this resource prefix, from anyone

`Containment` is a real blocker for traffic that goes through the proxy tap (the proxy
asks `blocked()` before forwarding). For any other gateway, implement the same two methods
(for example: revoke an IAM key, add a deny rule to a bucket policy) and pass your object
to the Monitor instead; nothing else changes.

`latency` models the gap between deciding and the block taking effect (a human approving,
a credential cache expiring). A block decided at time t is enforced from t + latency.
Every decision is also written to the trusted ledger as a `policy_decision` event.
"""
import time

from .events import norm_resource


class Containment:
    def __init__(self, tap=None, latency=0.0, clock=None):
        self._tap = tap
        self.latency = latency
        self._clock = clock or time.time
        self.revoked = {}       # agent_id -> effective_ts
        self.quarantined = {}   # resource prefix -> effective_ts
        self.actions = []       # every decision, in order

    def _record(self, action, target, reason, now):
        entry = {"action": action, "target": target, "reason": reason,
                 "decided_at": now, "effective_at": now + self.latency}
        self.actions.append(entry)
        if self._tap is not None:
            self._tap.decision(target if action == "revoke" else "monitor", action,
                               "" if action == "revoke" else target, reason, ts=now,
                               attrs={"effective_at": entry["effective_at"]})
        return entry

    def revoke(self, agent_id, reason="", now=None):
        now = self._clock() if now is None else now
        if agent_id in self.revoked:
            return None  # already contained; do not log it again
        entry = self._record("revoke", agent_id, reason, now)
        self.revoked[agent_id] = entry["effective_at"]
        return entry

    def quarantine(self, prefix, reason="", now=None):
        prefix = norm_resource(prefix)
        now = self._clock() if now is None else now
        if prefix in self.quarantined:
            return None
        entry = self._record("quarantine", prefix, reason, now)
        self.quarantined[prefix] = entry["effective_at"]
        return entry

    def blocked(self, agent_id, resource, now=None):
        """Return a reason string if this request must be refused right now, else None."""
        now = self._clock() if now is None else now
        t = self.revoked.get(agent_id)
        if t is not None and now >= t:
            return "agent revoked"
        for prefix, t in self.quarantined.items():
            if now >= t and (resource == prefix or resource.startswith(prefix.rstrip("/") + "/")):
                return "resource quarantined: %s" % prefix
        return None
