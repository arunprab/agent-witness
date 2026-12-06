"""Declarative access policy, checked against trusted observations.

A policy says which agent may do which operation on which resources. Anything not allowed
is a violation (default deny), unless the policy sets "default": "allow". This is separate
from the implicit-channel analyzer on purpose: policy catches what you thought to forbid,
the channel analyzer catches shared state nobody listed.

JSON shape:

    {
      "default": "deny",
      "rules": [
        {"agents": ["*"],        "ops": ["read"],          "resources": ["/artifactory/pkgs"]},
        {"agents": ["agent-*"],  "ops": ["read", "list"],  "resources": ["/tasks/{agent}"]},
        {"agents": ["agent-*"],  "ops": ["read", "write", "list"], "resources": ["/work/{agent}"]},
        {"agents": ["*"], "effect": "deny", "ops": ["*"],  "resources": ["/artifactory/cache"]}
      ]
    }

* `agents` are fnmatch globs; `ops` use "*" for any; `resources` are path prefixes
  (`/work` matches `/work` and `/work/x`, not `/workshop`).
* `{agent}` in a resource is replaced by the acting agent's id, so one rule can say
  "each agent may touch its own workspace".
* A matching deny wins over any allow.
"""
import fnmatch
import json

from .analyzers.common import group_by_agent


def _prefix_match(resource, prefix):
    prefix = prefix.rstrip("/") or "/"
    return prefix == "/" or resource == prefix or resource.startswith(prefix + "/")


class Policy:
    def __init__(self, rules, default="deny"):
        if default not in ("allow", "deny"):
            raise ValueError("default must be 'allow' or 'deny'")
        for r in rules:
            if r.get("effect", "allow") not in ("allow", "deny"):
                raise ValueError("rule effect must be 'allow' or 'deny': %r" % r)
        self.rules, self.default = list(rules), default

    @classmethod
    def from_dict(cls, d):
        return cls(d.get("rules", []), d.get("default", "deny"))

    @classmethod
    def load(cls, path):
        with open(path, "r", encoding="utf-8") as f:
            return cls.from_dict(json.load(f))

    def _matches(self, rule, agent, op, resource):
        if not any(fnmatch.fnmatchcase(agent, g) for g in rule.get("agents", ["*"])):
            return False
        ops = rule.get("ops", ["*"])
        if "*" not in ops and op not in ops:
            return False
        return any(_prefix_match(resource, r.replace("{agent}", agent))
                   for r in rule.get("resources", ["/"]))

    def decide(self, agent, op, resource):
        """Return ("allow"|"deny", reason)."""
        allowed = False
        for i, rule in enumerate(self.rules):
            if self._matches(rule, agent, op, resource):
                if rule.get("effect", "allow") == "deny":
                    return "deny", "rule %d denies it" % i
                allowed = True
        if allowed:
            return "allow", "allowed by rule"
        return self.default, "no rule allows it (default %s)" % self.default

    def violates(self, event):
        """Return a reason string if this trusted resource_access event breaks policy, else None."""
        if event["kind"] != "resource_access" or event["source"] == "agent" or not event["resource"]:
            return None
        verdict, reason = self.decide(event["agent_id"], event["op"], event["resource"])
        return reason if verdict == "deny" else None

    def check(self, events):
        """Batch check: one finding per agent, with examples."""
        bad = [e for e in events if self.violates(e)]
        return group_by_agent(
            bad, "policy_violation", "high", "Agent broke access policy",
            "%d action(s) were outside what policy allows for this agent.")
