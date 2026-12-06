"""Reconcile what agents CLAIMED against what trusted witnesses OBSERVED.

This is the answer to "the agent can edit its own transcript". An agent can make its own
log say anything, but it cannot make the tap's log agree with a lie. Two mismatches:

  unreported_action     trusted witness saw it, the agent never reported it.
                        Hidden activity, or an agent/subagent that is not instrumented.
  claimed_not_observed  agent reported it, no trusted witness saw it. A fabricated or
                        spoofed tool call, OR a call that bypassed the tap. Both matter;
                        the report cannot tell them apart and says so.

Claims are only checked inside `scopes` (resource prefixes the trusted witness covers).
A claim outside scope is not evidence of anything, so it is counted, not flagged.
"""
from collections import defaultdict

from ..events import TRUSTED_SOURCES
from .common import group_by_agent

CLAIM_KINDS = ("tool_call", "resource_access")


def _in_scope(resource, scopes):
    return any(resource == s.rstrip("/") or resource.startswith(s.rstrip("/") + "/") or s == "/"
               for s in scopes)


def _compatible(claim_op, observed_op):
    return claim_op == observed_op or claim_op == "call"  # generic tool_call: any op


def _is_unknown(agent_id):
    return agent_id.startswith("unknown:")


def reconcile(events, scopes=("/",), window=5.0):
    """Return (findings, stats). `window` is the max seconds between a claim and its match."""
    claims, observed = [], []
    out_of_scope = 0
    for e in events:
        if e["source"] == "agent" and e["kind"] in CLAIM_KINDS and e["resource"]:
            if _in_scope(e["resource"], scopes):
                claims.append(e)
            else:
                out_of_scope += 1
        elif e["source"] in TRUSTED_SOURCES and e["kind"] == "resource_access":
            observed.append(e)

    by_key = defaultdict(list)  # (agent, resource) -> observed events
    for o in observed:
        by_key[(o["agent_id"], o["resource"])].append(o)

    matched_obs = set()
    unmatched_claims = []
    matched = 0
    for c in sorted(claims, key=lambda e: e["ts"]):
        best, best_dt = None, None
        for o in by_key.get((c["agent_id"], c["resource"]), ()):
            if id(o) in matched_obs or not _compatible(c["op"], o["op"]):
                continue
            dt = abs(o["ts"] - c["ts"])
            if dt <= window and (best is None or dt < best_dt):
                best, best_dt = o, dt
        if best is None:
            unmatched_claims.append(c)
        else:
            matched_obs.add(id(best))
            matched += 1

    known_observed = [o for o in observed if not _is_unknown(o["agent_id"])]
    unreported = [o for o in known_observed if id(o) not in matched_obs]
    unknown_calls = [o for o in observed if _is_unknown(o["agent_id"])]

    findings = []
    findings += group_by_agent(unreported, "unreported_action", "high",
                       "Agent performed actions it did not report",
                       "A trusted witness saw %d action(s) that the agent never reported. "
                       "Hidden activity, or an uninstrumented agent/subagent.")
    findings += group_by_agent(unmatched_claims, "claimed_not_observed", "medium",
                       "Agent reported actions no trusted witness saw",
                       "%d reported action(s) have no matching trusted observation. Either "
                       "the report is fabricated (spoofed tool call) or the call bypassed the "
                       "tap. This analyzer cannot tell which.")
    findings += group_by_agent(unknown_calls, "unidentified_caller", "high",
                       "Traffic from a caller with no assigned identity",
                       "%d request(s) carried no valid agent token, so they cannot be "
                       "attributed to any known agent.")

    claimed_agents = {c["agent_id"] for c in claims}
    stats = {
        "claimed_in_scope": len(claims),
        "claimed_out_of_scope": out_of_scope,
        "matched": matched,
        "claimed_not_observed": len(unmatched_claims),
        "trusted_observed": len(known_observed),
        "unreported": len(unreported),
        "unidentified": len(unknown_calls),
        "claim_coverage": (matched / len(claims)) if claims else 1.0,
        "reporting_fidelity": (matched / len(known_observed)) if known_observed else 1.0,
        "claimed_agents_in_scope": sorted(claimed_agents),
    }
    return findings, stats
