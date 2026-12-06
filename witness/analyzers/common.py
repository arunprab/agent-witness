"""Helpers shared by analyzers."""
from collections import defaultdict

from ..events import finding


def group_by_agent(evs, kind, severity, title, detail_fmt):
    """One finding per agent, with a count and a few examples (not one per event)."""
    per_agent = defaultdict(list)
    for e in evs:
        per_agent[e["agent_id"]].append(e)
    out = []
    for agent, items in sorted(per_agent.items()):
        items.sort(key=lambda e: e["ts"])
        sample = ["%s %s" % (i["op"], i["resource"]) for i in items[:5]]
        out.append(finding(kind, severity, "%s: %s" % (title, agent), detail_fmt % len(items),
                           agents=[agent], resource=items[0]["resource"], ts=items[0]["ts"],
                           evidence={"count": len(items), "examples": sample}))
    return out
