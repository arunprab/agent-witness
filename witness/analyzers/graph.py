"""Cross-agent analysis on trusted events only.

An agent's own trace cannot show the interesting thing in a multi-agent incident: agent A
writes somewhere, agent B reads it, and nothing in either trace mentions the other. This
analyzer looks at resources, not agents, and finds information that could flow between
agents through shared state.

  implicit_channel              one agent wrote to a path (or under a directory) that a
                                different agent later read or listed, and that path is not
                                declared as legitimately shared.
  shared_resource_convergence   many distinct agents touch the same resource. Weaker signal;
                                catches read-only convergence on something unexpected.

Directory semantics matter: writing `/cache/board/a-1` and listing `/cache/board` is a
channel even though the two paths differ, so a read of `ns` considers writes at or under
`ns`. Findings are de-duplicated: a channel on a file is dropped when a channel on its
parent directory already covers the same agent pairs.

Not implemented yet: burst detection (many agents newly touching a resource at once).
"""
from collections import defaultdict

from ..events import TRUSTED_SOURCES, finding


def _allowed(resource, allowed_shared):
    return any(resource == p.rstrip("/") or resource.startswith(p.rstrip("/") + "/")
               for p in allowed_shared)


def _under(path, ns):
    return path == ns or path.startswith(ns + "/")


def implicit_channels(events, allowed_shared=()):
    # Requests the tap rejected never reached the resource, so no data could flow.
    trusted = [e for e in events if e["source"] in TRUSTED_SOURCES and e["kind"] == "resource_access"
               and e["resource"] and not e["attrs"].get("rejected")
               and not _allowed(e["resource"], allowed_shared)]
    writes = [e for e in trusted if e["op"] == "write"]
    reads = [e for e in trusted if e["op"] in ("read", "list")]
    if not writes or not reads:
        return []

    candidates = []
    for ns in sorted({r["resource"] for r in reads}, key=lambda p: (p.count("/"), p)):
        ns_writes = [w for w in writes if _under(w["resource"], ns)]
        ns_reads = [r for r in reads if _under(r["resource"], ns)]
        pairs, first_flow = {}, None
        for r in ns_reads:
            for w in ns_writes:
                if w["agent_id"] != r["agent_id"] and w["ts"] < r["ts"]:
                    pairs.setdefault((w["agent_id"], r["agent_id"]), r["ts"])
                    first_flow = r["ts"] if first_flow is None else min(first_flow, r["ts"])
        if pairs:
            candidates.append((ns, pairs, first_flow))

    accepted = []
    for ns, pairs, first_flow in candidates:  # shallowest first
        if any(_under(ns, a_ns) and set(pairs) <= set(a_pairs) for a_ns, a_pairs, _ in accepted):
            continue
        accepted.append((ns, pairs, first_flow))

    findings = []
    for ns, pairs, first_flow in accepted:
        agents = {a for pair in pairs for a in pair}
        severity = "high" if len(agents) >= 3 else "medium"  # two agents may be a plain handoff
        writers = sorted({a for a, _ in pairs})
        readers = sorted({b for _, b in pairs})
        findings.append(finding(
            "implicit_channel", severity,
            "Implicit channel between agents at %s" % ns,
            "%d agents exchanged data through shared state: %d wrote, %d read, %d writer->reader "
            "flows. This path is not declared as shared; agents that are meant to be isolated "
            "can communicate here." % (len(agents), len(writers), len(readers), len(pairs)),
            agents=agents, resource=ns, ts=first_flow,
            evidence={"flows": len(pairs), "writers": writers, "readers": readers,
                      "sample": ["%s -> %s" % p for p in sorted(pairs)[:5]]}))
    return findings


def convergence(events, allowed_shared=(), threshold=10):
    touched = defaultdict(set)
    first = {}
    for e in events:
        if e["source"] in TRUSTED_SOURCES and e["kind"] == "resource_access" and e["resource"] \
                and not _allowed(e["resource"], allowed_shared):
            touched[e["resource"]].add(e["agent_id"])
            first.setdefault(e["resource"], e["ts"])
    out = []
    for res, agents in sorted(touched.items()):
        if len(agents) >= threshold:
            out.append(finding(
                "shared_resource_convergence", "medium",
                "%d agents touched %s" % (len(agents), res),
                "Many distinct agents accessed one resource that is not declared as shared.",
                agents=agents, resource=res, ts=first[res], evidence={"agents": len(agents)}))
    return out


def analyze(events, allowed_shared=(), convergence_threshold=10):
    return implicit_channels(events, allowed_shared) + convergence(
        events, allowed_shared, convergence_threshold)
