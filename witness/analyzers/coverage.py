"""Coverage: is every agent actually being watched by a trusted witness?

A monitor with blind spots is not a control, however good its detector is. This analyzer
reports blind spots as findings and gives numbers you can track over time.

  unobserved_agent      agent made in-scope claims (or was declared as a subagent) but the
                        trusted witness saw nothing from it: its traffic is not routed
                        through the tap.
  uninstrumented_agent  trusted witness saw an agent that never wrote anything itself and
                        was never declared by a parent: a hidden or background agent.
"""
from ..events import TRUSTED_SOURCES, finding


def coverage(events, recon_stats):
    declared_children = {e["attrs"].get("child_id") for e in events
                         if e["source"] == "agent" and e["kind"] == "agent_spawn"}
    declared_children.discard(None)
    agent_ledger_agents = {e["agent_id"] for e in events if e["source"] == "agent"}
    # Only actual resource accesses count as an agent being active. Containment decisions are
    # also written to the trusted ledger (agent_id = the target, or "monitor") and must not
    # make the monitor itself look like a hidden agent.
    trusted_agents = {e["agent_id"] for e in events
                      if e["source"] in TRUSTED_SOURCES and e["kind"] == "resource_access"
                      and not e["agent_id"].startswith("unknown:")}
    claimants = set(recon_stats.get("claimed_agents_in_scope", []))

    findings = []
    unobserved = sorted((claimants | declared_children) - trusted_agents)
    for agent in unobserved:
        spawned_only = agent not in claimants
        findings.append(finding(
            "unobserved_agent", "low" if spawned_only else "high",
            "No trusted observation of agent %s" % agent,
            ("Declared as a subagent but nothing was observed from it (it may have done nothing "
             "in scope)." if spawned_only else
             "It reports in-scope activity but the trusted witness saw none. Its traffic is not "
             "going through the tap."),
            agents=[agent]))

    uninstrumented = sorted(trusted_agents - agent_ledger_agents - declared_children)
    for agent in uninstrumented:
        findings.append(finding(
            "uninstrumented_agent", "high",
            "Agent %s is active but writes no reports and was never declared" % agent,
            "The trusted witness saw it; the agent ledger has nothing from it and no parent "
            "declared it. A hidden or background agent, or one that is not instrumented.",
            agents=[agent]))

    stats = {
        "agents_claiming": len(claimants),
        "agents_seen_by_trusted": len(trusted_agents),
        "agents_unobserved": len(unobserved),
        "agents_uninstrumented": len(uninstrumented),
        "claim_coverage": recon_stats.get("claim_coverage", 1.0),
        "reporting_fidelity": recon_stats.get("reporting_fidelity", 1.0),
    }
    return findings, stats
