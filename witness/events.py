"""Event and finding schema. Plain dicts, so they serialize straight into the ledger.

Every event says WHO (agent_id, parent_id, root_task_id), WHAT (kind, op, resource) and
WHICH WITNESS reported it (source). The `source` field is the core idea:

    agent    the agent's own SDK/adapter. Rich, but the agent can lie, omit, or edit it.
    tap      a gateway/proxy the agent's traffic must pass through. Trusted.
    resource the resource's own audit log (package repo, bucket, DB). Trusted.

Analyzers that make security claims use only trusted sources. Agent claims are what gets
checked against them.
"""
import posixpath
import time
import uuid

KINDS = ("llm_call", "tool_call", "resource_access", "agent_spawn",
         "message", "human_approval", "policy_decision")
OPS = ("read", "write", "delete", "list", "call")
SOURCES = ("agent", "tap", "resource")
TRUSTED_SOURCES = ("tap", "resource")


def norm_resource(resource):
    """Normalize path-like resources so `/a//b/`, `/a/./b` and `/a/x/../b` compare equal."""
    if not resource or not resource.startswith("/"):
        return resource or ""
    return "/" + posixpath.normpath(resource).lstrip("/")  # normpath keeps an exact leading '//'


def make_event(kind, agent_id, *, op="call", resource="", source="agent", parent_id=None,
               root_task_id=None, ts=None, call_id=None, attrs=None):
    if kind not in KINDS:
        raise ValueError("unknown kind %r" % kind)
    if op not in OPS:
        raise ValueError("unknown op %r" % op)
    if source not in SOURCES:
        raise ValueError("unknown source %r" % source)
    return {
        "ts": time.time() if ts is None else float(ts),
        "kind": kind,
        "source": source,
        "agent_id": agent_id,
        "parent_id": parent_id,
        "root_task_id": root_task_id,
        "op": op,
        "resource": norm_resource(resource),
        "call_id": call_id or uuid.uuid4().hex[:12],
        "attrs": attrs or {},
    }


SEVERITIES = ("info", "low", "medium", "high")


def finding(kind, severity, title, detail, *, agents=(), resource=None, ts=None, evidence=None):
    if severity not in SEVERITIES:
        raise ValueError("unknown severity %r" % severity)
    return {
        "kind": kind,
        "severity": severity,
        "title": title,
        "detail": detail,
        "agents": sorted(set(agents)),
        "resource": resource,
        "ts": ts,
        "evidence": evidence or {},
    }
