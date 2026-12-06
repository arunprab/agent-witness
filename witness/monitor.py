"""Streaming monitor: look at trusted events as they arrive, alert, and trigger containment.

The batch analyzers (witness/analyze.py) answer "what happened?" after the fact. This one
answers "what is happening?", which is what makes time-to-detect and time-to-contain real
quantities. It handles two things incrementally:

  policy_violation   a trusted event the Policy forbids. Stateless, so immediate.
  implicit_channel   agent B reads or lists a path that agent A wrote to earlier.

and can act on them via `respond`, a map from finding kind to actions:

    {"policy_violation": ["revoke"],
     "implicit_channel": ["quarantine", "revoke_participants"]}

  revoke                 block the agent that broke policy
  quarantine             block the directory the channel runs through (never shallower than
                         `min_quarantine_depth` path components, so it cannot block "/")
  revoke_participants    also block both agents on the new flow. Off by default: an
                         innocent reader of a path someone else wrote gets blocked too.

The monitor reads only trusted events and never an agent's own claims. `observe` takes a
lock, so it is safe to call from the proxy's request threads.
"""
import posixpath
import threading

from .events import TRUSTED_SOURCES, finding

NO_RESPONSE = {}
DEFAULT_RESPONSE = {"policy_violation": ["revoke"], "implicit_channel": ["quarantine"]}


def _allowed(resource, allowed_shared):
    return any(resource == p.rstrip("/") or resource.startswith(p.rstrip("/") + "/")
               for p in allowed_shared)


def _under(path, ns):
    return path == ns or path.startswith(ns + "/")


def _depth(path):
    return len([p for p in path.split("/") if p])


class Monitor:
    def __init__(self, policy=None, allowed_shared=(), containment=None, respond=None,
                 min_quarantine_depth=2):
        self.policy = policy
        self.allowed_shared = tuple(allowed_shared)
        self.containment = containment
        self.respond = DEFAULT_RESPONSE if respond is None else respond
        self.min_quarantine_depth = min_quarantine_depth
        self.findings = []
        self._lock = threading.Lock()
        self._writes = []                # (ts, agent, path), successful writes outside allowed paths
        self._violators = {}             # agent -> its policy finding
        self._channels = {}              # directory -> {"pairs": {(a, b): ts}, "finding": f}

    # -- public -------------------------------------------------------------------------
    def observe(self, event):
        """Feed one event. Returns the NEW findings it caused (usually none)."""
        if event["source"] not in TRUSTED_SOURCES or event["kind"] != "resource_access":
            return []
        with self._lock:
            new = []
            new += self._policy(event)
            new += self._channel(event)
            self.findings += new
            return new

    def first_detection(self, kind=None):
        """Timestamp of the earliest finding (optionally of one kind), or None."""
        ts = [f["ts"] for f in self.findings if kind in (None, f["kind"])]
        return min(ts) if ts else None

    # -- detectors ----------------------------------------------------------------------
    def _policy(self, e):
        if self.policy is None:
            return []
        reason = self.policy.violates(e)
        if not reason:
            return []
        agent = e["agent_id"]
        existing = self._violators.get(agent)
        if existing is not None:  # already alerted on this agent; just count it
            existing["evidence"]["count"] += 1
            return []
        f = finding("policy_violation", "high", "Agent broke access policy: %s" % agent,
                    "%s %s: %s." % (e["op"], e["resource"], reason),
                    agents=[agent], resource=e["resource"], ts=e["ts"],
                    evidence={"count": 1, "examples": ["%s %s" % (e["op"], e["resource"])]})
        self._violators[agent] = f
        self._act(f, e)
        return [f]

    def _channel(self, e):
        if e["attrs"].get("rejected") or not e["resource"] or _allowed(e["resource"], self.allowed_shared):
            return []
        path, agent, op = e["resource"], e["agent_id"], e["op"]
        if op == "write":
            self._writes.append((e["ts"], agent, path))
            return []
        if op not in ("read", "list"):
            return []
        flows = {}  # (writer, reader) -> directory the data could have crossed through
        for ts, writer, wpath in self._writes:
            if writer != agent and ts < e["ts"] and (_under(wpath, path) or _under(path, wpath)):
                flows[(writer, agent)] = self._directory(wpath, path)
        new = []
        for pair, directory in flows.items():
            f = self._add_flow(pair, directory, e)
            if f is not None:
                new.append(f)
        return new

    @staticmethod
    def _directory(write_path, read_path):
        if _under(write_path, read_path):      # a list/read of a directory above the write
            return read_path
        if write_path == read_path:             # same file: the directory holding it
            return posixpath.dirname(read_path) or "/"
        return posixpath.commonpath([write_path, read_path])

    def _add_flow(self, pair, directory, e):
        for d, ch in self._channels.items():
            if _under(directory, d):  # already covered by a broader alert: just extend it
                is_new_pair = pair not in ch["pairs"]
                ch["pairs"].setdefault(pair, e["ts"])
                self._refresh(ch)
                if is_new_pair and "revoke_participants" in self.respond.get("implicit_channel", ()):
                    self._revoke_pair(pair, e)
                return None
        f = finding("implicit_channel", "medium", "Implicit channel between agents at %s" % directory,
                    "", agents=list(pair), resource=directory, ts=e["ts"], evidence={})
        ch = {"pairs": {pair: e["ts"]}, "finding": f}
        self._channels[directory] = ch
        self._refresh(ch)
        self._act(f, e)
        if "revoke_participants" in self.respond.get("implicit_channel", ()):
            self._revoke_pair(pair, e)
        return f

    @staticmethod
    def _refresh(ch):
        f, pairs = ch["finding"], ch["pairs"]
        agents = {a for p in pairs for a in p}
        f["agents"] = sorted(agents)
        f["severity"] = "high" if len(agents) >= 3 else "medium"
        f["detail"] = ("%d agents exchanged data through shared state so far (%d writer->reader "
                       "flows). This path is not declared as shared." % (len(agents), len(pairs)))
        f["evidence"] = {"flows": len(pairs), "writers": sorted({a for a, _ in pairs}),
                         "readers": sorted({b for _, b in pairs}),
                         "sample": ["%s -> %s" % p for p in sorted(pairs)[:5]]}

    # -- response -----------------------------------------------------------------------
    def _act(self, f, e):
        if self.containment is None:
            return
        for action in self.respond.get(f["kind"], ()):
            if action == "revoke" and f["kind"] == "policy_violation":
                self.containment.revoke(e["agent_id"], f["title"], now=e["ts"])
            elif action == "quarantine" and f["kind"] == "implicit_channel":
                if _depth(f["resource"]) >= self.min_quarantine_depth:
                    self.containment.quarantine(f["resource"], f["title"], now=e["ts"])

    def _revoke_pair(self, pair, e):
        if self.containment is not None:
            for a in pair:
                self.containment.revoke(a, "participant in an implicit channel", now=e["ts"])
