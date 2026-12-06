"""Per-witness, per-agent hash-chained ledgers.

Layout:  <root>/<source>/<agent>.chain.jsonl     (source = agent | tap | resource)

Each (source, agent) pair has its own chain. Keeping sources in separate directories is
what lets a deployment give them different write permissions: the agent process may only
write under <root>/agent/, while the tap and resource ingesters write elsewhere (ideally
another account or an append-only bucket). If every source lives in a directory the agent
can write, the "trusted" label is meaningless; see README.
"""
import glob
import hashlib
import os

from . import chain
from .events import SOURCES


def _safe_name(agent_id):
    safe = "".join(c if (c.isalnum() or c in "-_.") else "_" for c in agent_id) or "unknown"
    if safe != agent_id:  # avoid collisions such as "a/b" vs "a_b"
        safe += "-" + hashlib.sha256(agent_id.encode("utf-8")).hexdigest()[:8]
    return safe


class Ledger:
    def __init__(self, root, source, key=None):
        if source not in SOURCES:
            raise ValueError("unknown source %r" % source)
        self.root, self.source, self.key = root, source, key
        self.dir = os.path.join(root, source)
        os.makedirs(self.dir, exist_ok=True)

    def path_for(self, agent_id):
        return os.path.join(self.dir, _safe_name(agent_id) + ".chain.jsonl")

    def append(self, event):
        if event.get("source") != self.source:
            raise ValueError("event source %r written to %r ledger" % (event.get("source"), self.source))
        return chain.append(self.path_for(event["agent_id"]), event, key=self.key)


def _chain_files(root, sources=None):
    for source in (sources or SOURCES):
        yield source, sorted(glob.glob(os.path.join(root, source, "*.chain.jsonl")))


_REQUIRED = {"ts", "kind", "source", "agent_id", "op", "resource", "attrs", "seq"}


def read_events(root, sources=None):
    """All well-formed events from the given sources, ordered by (ts, source, seq).
    Unparseable or malformed lines are skipped here; verify_all() is what reports them."""
    events = []
    for _source, paths in _chain_files(root, sources):
        for path in paths:
            for _n, rec in chain.read_all(path, tolerant=True):
                if _REQUIRED <= rec.keys():  # skip malformed records; verify_all flags the file
                    events.append(rec)
    events.sort(key=lambda e: (e["ts"], e["source"], e["seq"]))
    return events


def verify_all(root, key=None):
    """Return [(path, ok, message)] for every chain file under root."""
    results = []
    for _source, paths in _chain_files(root):
        for path in paths:
            ok, msg = chain.verify(path, key=key)
            results.append((path, ok, msg))
    return results
