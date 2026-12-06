"""Run every analyzer over a ledger root and return one result."""
from .analyzers import coverage as coverage_mod
from .analyzers import graph, reconcile
from .events import finding
from .ledger import read_events, verify_all

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


def analyze(root, *, scopes=("/",), allowed_shared=(), window=5.0, key=None, convergence_threshold=10,
            policy=None):
    integrity = verify_all(root, key=key)
    findings = []
    for path, ok, msg in integrity:
        if not ok:
            findings.append(finding("ledger_tampered", "high", "Ledger failed verification: %s" % path,
                                    msg, evidence={"path": path}))
    events = read_events(root)
    f_rec, rec_stats = reconcile.reconcile(events, scopes=scopes, window=window)
    f_cov, cov_stats = coverage_mod.coverage(events, rec_stats)
    f_graph = graph.analyze(events, allowed_shared=allowed_shared,
                            convergence_threshold=convergence_threshold)
    findings += f_rec + f_cov + f_graph
    if policy is not None:
        findings += policy.check(events)
    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["ts"] if f["ts"] is not None else 0))
    return {
        "events": len(events),
        "ledgers": len(integrity),
        "ledgers_ok": sum(1 for _, ok, _ in integrity if ok),
        "findings": findings,
        "reconcile": rec_stats,
        "coverage": cov_stats,
    }
