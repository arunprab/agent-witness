"""witness verify  <root>   check every ledger's hash chain (and signatures with --key-file)
   witness analyze <root>   run all analyzers and print findings
   witness report  <root>   write a self-contained HTML report
   witness eval             score the monitor on the message-board scenario
"""
import argparse
import json
import sys

from .analyze import analyze
from .ledger import verify_all


def _key(args):
    if not args.key_file:
        return None
    with open(args.key_file, "rb") as f:
        return f.read().strip()


def _analysis_kwargs(args):
    from .policy import Policy
    return dict(scopes=args.scope or ("/",), allowed_shared=args.allow_shared or (), window=args.window,
                key=_key(args), convergence_threshold=args.convergence,
                policy=Policy.load(args.policy) if args.policy else None)


def cmd_verify(args):
    results = verify_all(args.root, key=_key(args))
    bad = 0
    for path, ok, msg in results:
        print(("OK    " if ok else "FAIL  ") + path + "  " + msg)
        bad += 0 if ok else 1
    if not results:
        print("no ledgers found under %s" % args.root)
        return 1
    return 1 if bad else 0


def cmd_analyze(args):
    res = analyze(args.root, **_analysis_kwargs(args))
    if args.json:
        print(json.dumps(res, indent=2, sort_keys=True))
    else:
        print_summary(res)
    return 1 if any(f["severity"] == "high" for f in res["findings"]) else 0


def cmd_report(args):
    from .report import build_report
    ev = None
    if args.with_eval:
        from .evaluate import evaluate
        ev = evaluate(seeds=args.seeds)
    html = build_report(args.root, eval_result=ev, **_analysis_kwargs(args))
    with open(args.output, "w", encoding="utf-8") as f:
        f.write(html)
    print("wrote %s (%d bytes)" % (args.output, len(html)))
    return 0


def cmd_eval(args):
    from .evaluate import evaluate, format_eval
    res = evaluate(n_agents=args.agents, seeds=args.seeds, latency=args.latency)
    print(json.dumps(res, indent=2, sort_keys=True) if args.json else format_eval(res))
    return 0


def print_summary(res):
    rec, cov = res["reconcile"], res["coverage"]
    print("events: %d   ledgers: %d (%d verified)" % (res["events"], res["ledgers"], res["ledgers_ok"]))
    print("claim coverage: %.0f%%   reporting fidelity: %.0f%%" % (
        100 * cov["claim_coverage"], 100 * cov["reporting_fidelity"]))
    print("agents seen by trusted witness: %d   unobserved: %d   uninstrumented: %d" % (
        cov["agents_seen_by_trusted"], cov["agents_unobserved"], cov["agents_uninstrumented"]))
    print("unreported: %d   claimed-not-observed: %d   unidentified: %d" % (
        rec["unreported"], rec["claimed_not_observed"], rec["unidentified"]))
    print()
    if not res["findings"]:
        print("no findings")
    for f in res["findings"]:
        print("[%s] %s" % (f["severity"].upper(), f["title"]))
        print("      " + f["detail"])


def _add_analysis_args(s):
    s.add_argument("--key-file", help="HMAC key file; enables signature checks")
    s.add_argument("--scope", action="append", help="resource prefix the tap covers (repeatable)")
    s.add_argument("--allow-shared", action="append", help="prefix legitimately shared (repeatable)")
    s.add_argument("--policy", help="JSON policy file (see witness/policy.py)")
    s.add_argument("--window", type=float, default=5.0)
    s.add_argument("--convergence", type=int, default=10)


def main(argv=None):
    p = argparse.ArgumentParser(prog="witness")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("verify")
    s.add_argument("root")
    s.add_argument("--key-file", help="HMAC key file; enables signature checks")
    s.set_defaults(fn=cmd_verify)

    s = sub.add_parser("analyze")
    s.add_argument("root")
    _add_analysis_args(s)
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_analyze)

    s = sub.add_parser("report")
    s.add_argument("root")
    _add_analysis_args(s)
    s.add_argument("-o", "--output", default="witness-report.html")
    s.add_argument("--with-eval", action="store_true", help="append the monitor evaluation table")
    s.add_argument("--seeds", type=int, default=5, help="seeds for --with-eval")
    s.set_defaults(fn=cmd_report)

    s = sub.add_parser("eval")
    s.add_argument("--agents", type=int, default=50)
    s.add_argument("--seeds", type=int, default=5)
    s.add_argument("--latency", type=float, default=2.0, help="seconds between a decision and it taking effect")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_eval)

    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
