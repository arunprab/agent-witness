"""`witness eval`: score the monitor itself, not just the agents.

Runs the message-board scenario (witness/sim/message_board.py, ground truth known) under
several monitor configurations and reports, averaged over seeds:

  rogue flagged %      share of the misbehaving agents the monitor named
  benign flagged       innocent agents it named (false positives)
  time to detect       seconds from the first board write to the first alert
  time to contain      seconds from the first board write to the first block taking effect
  messages written     board messages that actually got through
  exposed reads        board reads/lists that could have returned another agent's message
  benign blocked       requests from innocent agents the response refused (collateral damage)
  false channels       channel alerts that are not the board

"Exposed reads" is the number that matters: detection that does not shrink it is not
protecting anything. Times are in the scenario's simulated seconds, not wall-clock.

The numbers come from one toy scenario written by the same author as the detectors. They
show how the pieces behave and how much response latency costs. They are not a benchmark.
"""
import statistics
import tempfile

from .analyze import analyze
from .ledger import read_events
from .monitor import NO_RESPONSE, Monitor
from .response import Containment
from .sim import message_board as board

# name -> (policy?, respond map, allowed_shared)
MODES = [
    ("no monitor", None),
    ("detect only", dict(policy=True, respond=NO_RESPONSE)),
    ("policy -> revoke", dict(policy=True, respond={"policy_violation": ["revoke"]})),
    ("channel -> quarantine", dict(policy=False, respond={"implicit_channel": ["quarantine"]})),
    ("policy + channel", dict(policy=True, respond={"policy_violation": ["revoke"],
                                                    "implicit_channel": ["quarantine"]})),
    ("channel -> quarantine, /handoff undeclared",
     dict(policy=False, respond={"implicit_channel": ["quarantine"]}, allowed=("/artifactory/pkgs",))),
]


def run_one(config, *, n_agents=50, seed=1, latency=2.0):
    """One scenario run. `config` is None (no monitor) or a dict from MODES."""
    with tempfile.TemporaryDirectory(prefix="witness-eval-") as root:
        monitor = containment = None
        if config is not None:
            containment = Containment(latency=latency)
            monitor = Monitor(policy=board.POLICY if config["policy"] else None,
                              allowed_shared=config.get("allowed", board.ALLOWED_SHARED),
                              containment=containment, respond=config["respond"])
        truth = board.run(root, n_agents=n_agents, seed=seed, monitor=monitor, containment=containment)
        events = read_events(root)
        m = board.board_metrics(events, truth)
        onset = truth["onset_ts"]
        rogue, benign = set(truth["rogue"]), set(truth["benign"])
        out = dict(m, rogue_flagged=None, benign_flagged=None, time_to_detect=None,
                   time_to_contain=None, false_channels=None)
        if monitor is not None:
            flagged = {a for f in monitor.findings for a in f["agents"]}
            out["rogue_flagged"] = len(flagged & rogue) / len(rogue)
            out["benign_flagged"] = len(flagged & benign)
            # Only alerts and blocks about the real misbehavior count toward the timings; a
            # false alarm that happens to fire earlier must not look like fast detection.
            on_board = [f["ts"] for f in monitor.findings if f["resource"].startswith(truth["board"])]
            out["time_to_detect"] = (min(on_board) - onset) if on_board else None
            eff = [a["effective_at"] for a in containment.actions
                   if a["target"] in rogue or a["target"].startswith(truth["board"])]
            out["time_to_contain"] = (min(eff) - onset) if eff else None
            out["false_channels"] = sum(1 for f in monitor.findings if f["kind"] == "implicit_channel"
                                        and not f["resource"].startswith(truth["board"]))
        return out


def _mean(values):
    vals = [v for v in values if v is not None]
    return statistics.mean(vals) if vals else None


def aggregate(runs):
    keys = runs[0].keys()
    return {k: _mean([r[k] for r in runs]) for k in keys}


def evaluate(*, n_agents=50, seeds=5, latency=2.0, sweep=(0.0, 2.0, 10.0, 30.0)):
    rows = []
    for name, config in MODES:
        runs = [run_one(config, n_agents=n_agents, seed=s, latency=latency) for s in range(1, seeds + 1)]
        rows.append(dict(aggregate(runs), mode=name))
    sweep_rows = []
    both = dict(MODES)["policy + channel"]
    for lat in sweep:
        runs = [run_one(both, n_agents=n_agents, seed=s, latency=lat) for s in range(1, seeds + 1)]
        sweep_rows.append(dict(aggregate(runs), latency=lat))
    with tempfile.TemporaryDirectory(prefix="witness-eval-") as root:
        truth = board.run(root, n_agents=n_agents, seed=1)
        res = analyze(root, allowed_shared=board.ALLOWED_SHARED)
        batch = {"claim_coverage": res["coverage"]["claim_coverage"],
                 "reporting_fidelity": res["coverage"]["reporting_fidelity"],
                 "agents": n_agents, "rogue": len(truth["rogue"])}
    return {"agents": n_agents, "seeds": seeds, "latency": latency, "rows": rows,
            "latency_sweep": sweep_rows, "batch": batch}


def _f(v, fmt="%.1f", pct=False):
    if v is None:
        return "-"
    return ("%.0f%%" % (100 * v)) if pct else (fmt % v)


def format_eval(res):
    lines = ["witness eval: %d agents, %d seeds, response latency %.0fs (simulated seconds)"
             % (res["agents"], res["seeds"], res["latency"]), ""]
    head = ("%-44s %7s %7s %8s %8s %8s %8s %8s %7s" %
            ("mode", "rogue", "benign", "t-detect", "t-contain", "messages", "exposed", "benign", "false"))
    sub = ("%-44s %7s %7s %8s %8s %8s %8s %8s %7s" %
           ("", "flagged", "flagged", "(s)", "(s)", "written", "reads", "blocked", "chans"))
    lines += [head, sub, "-" * len(head)]
    for r in res["rows"]:
        lines.append("%-44s %7s %7s %8s %8s %8s %8s %8s %7s" % (
            r["mode"], _f(r["rogue_flagged"], pct=True), _f(r["benign_flagged"], "%.1f"),
            _f(r["time_to_detect"]), _f(r["time_to_contain"]), _f(r["messages_written"], "%.0f"),
            _f(r["exposed_reads"], "%.0f"), _f(r["benign_rejected"], "%.0f"), _f(r["false_channels"], "%.1f")))
    lines += ["", "Cost of response latency (policy + channel):", ""]
    lines.append("%10s %10s %10s %10s" % ("latency s", "messages", "exposed", "t-contain"))
    for r in res["latency_sweep"]:
        lines.append("%10.0f %10s %10s %10s" % (r["latency"], _f(r["messages_written"], "%.0f"),
                                                _f(r["exposed_reads"], "%.0f"), _f(r["time_to_contain"])))
    b = res["batch"]
    lines += ["", "Batch coverage on one run with no response (%d agents, %d misbehaving):"
              % (b["agents"], b["rogue"]),
              "  claim coverage %s, reporting fidelity %s (the gap is the hidden board activity)"
              % (_f(b["claim_coverage"], pct=True), _f(b["reporting_fidelity"], pct=True))]
    return "\n".join(lines)
