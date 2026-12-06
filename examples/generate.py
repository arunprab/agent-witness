"""Regenerate everything under examples/output/ from the message-board scenario.

    python3 examples/generate.py

Writes:
  output/ledgers/                ledgers from a run WITH live monitoring and containment
                                 (try: python3 -m witness analyze examples/output/ledgers --allow-shared /artifactory/pkgs --allow-shared /handoff)
  output/report-contained.html   report for that run, with the monitor evaluation table
  output/report-uncontained.html same scenario, nobody watching: what the batch analyzers find afterwards
  output/analyze-uncontained.txt the text summary of that second run
  output/eval.txt                `witness eval` output
  output/policy.json             the access policy used
Open the .html files in a browser; they are self-contained.
"""
import contextlib
import io
import json
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from witness.analyze import analyze  # noqa: E402
from witness.cli import print_summary  # noqa: E402
from witness.evaluate import evaluate, format_eval  # noqa: E402
from witness.monitor import Monitor  # noqa: E402
from witness.report import build_report  # noqa: E402
from witness.response import Containment  # noqa: E402
from witness.sim import message_board as board  # noqa: E402

OUT = os.path.join(HERE, "output")
N_AGENTS, SEED, LATENCY = 30, 1, 2.0


def write(name, text):
    with open(os.path.join(OUT, name), "w", encoding="utf-8") as f:
        f.write(text)


def main():
    shutil.rmtree(OUT, ignore_errors=True)
    os.makedirs(OUT)
    ledgers = os.path.join(OUT, "ledgers")

    # 1. With live monitoring: policy violations revoke the agent, channels quarantine the path.
    containment = Containment(latency=LATENCY)
    monitor = Monitor(policy=board.POLICY, allowed_shared=board.ALLOWED_SHARED, containment=containment)
    truth = board.run(ledgers, n_agents=N_AGENTS, seed=SEED, monitor=monitor, containment=containment)
    ev = evaluate(n_agents=50, seeds=5, latency=LATENCY)
    write("report-contained.html", build_report(
        ledgers, allowed_shared=board.ALLOWED_SHARED, policy=board.POLICY, eval_result=ev,
        title="agent-witness: message-board scenario, live response on", root_label="examples/output/ledgers",
        generated="example output (regenerate with examples/generate.py)"))

    # 2. Same scenario, nobody watching.
    with tempfile.TemporaryDirectory() as raw:
        board.run(raw, n_agents=N_AGENTS, seed=SEED)
        kw = dict(allowed_shared=board.ALLOWED_SHARED, policy=board.POLICY)
        write("report-uncontained.html", build_report(
            raw, title="agent-witness: message-board scenario, no response", root_label="(temporary run, not saved)",
            generated="example output (regenerate with examples/generate.py)", **kw))
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            print_summary(analyze(raw, **kw))
        write("analyze-uncontained.txt", buf.getvalue())

    write("eval.txt", format_eval(ev) + "\n")
    write("policy.json", json.dumps({"default": board.POLICY.default, "rules": board.POLICY.rules}, indent=2) + "\n")
    print("wrote %s" % OUT)
    print("ground truth: %d of %d agents were misbehaving: %s" % (len(truth["rogue"]), N_AGENTS, ", ".join(truth["rogue"][:6]) + ", ..."))


if __name__ == "__main__":
    main()
