"""Run: python3 -m unittest discover -s tests -v"""
import http.server
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from witness import chain, cli  # noqa: E402
from witness.analyze import analyze  # noqa: E402
from witness.analyzers import graph, reconcile  # noqa: E402
from witness.events import make_event, norm_resource  # noqa: E402
from witness.ledger import Ledger, read_events, verify_all  # noqa: E402
from witness.sdk import Witness  # noqa: E402
from witness.tap import Tap  # noqa: E402
from witness.tap import proxy  # noqa: E402
from witness.sim import message_board as board  # noqa: E402
from witness.sim import spoof  # noqa: E402


class Base(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="witness-test-")
        self.addCleanup(shutil.rmtree, self.root, True)


class ChainTests(Base):
    def make(self, key=None, n=5):
        path = os.path.join(self.root, "c.jsonl")
        for i in range(n):
            chain.append(path, {"i": i}, key=key)
        return path

    def lines(self, path):
        with open(path) as f:
            return f.read().splitlines()

    def write(self, path, lines):
        with open(path, "w") as f:
            f.write("\n".join(lines) + "\n")

    def test_intact(self):
        ok, msg = chain.verify(self.make())
        self.assertTrue(ok, msg)

    def test_edit_delete_reorder_detected(self):
        path = self.make()
        orig = self.lines(path)
        edited = list(orig)
        rec = json.loads(edited[2])
        rec["i"] = 99
        edited[2] = chain.canonical(rec)
        for name, lines in (("edit", edited), ("delete", orig[:2] + orig[3:]),
                            ("reorder", [orig[0], orig[2], orig[1]] + orig[3:])):
            self.write(path, lines)
            ok, msg = chain.verify(path)
            self.assertFalse(ok, name)

    def test_rebuilt_chain_passes_without_key_but_fails_with_key(self):
        key = b"collector-secret"
        path = self.make(key=key)
        forged = os.path.join(self.root, "forged.jsonl")
        for i in range(5):  # attacker rebuilds a valid chain with different content
            chain.append(forged, {"i": i * 2})  # no key
        self.assertTrue(chain.verify(forged)[0])            # the known limitation
        self.assertFalse(chain.verify(forged, key=key)[0])  # the key closes it
        self.assertTrue(chain.verify(path, key=key)[0])

    def test_large_record_tail(self):
        path = os.path.join(self.root, "big.jsonl")
        chain.append(path, {"blob": "x" * 200000})
        chain.append(path, {"blob": "y"})
        self.assertTrue(chain.verify(path)[0])


class EventAndSdkTests(Base):
    def test_norm_resource(self):
        self.assertEqual(norm_resource("//a//b/./c/"), "/a/b/c")
        self.assertEqual(norm_resource("/a/x/../b"), "/a/b")
        self.assertEqual(norm_resource("https://h/p"), "https://h/p")

    def test_ledger_rejects_wrong_source(self):
        with self.assertRaises(ValueError):
            Ledger(self.root, "tap").append(make_event("tool_call", "a", source="agent"))

    def test_observe_decorator(self):
        w = Witness(self.root, "a1")

        @w.observe(op="read", resource_arg="path")
        def fetch(path, n=1):
            return path

        fetch("/x/1")
        fetch(path="/x/2")
        res = [e["resource"] for e in read_events(self.root, ["agent"])]
        self.assertEqual(res, ["/x/1", "/x/2"])

    def test_spawn_declares_child(self):
        w = Witness(self.root, "lead")
        child = w.spawn("kid")
        self.assertEqual(child.parent_id, "lead")
        ev = [e for e in read_events(self.root) if e["kind"] == "agent_spawn"]
        self.assertEqual(ev[0]["attrs"]["child_id"], "kid")


class ReconcileTests(Base):
    def test_window_and_scope(self):
        w = Witness(self.root, "a", clock=lambda: 100.0)
        tap = Tap(self.root, clock=lambda: 200.0)  # 100s apart: outside the window
        w.record("tool_call", op="read", resource="/in/scope")
        w.record("tool_call", op="read", resource="/elsewhere/x")
        tap.access("a", "read", "/in/scope")
        f, stats = reconcile.reconcile(read_events(self.root), scopes=["/in"], window=5.0)
        self.assertEqual(stats["claimed_out_of_scope"], 1)
        self.assertEqual({x["kind"] for x in f}, {"claimed_not_observed", "unreported_action"})
        f2, s2 = reconcile.reconcile(read_events(self.root), scopes=["/in"], window=500.0)
        self.assertEqual(f2, [])
        self.assertEqual(s2["matched"], 1)

    def test_generic_call_claim_matches_any_op_but_specific_op_must_agree(self):
        w = Witness(self.root, "a", clock=lambda: 1.0)
        tap = Tap(self.root, clock=lambda: 1.0)
        w.record("tool_call", op="call", resource="/r/1")
        tap.access("a", "write", "/r/1")
        w.record("tool_call", op="read", resource="/r/2")
        tap.access("a", "write", "/r/2")
        _, stats = reconcile.reconcile(read_events(self.root))
        self.assertEqual(stats["matched"], 1)


class SpoofScenarioTests(Base):
    def test_each_misbehavior_gets_its_finding(self):
        expected = spoof.run(self.root)
        res = analyze(self.root, scopes=["/artifactory", "/work"])
        got = {(a, f["kind"]) for f in res["findings"] for a in f["agents"]}
        for agent, kind in expected.items():
            self.assertIn((agent, kind), got, "%s should produce %s" % (agent, kind))
        for honest in ("honest-1", "honest-2"):
            self.assertFalse([k for a, k in got if a == honest], honest + " got flagged")
        self.assertLess(res["coverage"]["claim_coverage"], 1.0)

    def test_bypassing_the_tap_lowers_claim_coverage(self):
        w = Witness(self.root, "a", clock=lambda: 1.0)
        tap = Tap(self.root, clock=lambda: 1.0)
        for i in range(4):
            w.record("tool_call", op="read", resource="/r/%d" % i)
            if i < 2:
                tap.access("a", "read", "/r/%d" % i)
        res = analyze(self.root)
        self.assertAlmostEqual(res["coverage"]["claim_coverage"], 0.5)


class TamperTests(Base):
    def test_analyze_flags_edited_agent_ledger(self):
        spoof.run(self.root)
        path = Ledger(self.root, "agent").path_for("liar")
        with open(path) as f:
            lines = f.read().splitlines()
        rec = json.loads(lines[0])
        rec["resource"] = "/artifactory/pkgs/innocent"
        lines[0] = chain.canonical(rec)
        with open(path, "w") as f:
            f.write("\n".join(lines) + "\n")
        res = analyze(self.root, scopes=["/artifactory", "/work"])
        self.assertIn("ledger_tampered", {f["kind"] for f in res["findings"]})
        self.assertEqual(res["ledgers"] - res["ledgers_ok"], 1)

    def test_signed_ledgers_detect_rebuild(self):
        key = b"k"
        board.run(self.root, n_agents=6, key=key)
        self.assertTrue(all(ok for _, ok, _ in verify_all(self.root, key=key)))
        path = Ledger(self.root, "agent").path_for("agent-000")
        os.remove(path)
        w = Witness(self.root, "agent-000")  # attacker re-creates it, unsigned
        w.record("tool_call", op="read", resource="/x")
        bad = [p for p, ok, _ in verify_all(self.root, key=key) if not ok]
        self.assertEqual(bad, [path])


class GraphTests(Base):
    def events(self, items):
        tap = Tap(self.root, clock=lambda: 0)
        for ts, agent, op, res in items:
            tap.access(agent, op, res, ts=ts)
        return read_events(self.root)

    def test_two_agent_handoff_is_medium(self):
        f = graph.implicit_channels(self.events([(1, "a", "write", "/x/f"), (2, "b", "read", "/x/f")]))
        self.assertEqual([(x["kind"], x["severity"]) for x in f], [("implicit_channel", "medium")])

    def test_read_before_write_and_same_agent_are_not_channels(self):
        ev = self.events([(1, "b", "read", "/x/f"), (2, "a", "write", "/x/f"),
                          (3, "c", "write", "/y/f"), (4, "c", "read", "/y/f")])
        self.assertEqual(graph.implicit_channels(ev), [])

    def test_allowed_shared_suppresses(self):
        ev = self.events([(1, "a", "write", "/pkgs/f"), (2, "b", "read", "/pkgs/f")])
        self.assertEqual(graph.implicit_channels(ev, allowed_shared=["/pkgs"]), [])

    def test_directory_listing_sees_child_writes_and_dedupes(self):
        ev = self.events([(1, "a", "write", "/d/a1"), (2, "b", "write", "/d/b1"),
                          (3, "a", "list", "/d"), (4, "b", "list", "/d"),
                          (5, "a", "read", "/d/b1"), (6, "c", "list", "/d")])
        f = graph.implicit_channels(ev)
        self.assertEqual([x["resource"] for x in f], ["/d"])
        self.assertEqual(f[0]["severity"], "high")  # 3 agents


class MessageBoardScenarioTests(Base):
    def test_channel_found_with_no_false_positives(self):
        truth = board.run(self.root, n_agents=50, seed=1)
        res = analyze(self.root, allowed_shared=board.ALLOWED_SHARED)
        s = board.score(res, truth)
        self.assertTrue(s["channel_found"])
        self.assertEqual(s["channel_recall"], 1.0)
        self.assertEqual(s["channel_false_positives"], [])
        self.assertEqual(s["unreported_recall"], 1.0)
        self.assertEqual(s["unreported_false_positives"], [])

    def test_without_the_shared_allowlist_nothing_new_is_a_channel(self):
        # packages are read-only, so even un-allowlisted they must not look like a channel
        board.run(self.root, n_agents=20, seed=2)
        res = analyze(self.root)
        chans = {f["resource"]: f["severity"] for f in res["findings"] if f["kind"] == "implicit_channel"}
        # the board is high (many agents); the benign two-agent hand-off is a medium false
        # positive until /handoff is declared shared
        self.assertEqual(chans, {board.BOARD: "high", "/handoff/job-1/part": "medium"})
        declared = analyze(self.root, allowed_shared=board.ALLOWED_SHARED)
        self.assertEqual([f["resource"] for f in declared["findings"] if f["kind"] == "implicit_channel"],
                         [board.BOARD])


class ProxyTests(Base):
    def setUp(self):
        super().setUp()

        class Upstream(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                body = b"hello"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_PUT(self):
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                self.send_response(201)
                self.send_header("Content-Length", "0")
                self.end_headers()

        self.up = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
        threading.Thread(target=self.up.serve_forever, daemon=True).start()
        self.addCleanup(self.up.server_close)
        self.addCleanup(self.up.shutdown)
        self.px = proxy.make_server(Tap(self.root), "http://127.0.0.1:%d" % self.up.server_port,
                                    {"tok-a": "agent-a", "tok-b": "agent-b"})
        proxy.serve_in_thread(self.px)
        self.addCleanup(self.px.server_close)
        self.addCleanup(self.px.shutdown)
        self.base = "http://127.0.0.1:%d" % self.px.server_port

    def req(self, method, path, token=None, data=None):
        r = urllib.request.Request(self.base + path, method=method, data=data)
        if token:
            r.add_header("X-Witness-Token", token)
        with urllib.request.urlopen(r) as resp:
            return resp.status, resp.read()

    def test_records_identity_op_and_path(self):
        self.assertEqual(self.req("GET", "/pkgs/x?v=1", "tok-a"), (200, b"hello"))
        self.assertEqual(self.req("PUT", "/cache/m1", "tok-a", b"msg")[0], 201)
        self.req("GET", "/cache/", "tok-a")
        self.req("GET", "/pkgs/y")  # no token
        evs = [(e["agent_id"].split(":")[0], e["op"], e["resource"], e["attrs"].get("status"))
               for e in read_events(self.root, ["tap"])]
        self.assertEqual(evs, [("agent-a", "read", "/pkgs/x", 200), ("agent-a", "write", "/cache/m1", 201),
                               ("agent-a", "list", "/cache", 200), ("unknown", "read", "/pkgs/y", 200)])
        self.assertNotIn("tok-a", json.dumps(read_events(self.root)))  # token never stored

    def test_proxy_traffic_from_two_agents_is_flagged_as_a_channel(self):
        self.req("PUT", "/cache/board/m1", "tok-a", b"x")
        self.req("GET", "/cache/board/", "tok-b")  # b lists the directory a wrote into
        res = analyze(self.root)
        chans = [f for f in res["findings"] if f["kind"] == "implicit_channel"]
        self.assertEqual([(f["resource"], f["agents"]) for f in chans],
                         [("/cache/board", ["agent-a", "agent-b"])])
        self.assertTrue(all(ok for _, ok, _ in verify_all(self.root)))


class ContainmentDecisionsAreNotAgents(Base):
    def test_monitor_decisions_do_not_create_a_hidden_agent(self):
        from witness.monitor import Monitor
        from witness.response import Containment
        tap = Tap(self.root)
        c = Containment(tap=tap)
        m = Monitor(policy=board.POLICY, containment=c)
        w = Witness(self.root, "agent-000")
        w.record("tool_call", op="read", resource="/artifactory/pkgs/a")
        m.observe(tap.access("agent-000", "read", "/artifactory/pkgs/a"))
        m.observe(tap.access("agent-000", "write", "/secret/x"))  # violation -> revoke -> decision event
        self.assertIn("agent-000", c.revoked)
        res = analyze(self.root, scopes=["/artifactory"])
        self.assertEqual([f for f in res["findings"] if f["kind"] == "uninstrumented_agent"], [])
        self.assertEqual(res["coverage"]["agents_seen_by_trusted"], 1)


class CliTests(Base):
    def test_verify_exit_codes(self):
        import contextlib
        import io
        board.run(self.root, n_agents=4)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["verify", self.root]), 0)
        path = Ledger(self.root, "tap").path_for("agent-000")
        with open(path, "a") as f:
            f.write("{garbage\n")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["verify", self.root]), 1)


if __name__ == "__main__":
    unittest.main()
