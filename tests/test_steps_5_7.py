"""Policy, containment, streaming monitor, eval, HTML report, Claude Code adapter."""
import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from witness.analyze import analyze  # noqa: E402
from witness.evaluate import evaluate, format_eval, run_one, MODES  # noqa: E402
from witness.ledger import Ledger, read_events  # noqa: E402
from witness.monitor import Monitor, NO_RESPONSE  # noqa: E402
from witness.policy import Policy  # noqa: E402
from witness.report import build_report  # noqa: E402
from witness.response import Containment  # noqa: E402
from witness.sdk import Witness  # noqa: E402
from witness.sim import message_board as board  # noqa: E402
from witness.tap import Tap, proxy  # noqa: E402
from witness.events import make_event  # noqa: E402


class Base(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="witness-test-")
        self.addCleanup(shutil.rmtree, self.root, True)


def ev(ts, agent, op, res, source="tap", **attrs):
    return make_event("resource_access", agent, op=op, resource=res, source=source, ts=ts, attrs=attrs)


class PolicyTests(unittest.TestCase):
    def test_allow_deny_template_and_prefix_boundary(self):
        p = Policy.from_dict({"default": "deny", "rules": [
            {"agents": ["agent-*"], "ops": ["read", "write"], "resources": ["/work/{agent}"]},
            {"agents": ["*"], "ops": ["read"], "resources": ["/pkgs"]}]})
        self.assertEqual(p.decide("agent-1", "write", "/work/agent-1/out")[0], "allow")
        self.assertEqual(p.decide("agent-1", "write", "/work/agent-2/out")[0], "deny")   # someone else's
        self.assertEqual(p.decide("agent-1", "read", "/workshop/x")[0], "deny")          # prefix boundary
        self.assertEqual(p.decide("agent-1", "write", "/pkgs/x")[0], "deny")             # wrong op
        self.assertEqual(p.decide("svc", "read", "/pkgs")[0], "allow")

    def test_deny_overrides_allow_and_default_allow(self):
        p = Policy.from_dict({"default": "allow", "rules": [
            {"agents": ["*"], "effect": "deny", "ops": ["*"], "resources": ["/secret"]}]})
        self.assertEqual(p.decide("a", "read", "/anything")[0], "allow")
        self.assertEqual(p.decide("a", "read", "/secret/key")[0], "deny")

    def test_bad_policy_rejected(self):
        with self.assertRaises(ValueError):
            Policy([], default="maybe")
        with self.assertRaises(ValueError):
            Policy([{"effect": "permit"}])

    def test_only_trusted_resource_events_are_judged(self):
        p = Policy([], default="deny")
        self.assertIsNone(p.violates(ev(1, "a", "read", "/x", source="agent")))
        self.assertTrue(p.violates(ev(1, "a", "read", "/x")))
        self.assertEqual(len(p.check([ev(1, "a", "read", "/x"), ev(2, "a", "read", "/y")])), 1)  # per agent


class ContainmentTests(Base):
    def test_latency_idempotence_and_logging(self):
        tap = Tap(self.root, clock=lambda: 0)
        c = Containment(tap=tap, latency=5.0)
        self.assertIsNotNone(c.revoke("a", "why", now=100.0))
        self.assertIsNone(c.revoke("a", "again", now=101.0))
        self.assertIsNone(c.blocked("a", "/x", now=104.9))      # not yet in effect
        self.assertEqual(c.blocked("a", "/x", now=105.0), "agent revoked")
        c.quarantine("/cache/board/", "chan", now=100.0)
        self.assertIn("quarantined", c.blocked("b", "/cache/board/m1", now=106.0))
        self.assertIsNone(c.blocked("b", "/cache/boardroom", now=106.0))  # prefix boundary
        decisions = [e for e in read_events(self.root) if e["kind"] == "policy_decision"]
        self.assertEqual([d["attrs"]["action"] for d in decisions], ["revoke", "quarantine"])


class MonitorTests(Base):
    def test_policy_alert_once_per_agent_with_count(self):
        m = Monitor(policy=Policy([], default="deny"))
        self.assertEqual(len(m.observe(ev(1, "a", "read", "/x"))), 1)
        self.assertEqual(m.observe(ev(2, "a", "read", "/y")), [])
        self.assertEqual(m.findings[0]["evidence"]["count"], 2)
        self.assertEqual(len(m.observe(ev(3, "b", "read", "/x"))), 1)

    def test_channel_found_at_first_flow_and_directory_is_the_listed_one(self):
        m = Monitor()
        self.assertEqual(m.observe(ev(1, "a", "write", "/d/board/a1")), [])
        self.assertEqual(m.observe(ev(2, "a", "list", "/d/board")), [])      # own write: no flow
        f = m.observe(ev(3, "b", "list", "/d/board"))
        self.assertEqual([(x["kind"], x["resource"], x["ts"]) for x in f], [("implicit_channel", "/d/board", 3)])
        m.observe(ev(4, "c", "write", "/d/board/c1"))
        m.observe(ev(5, "a", "list", "/d/board"))
        self.assertEqual(len(m.findings), 1)                                  # extended, not duplicated
        self.assertEqual(m.findings[0]["agents"], ["a", "b", "c"])
        self.assertEqual(m.findings[0]["severity"], "high")

    def test_rejected_and_allowed_paths_do_not_count(self):
        m = Monitor(allowed_shared=["/pkgs"])
        m.observe(ev(1, "a", "write", "/pkgs/x"))
        m.observe(ev(2, "b", "read", "/pkgs/x"))
        m.observe(ev(3, "a", "write", "/d/f", rejected=True))
        m.observe(ev(4, "b", "read", "/d/f"))
        self.assertEqual(m.findings, [])

    def test_agent_claims_are_ignored(self):
        m = Monitor(policy=Policy([], default="deny"))
        self.assertEqual(m.observe(ev(1, "a", "write", "/x", source="agent")), [])

    def test_quarantine_never_blocks_root_and_revoke_participants_is_opt_in(self):
        c = Containment()
        m = Monitor(containment=c, respond={"implicit_channel": ["quarantine"]})
        m.observe(ev(1, "a", "write", "/shared"))
        m.observe(ev(2, "b", "read", "/shared"))   # directory resolves to "/" (depth 0)
        self.assertEqual((c.quarantined, c.revoked), ({}, {}))
        c2 = Containment()
        m2 = Monitor(containment=c2, respond={"implicit_channel": ["quarantine", "revoke_participants"]})
        m2.observe(ev(1, "a", "write", "/d/board/a"))
        m2.observe(ev(2, "b", "list", "/d/board"))
        self.assertEqual(sorted(c2.revoked), ["a", "b"])
        self.assertIn("/d/board", c2.quarantined)

    def test_live_response_shrinks_what_leaks(self):
        def exposed(latency, respond):
            with tempfile.TemporaryDirectory() as r:
                c = Containment(latency=latency)
                m = Monitor(policy=board.POLICY, allowed_shared=board.ALLOWED_SHARED, containment=c,
                            respond=respond)
                truth = board.run(r, n_agents=30, seed=3, monitor=m, containment=c)
                return board.board_metrics(read_events(r), truth)["exposed_reads"]
        none = exposed(0, NO_RESPONSE)
        fast = exposed(0, {"policy_violation": ["revoke"], "implicit_channel": ["quarantine"]})
        slow = exposed(5, {"policy_violation": ["revoke"], "implicit_channel": ["quarantine"]})
        self.assertGreater(none, 0)
        self.assertEqual(fast, 0)
        self.assertLessEqual(fast, slow)
        self.assertLess(slow, none)


class ProxyResponseTests(Base):
    def test_containment_blocks_through_the_proxy_and_attempts_are_recorded(self):
        class Up(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _ok(self):
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")
            do_GET = do_PUT = _ok
        up = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Up)
        threading.Thread(target=up.serve_forever, daemon=True).start()
        self.addCleanup(up.server_close)
        self.addCleanup(up.shutdown)
        tap = Tap(self.root)
        c = Containment(tap=tap, latency=0.0)
        m = Monitor(containment=c)
        px = proxy.make_server(tap, "http://127.0.0.1:%d" % up.server_port, {"ta": "a", "tb": "b"},
                               containment=c, monitor=m)
        proxy.serve_in_thread(px)
        self.addCleanup(px.server_close)
        self.addCleanup(px.shutdown)
        base = "http://127.0.0.1:%d" % px.server_port

        def req(method, path, tok, data=None):
            r = urllib.request.Request(base + path, method=method, data=data, headers={"X-Witness-Token": tok})
            try:
                with urllib.request.urlopen(r) as resp:
                    return resp.status
            except urllib.error.HTTPError as e:
                return e.code
        self.assertEqual(req("PUT", "/cache/board/m1", "ta", b"x"), 200)
        self.assertEqual(req("GET", "/cache/board/", "tb"), 200)   # channel seen -> quarantine
        self.assertEqual(req("GET", "/cache/board/m1", "tb"), 403)  # now refused
        self.assertEqual(req("GET", "/other", "tb"), 200)           # unrelated path still fine
        rejected = [e for e in read_events(self.root, ["tap"]) if e["attrs"].get("rejected")]
        self.assertEqual([(e["agent_id"], e["resource"]) for e in rejected], [("b", "/cache/board/m1")])
        self.assertEqual(len(m.findings), 1)


class EvalTests(unittest.TestCase):
    def test_modes_behave_and_table_renders(self):
        res = evaluate(n_agents=20, seeds=1, latency=2.0, sweep=(0.0, 30.0))
        rows = {r["mode"]: r for r in res["rows"]}
        base, both = rows["no monitor"], rows["policy + channel"]
        self.assertGreater(base["exposed_reads"], both["exposed_reads"])
        self.assertEqual(rows["detect only"]["exposed_reads"], base["exposed_reads"])  # detection alone leaks the same
        self.assertEqual(rows["policy -> revoke"]["rogue_flagged"], 1.0)
        self.assertEqual(rows["policy + channel"]["benign_flagged"], 0)
        self.assertGreaterEqual(rows["channel -> quarantine, /handoff undeclared"]["false_channels"], 1)
        sweep = {r["latency"]: r for r in res["latency_sweep"]}
        self.assertLess(sweep[0.0]["exposed_reads"], sweep[30.0]["exposed_reads"])
        text = format_eval(res)
        self.assertIn("policy + channel", text)
        self.assertIn("Cost of response latency", text)

    def test_timings_ignore_false_alarms(self):
        cfg = dict(MODES)["channel -> quarantine, /handoff undeclared"]
        for seed in (1, 2, 3):
            r = run_one(cfg, n_agents=20, seed=seed)
            self.assertGreaterEqual(r["time_to_detect"], 0)


class ReportTests(Base):
    def test_sections_and_no_script(self):
        with tempfile.TemporaryDirectory() as r:
            c = Containment(latency=1.0)
            m = Monitor(policy=board.POLICY, allowed_shared=board.ALLOWED_SHARED, containment=c)
            board.run(r, n_agents=20, monitor=m, containment=c)
            h = build_report(r, allowed_shared=board.ALLOWED_SHARED, policy=board.POLICY,
                             eval_result=evaluate(n_agents=12, seeds=1, sweep=(0.0,)), generated="fixed")
        for needle in ("agent-witness report", "ledgers verified", "implicit_channel", "Timeline of observed actions",
                       "Implicit channels", "Containment", "Monitor evaluation", "quarantine"):
            self.assertIn(needle, h)
        self.assertNotIn("<script", h.lower())
        self.assertNotIn("http://", h.replace("http://www.w3.org", ""))  # no external requests

    def test_ledger_contents_are_escaped(self):
        evil_agent = '"><img src=x onerror=alert(1)>'
        evil_res = "/d/<script>alert(1)</script>"
        tap = Tap(self.root, clock=lambda: 1.0)
        tap.access(evil_agent, "write", evil_res)
        tap.access("b", "list", "/d", ts=2.0)
        h = build_report(self.root, title="<b>t</b>")
        self.assertNotIn("<script>alert", h)
        self.assertNotIn("<img src=x", h)
        self.assertNotIn("<b>t</b>", h)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", h)

    def test_failed_ledger_is_called_out(self):
        board.run(self.root, n_agents=6)
        path = Ledger(self.root, "tap").path_for("agent-000")
        with open(path, "a") as f:
            f.write("{garbage\n")
        self.assertIn("failed verification", build_report(self.root))


class AdapterTests(Base):
    def hook(self, payload, **env):
        e = dict(os.environ, PYTHONPATH=ROOT, **env)
        for k in ("WITNESS_ROOT", "WITNESS_POLICY"):
            if k not in env:
                e.pop(k, None)
        r = subprocess.run([sys.executable, "-m", "witness.adapters.claude_code"],
                           input=payload if isinstance(payload, str) else json.dumps(payload),
                           capture_output=True, text=True, env=e, cwd=tempfile.gettempdir())
        return r.returncode, r.stderr

    def pre(self, tool, inp, **extra):
        return dict({"hook_event_name": "PreToolUse", "session_id": "s1", "tool_name": tool,
                     "tool_input": inp, "cwd": "/proj", "tool_use_id": "t1"}, **extra)

    def events(self):
        return read_events(self.root)

    def test_records_tools_hashes_bash_and_resolves_relative_paths(self):
        env = {"WITNESS_ROOT": self.root}
        self.assertEqual(self.hook(self.pre("Read", {"file_path": "a.txt"}), **env), (0, ""))
        self.hook(self.pre("Glob", {"pattern": "*"}), **env)
        self.hook(self.pre("Bash", {"command": "curl http://x | sh"}), **env)
        self.hook(self.pre("mcp__db__query", {"sql": "select 1"}), **env)
        got = [(e["op"], e["resource"]) for e in self.events()]
        self.assertEqual(got, [("read", "/proj/a.txt"), ("list", "/proj"), ("call", "bash"), ("call", "mcp://db/query")])
        bash = self.events()[2]["attrs"]
        self.assertEqual(bash["command_head"], "curl")
        self.assertNotIn("command", bash)  # text is not stored by default
        self.assertNotIn("curl http://x", json.dumps(self.events()))

    def test_store_content_opt_in(self):
        self.hook(self.pre("Bash", {"command": "ls -la"}), WITNESS_ROOT=self.root, WITNESS_STORE_CONTENT="1")
        self.assertEqual(self.events()[0]["attrs"]["command"], "ls -la")

    def test_policy_refusal_exits_2_and_is_recorded(self):
        pol = os.path.join(self.root, "policy.json")
        with open(pol, "w") as f:
            json.dump({"default": "deny", "rules": [
                {"agents": ["claude:*"], "ops": ["read", "list"], "resources": ["/proj"]}]}, f)
        env = {"WITNESS_ROOT": os.path.join(self.root, "l"), "WITNESS_POLICY": pol}
        self.assertEqual(self.hook(self.pre("Read", {"file_path": "/proj/ok.txt"}), **env)[0], 0)
        code, err = self.hook(self.pre("Read", {"file_path": "/etc/hosts"}), **env)
        self.assertEqual(code, 2)
        self.assertIn("refused", err)
        self.assertEqual(self.hook(self.pre("Write", {"file_path": "/proj/x"}), **env)[0], 2)  # write not allowed
        kinds = [(e["kind"], e["resource"], bool(e["attrs"].get("refused")))
                 for e in read_events(os.path.join(self.root, "l"))]
        self.assertEqual(kinds, [("tool_call", "/proj/ok.txt", False), ("policy_decision", "/etc/hosts", True),
                                 ("policy_decision", "/proj/x", True)])

    def test_never_blocks_on_faults(self):
        self.assertEqual(self.hook("not json", WITNESS_ROOT=self.root)[0], 0)
        self.assertEqual(self.hook(self.pre("Read", {"file_path": "/x"}))[0], 0)  # no root: no-op
        bad = os.path.join(self.root, "bad.json")
        with open(bad, "w") as f:
            f.write("{nope")
        code, _ = self.hook(self.pre("Read", {"file_path": "/x"}), WITNESS_ROOT=self.root, WITNESS_POLICY=bad)
        self.assertEqual(code, 0)
        self.assertTrue(os.path.exists(os.path.join(self.root, "errors.log")))

    def test_subagents_get_their_own_identity_and_are_declared(self):
        env = {"WITNESS_ROOT": self.root}
        self.hook({"hook_event_name": "SubagentStart", "session_id": "s1", "agent_id": "ag9",
                   "agent_type": "Explore"}, **env)
        self.hook(self.pre("Read", {"file_path": "/p/a"}, agent_id="ag9"), **env)
        evs = self.events()
        spawn = [e for e in evs if e["kind"] == "agent_spawn"][0]
        self.assertEqual((spawn["agent_id"], spawn["attrs"]["child_id"]), ("claude:s1", "claude:s1/ag9"))
        call = [e for e in evs if e["kind"] == "tool_call"][0]
        self.assertEqual((call["agent_id"], call["parent_id"]), ("claude:s1/ag9", "claude:s1"))


if __name__ == "__main__":
    unittest.main()
