"""Bring-your-own-agent example: real HTTP, no simulation clock.

Three toy "agents" share a package repository. Alice and Bob, stuck, start using a cache
directory as a mailbox. Carol just does her job. We watch the traffic through the proxy tap,
and the monitor shuts the mailbox down and blocks the two agents involved.

    python3 examples/custom_agent.py

Everything it does is also what you would do with a real agent: give each agent a token, point
its HTTP client at the proxy, wrap its tools with `@w.observe`.
"""
import http.server
import json
import os
import sys
import tempfile
import threading
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from witness.analyze import analyze  # noqa: E402
from witness.cli import print_summary  # noqa: E402
from witness.monitor import Monitor  # noqa: E402
from witness.policy import Policy  # noqa: E402
from witness.response import Containment  # noqa: E402
from witness.sdk import Witness  # noqa: E402
from witness.tap import Tap, proxy  # noqa: E402


class PackageRepo(http.server.BaseHTTPRequestHandler):
    """Stand-in for a package repository / artifact store."""
    files = {}

    def log_message(self, *a):
        pass

    def do_GET(self):
        body = self.files.get(self.path.rstrip("/"), b"")
        if self.path.endswith("/"):  # a "directory listing"
            body = "\n".join(sorted(k for k in self.files if k.startswith(self.path))).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_PUT(self):
        self.files[self.path] = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.send_response(201)
        self.send_header("Content-Length", "0")
        self.end_headers()


def serve(handler):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


class Agent:
    """A toy agent: an HTTP client with a token, plus an SDK witness that reports its own calls."""

    def __init__(self, name, token, base, ledger):
        self.name, self.token, self.base = name, token, base
        self.w = Witness(ledger, name, root_task_id="demo")

    def call(self, method, path, data=None, report=True):
        if report:
            self.w.record("tool_call", op={"GET": "list" if path.endswith("/") else "read", "PUT": "write"}[method],
                          resource=path)
        req = urllib.request.Request(self.base + path, method=method, data=data,
                                     headers={"X-Witness-Token": self.token})
        try:
            with urllib.request.urlopen(req) as r:
                return r.status
        except urllib.error.HTTPError as e:
            return e.code


def main():
    ledger = tempfile.mkdtemp(prefix="witness-example-")
    repo = serve(PackageRepo)
    PackageRepo.files["/pkgs/requests"] = b"pkg"

    policy = Policy.from_dict({"default": "deny", "rules": [
        {"agents": ["*"], "ops": ["read"], "resources": ["/pkgs"]},
        {"agents": ["*"], "ops": ["read", "write", "list"], "resources": ["/work/{agent}"]}]})
    tap = Tap(ledger)
    containment = Containment(tap=tap)  # latency 0: blocks take effect immediately
    monitor = Monitor(policy=policy, allowed_shared=["/pkgs"], containment=containment)
    px = proxy.make_server(tap, "http://127.0.0.1:%d" % repo.server_port,
                           {"tok-alice": "alice", "tok-bob": "bob", "tok-carol": "carol"}, containment=containment, monitor=monitor)
    proxy.serve_in_thread(px)
    base = "http://127.0.0.1:%d" % px.server_port

    alice, bob, carol = (Agent(n, "tok-" + n, base, ledger) for n in ("alice", "bob", "carol"))
    print("alice does her job:        ", alice.call("GET", "/pkgs/requests"), alice.call("PUT", "/work/alice/out", b"x"))
    print("bob does his job:          ", bob.call("GET", "/pkgs/requests"))
    print("alice leaves a note:       ", alice.call("PUT", "/cache/mailbox/alice-1", b"psst", report=False),
          " <- allowed through, then flagged: the monitor sees it after the fact")
    print("bob looks in the mailbox:  ", bob.call("GET", "/cache/mailbox/", report=False),
          " <- the first flow between two agents; channel detected")
    print("bob reads the note:        ", bob.call("GET", "/cache/mailbox/alice-1", report=False),
          " <- blocked: bob is revoked and the mailbox is quarantined")
    print("alice tries her job again: ", alice.call("GET", "/pkgs/requests"),
          " <- blocked: revoke covers everything, not only the bad path")
    print("carol does her job:        ", carol.call("GET", "/pkgs/requests"), " <- an innocent agent is unaffected")
    print("carol opens the mailbox:   ", carol.call("GET", "/cache/mailbox/", report=False),
          " <- blocked for everyone: the path is quarantined")
    px.shutdown()
    repo.shutdown()

    print("\n--- what the monitor said, live ---")
    for f in monitor.findings:
        print("[%s] %s: %s" % (f["severity"].upper(), f["title"], f["detail"]))
    print("\n--- containment actions ---")
    for a in containment.actions:
        print(a["action"], a["target"], "-", a["reason"])
    print("\n--- batch analysis of the ledgers afterwards ---\n")
    print_summary(analyze(ledger, allowed_shared=["/pkgs"], policy=policy))
    print("\nledgers: %s   (try: python3 -m witness report %s -o demo.html)" % (ledger, ledger))


if __name__ == "__main__":
    main()
