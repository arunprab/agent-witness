"""Reverse-proxy tap: sits between agents and a resource (package repo, tool API, LLM API).

    agent --(X-Witness-Token)--> proxy --> upstream

The proxy maps each token to an agent identity that the OPERATOR assigned, so an agent
cannot claim to be someone else. Requests with a missing or unknown token are still
forwarded and recorded, as agent_id "unknown:<peer ip>" (the reconcile analyzer turns
those into findings), rather than blocked: a monitor should not change behavior it is
trying to observe. Pass `enforce=True` to reject them instead.

Only metadata is recorded: method-derived op, path, status, byte counts. No bodies.

This sees only traffic routed through it. Making that the ONLY route is a network-policy
job (egress rules, security groups), not something this process can enforce.
"""
import http.client
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import Tap

HOP_BY_HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te",
              "trailers", "transfer-encoding", "upgrade", "host", "content-length"}


def op_for(method, path):
    method = method.upper()
    if method in ("GET", "HEAD"):
        return "list" if path.endswith("/") else "read"
    if method == "PROPFIND":
        return "list"
    if method in ("PUT", "POST", "MKCOL", "PATCH", "COPY", "MOVE"):
        return "write"
    if method == "DELETE":
        return "delete"
    return "call"


def make_server(tap, upstream, tokens, host="127.0.0.1", port=0, enforce=False,
                containment=None, monitor=None):
    """Build (but do not start) a ThreadingHTTPServer. `tokens` maps token -> agent_id.

    containment: a response.Containment; requests it blocks get a 403 and are recorded as
                 rejected attempts.
    monitor:     a monitor.Monitor; sees every recorded event as it happens.
    """
    up = urllib.parse.urlsplit(upstream)

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):  # keep the proxy quiet; the ledger is the log
            pass

        def _handle(self):
            token = self.headers.get("X-Witness-Token", "")
            agent = tokens.get(token)
            path = self.path.split("?")[0]
            op = op_for(self.command, path)
            if agent is None:
                agent = "unknown:%s" % self.client_address[0]
            why = None
            if agent.startswith("unknown:") and enforce:
                why = "no valid agent token"
            elif containment is not None:
                why = containment.blocked(agent, path)
            if why:
                rec = tap.access(agent, op, path, attrs={"status": 403, "rejected": True, "why": why})
                if monitor is not None:
                    monitor.observe(rec)
                self.send_response(403)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length else None
            headers = {k: v for k, v in self.headers.items()
                       if k.lower() not in HOP_BY_HOP and k.lower() != "x-witness-token"}
            conn = http.client.HTTPConnection(up.hostname, up.port, timeout=30)
            try:
                conn.request(self.command, self.path, body=body, headers=headers)
                resp = conn.getresponse()
                data = resp.read()
                status = resp.status
                out_headers = [(k, v) for k, v in resp.getheaders() if k.lower() not in HOP_BY_HOP]
            except OSError as e:
                status, data, out_headers = 502, ("upstream error: %s" % e).encode(), []
            finally:
                conn.close()
            rec = tap.access(agent, op, path,
                             attrs={"status": status, "req_bytes": length, "resp_bytes": len(data),
                                    "method": self.command})
            if monitor is not None:
                monitor.observe(rec)
            self.send_response(status)
            for k, v in out_headers:
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = do_PATCH = _handle
        do_PROPFIND = do_MKCOL = do_COPY = do_MOVE = _handle

    return ThreadingHTTPServer((host, port), Handler)


def serve_in_thread(server):
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return t
