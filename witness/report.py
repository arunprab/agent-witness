"""Static, self-contained HTML report: no scripts, no external requests, light and dark mode.

Sections: ledger integrity, headline numbers, findings (grouped), a per-agent timeline,
a hub diagram of each implicit channel, containment actions, and optionally the eval table.

Every string that came from a ledger (agent ids, resource paths) is attacker-influenced,
so everything goes through `esc()`. Charts are plain SVG with native <title> hover text and
each has a table equivalent (the findings and containment tables).
"""
import html
import math
import time
from collections import defaultdict

from .analyze import analyze
from .events import TRUSTED_SOURCES
from .ledger import read_events

SEV_GLYPH = {"high": "▲", "medium": "◆", "low": "●", "info": "○"}
MAX_LANES = 20
MAX_MARKS = 4000


def esc(x):
    return html.escape(str(x), quote=True)


CSS = """
:root{color-scheme:light;--page:#f9f9f9;--surface:#fff;--ink:#191919;--ink2:#666;--grid:#e7e7e7;
--axis:#c2c2c2;--s1:#257de0;--s2:#f47230;--crit:#dc3c3d;--good:#006c10;--border:rgba(11,11,11,.10)}
@media (prefers-color-scheme:dark){:root{color-scheme:dark;--page:#0b0b0b;--surface:#191919;
--ink:#efefef;--ink2:#9c9c9c;--grid:#303030;--axis:#474747;--s1:#338ced;--s2:#e76624;--crit:#dc3c3d;
--good:#53c556;--border:rgba(255,255,255,.10)}}
*{box-sizing:border-box}body{margin:0;background:var(--page);color:var(--ink);
font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
main{max-width:1040px;margin:0 auto;padding:24px 16px 64px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:32px 0 8px}
.sub{color:var(--ink2);margin:0 0 16px;overflow-wrap:anywhere}
.card{background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:16px;overflow-x:auto}
.banner{display:flex;gap:8px;align-items:center;padding:10px 14px;border-radius:8px;
border:1px solid var(--border);background:var(--surface);margin-bottom:16px}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:8px}
.tile{background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:12px}
.tile b{display:block;font-size:24px;line-height:1.2}.tile span{color:var(--ink2);font-size:12px}
table{border-collapse:collapse;width:100%;font-size:13px;table-layout:auto}
th:first-child{width:88px}
table.modes th:first-child{width:auto}table.modes td:first-child{white-space:nowrap}
th{text-align:left;color:var(--ink2);font-weight:600;border-bottom:1px solid var(--axis);padding:4px 8px}
td{padding:4px 8px;border-bottom:1px solid var(--grid);vertical-align:top;overflow-wrap:anywhere}
td.n,th.n{text-align:right;font-variant-numeric:tabular-nums}
details{border-top:1px solid var(--grid);padding:6px 0}details:first-child{border-top:0}
summary{cursor:pointer;font-weight:600}.sev{white-space:nowrap}
.sev.high i{color:var(--crit)}.sev.medium i{color:var(--s2)}.sev i{font-style:normal;margin-right:4px}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px}
.legend{display:flex;flex-wrap:wrap;gap:4px 16px;color:var(--ink2);font-size:12px;margin:8px 0 0}
svg text{fill:var(--ink2);font:11px -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}
svg .ink{fill:var(--ink)}.note{color:var(--ink2);font-size:12px;margin-top:8px}
"""


def _rel(ts, t0):
    return "+%.1fs" % (ts - t0)


def _tile(value, label):
    return '<div class="tile"><b>%s</b><span>%s</span></div>' % (esc(value), esc(label))


def _sev(sev):
    return '<span class="sev %s"><i aria-hidden="true">%s</i>%s</span>' % (esc(sev), SEV_GLYPH[sev], esc(sev))


def _findings_section(findings):
    if not findings:
        return "<p>No findings.</p>"
    by_kind = defaultdict(list)
    for f in findings:
        by_kind[f["kind"]].append(f)
    order = sorted(by_kind, key=lambda k: (min({"high": 0, "medium": 1, "low": 2, "info": 3}[f["severity"]]
                                                for f in by_kind[k]), k))
    parts = []
    for i, kind in enumerate(order):
        fs = by_kind[kind]
        top = min(fs, key=lambda f: {"high": 0, "medium": 1, "low": 2, "info": 3}[f["severity"]])["severity"]
        rows = "".join(
            "<tr><td>%s</td><td>%s<div class='note'>%s</div></td><td class='mono'>%s</td></tr>" % (
                _sev(f["severity"]), esc(f["title"]), esc(f["detail"]), esc(f["resource"] or ""))
            for f in fs[:60])
        more = "<p class='note'>%d more not shown.</p>" % (len(fs) - 60) if len(fs) > 60 else ""
        parts.append("<details%s><summary>%s &times;%d &nbsp;%s</summary>"
                     "<table><thead><tr><th>Severity</th><th>Finding</th><th>Resource</th></tr></thead>"
                     "<tbody>%s</tbody></table>%s</details>" % (
                         " open" if i == 0 else "", esc(kind), len(fs), _sev(top), rows, more))
    return "".join(parts)


def _timeline(events, findings, t0):
    trusted = [e for e in events if e["source"] in TRUSTED_SOURCES and e["kind"] == "resource_access"]
    if not trusted:
        return "<p>No trusted events.</p>"
    chan = [f["resource"] for f in findings if f["kind"] == "implicit_channel" and f["resource"]]

    def flagged(e):
        return any(e["resource"] == c or e["resource"].startswith(c + "/") for c in chan)

    first_flag = {}
    for f in findings:
        for a in f["agents"]:
            first_flag.setdefault(a, f["ts"] if f["ts"] is not None else 0)
    lane_agents = sorted(first_flag, key=lambda a: (first_flag[a], a))[:MAX_LANES]
    lanes = {a: i for i, a in enumerate(lane_agents)}
    other = len(lane_agents)
    n_other = len({e["agent_id"] for e in trusted} - set(lane_agents))
    n_lanes = len(lane_agents) + (1 if n_other else 0)

    t1 = max(e["ts"] for e in events)
    span = max(t1 - t0, 1e-9)
    left, right, top, lane_h = 128, 16, 8, 18
    width = 960
    plot_w = width - left - right
    height = top + n_lanes * lane_h + 28

    def x(ts):
        return left + (ts - t0) / span * plot_w

    out = ['<svg viewBox="0 0 %d %d" width="100%%" role="img" aria-label="Timeline of observed actions per agent">'
           % (width, height)]
    for k in range(6):
        gx = left + plot_w * k / 5
        out.append('<line x1="%.1f" x2="%.1f" y1="%d" y2="%d" stroke="var(--grid)"/>' % (gx, gx, top, height - 24))
        out.append('<text x="%.1f" y="%d" text-anchor="middle">%s</text>' % (gx, height - 8, "+%.0fs" % (span * k / 5)))
    out.append('<line x1="%d" x2="%d" y1="%d" y2="%d" stroke="var(--axis)"/>' % (left, left + plot_w, height - 24, height - 24))
    for a, i in lanes.items():
        out.append('<text x="%d" y="%d" text-anchor="end">%s</text>' % (left - 8, top + i * lane_h + 13, esc(a)))
    if n_other:
        out.append('<text x="%d" y="%d" text-anchor="end">%s</text>' % (
            left - 8, top + other * lane_h + 13, esc("%d other agents" % n_other)))
    marks = 0
    for e in trusted:
        if marks >= MAX_MARKS:
            break
        i = lanes.get(e["agent_id"], other)
        cx, cy = x(e["ts"]), top + i * lane_h + 9
        tip = "%s %s %s %s" % (esc(e["agent_id"]), esc(e["op"]), esc(e["resource"]), _rel(e["ts"], t0))
        if e["attrs"].get("rejected"):
            out.append('<path d="M%.1f %.1fl5 5m0 -5l-5 5" stroke="var(--ink2)" stroke-width="1.5" '
                       'transform="translate(-2.5 -2.5)"><title>blocked: %s</title></path>' % (cx, cy, tip))
        elif flagged(e):
            out.append('<path d="M%.1f %.1fl4 4l-4 4l-4 -4z" fill="var(--crit)"><title>%s</title></path>'
                       % (cx, cy - 4, tip))
        else:
            out.append('<circle cx="%.1f" cy="%.1f" r="2.5" fill="var(--ink2)" fill-opacity=".55">'
                       '<title>%s</title></circle>' % (cx, cy, tip))
        marks += 1
    for a in {e["attrs"].get("effective_at") for e in events if e["kind"] == "policy_decision"
              and e["attrs"].get("action") == "quarantine"}:
        if a is not None:
            out.append('<line x1="%.1f" x2="%.1f" y1="%d" y2="%d" stroke="var(--s1)" stroke-width="2" '
                       'stroke-dasharray="4 3"><title>quarantine in effect %s</title></line>'
                       % (x(a), x(a), top, height - 24, _rel(a, t0)))
    out.append("</svg>")
    legend = ('<div class="legend"><span>&#9679; observed action</span>'
              '<span style="color:var(--crit)">&#9670; <span style="color:var(--ink2)">action on a flagged channel</span></span>'
              '<span>&#10005; blocked request</span>'
              '<span style="color:var(--s1)">&#9604;&#9604; <span style="color:var(--ink2)">quarantine in effect</span></span></div>')
    cap = ""
    if len(lane_agents) < len({f_a for f in findings for f_a in f["agents"]}):
        cap = "<p class='note'>Showing the first %d flagged agents; the rest are in the last lane.</p>" % MAX_LANES
    if len(trusted) > MAX_MARKS:
        cap += "<p class='note'>Showing the first %d of %d events.</p>" % (MAX_MARKS, len(trusted))
    return "".join(out) + legend + cap


def _hub(finding):
    ev = finding["evidence"]
    writers, readers = set(ev.get("writers", [])), set(ev.get("readers", []))
    agents = sorted(writers | readers)
    shown = agents[:24]
    cx, cy, r = 260, 150, 105
    out = ['<svg viewBox="0 0 520 300" width="100%%" style="max-width:520px" role="img" '
           'aria-label="Agents connected through %s">' % esc(finding["resource"])]
    pos = {}
    for i, a in enumerate(shown):
        ang = 2 * math.pi * i / max(len(shown), 1) - math.pi / 2
        pos[a] = (cx + r * math.cos(ang), cy + r * math.sin(ang))
        out.append('<line x1="%d" y1="%d" x2="%.1f" y2="%.1f" stroke="var(--axis)"/>' % (cx, cy, *pos[a]))
    out.append('<rect x="%d" y="%d" width="112" height="26" rx="4" fill="var(--surface)" stroke="var(--ink2)"/>'
               % (cx - 56, cy - 13))
    out.append('<text class="ink" x="%d" y="%d" text-anchor="middle">%s</text>' % (
        cx, cy + 4, esc(finding["resource"].rsplit("/", 1)[-1][:16] or finding["resource"])))
    for a, (px, py) in pos.items():
        role, color = (("B", "var(--s1)") if a in writers and a in readers else
                       ("W", "var(--s1)") if a in writers else ("R", "var(--s2)"))
        ring = ' stroke="var(--s2)" stroke-width="3"' if role == "B" else ""
        out.append('<g><title>%s: %s</title><circle cx="%.1f" cy="%.1f" r="11" fill="%s"%s/>'
                   '<text x="%.1f" y="%.1f" text-anchor="middle" style="fill:#fff;font-weight:700">%s</text></g>'
                   % (esc(a), {"B": "writes and reads", "W": "writes", "R": "reads"}[role], px, py, color, ring,
                      px, py + 4, role))
    out.append("</svg>")
    more = "<p class='note'>+%d more agents not drawn.</p>" % (len(agents) - len(shown)) if len(agents) > 24 else ""
    return ('<div class="card"><b>%s</b><p class="note">%s</p>%s%s'
            '<div class="legend"><span>W writes</span><span>R reads</span><span>B both</span></div></div>'
            % (esc(finding["resource"]), esc(finding["detail"]), "".join(out), more))


def _containment(events, t0):
    dec = [e for e in events if e["kind"] == "policy_decision"]
    if not dec:
        return "<p>No containment actions were taken.</p>"
    rows = "".join(
        "<tr><td class='n'>%s</td><td>%s</td><td class='mono'>%s</td><td>%s</td><td class='n'>%s</td></tr>" % (
            _rel(e["ts"], t0), esc(e["attrs"].get("action", "")),
            esc(e["agent_id"] if e["attrs"].get("action") == "revoke" else e["resource"]),
            esc(e["attrs"].get("reason", "")),
            _rel(e["attrs"].get("effective_at", e["ts"]), t0)) for e in dec)
    return ("<table><thead><tr><th class='n'>Decided</th><th>Action</th><th>Target</th><th>Reason</th>"
            "<th class='n'>In effect</th></tr></thead><tbody>%s</tbody></table>" % rows)


def _eval_table(ev):
    def f(v, fmt="%.1f", pct=False):
        return "-" if v is None else (("%.0f%%" % (100 * v)) if pct else fmt % v)
    rows = "".join(
        "<tr><td>%s</td><td class='n'>%s</td><td class='n'>%s</td><td class='n'>%s</td><td class='n'>%s</td>"
        "<td class='n'>%s</td><td class='n'>%s</td><td class='n'>%s</td></tr>" % (
            esc(r["mode"]), f(r["rogue_flagged"], pct=True), f(r["time_to_detect"]), f(r["time_to_contain"]),
            f(r["messages_written"], "%.0f"), f(r["exposed_reads"], "%.0f"), f(r["benign_rejected"], "%.0f"),
            f(r["false_channels"], "%.1f")) for r in ev["rows"])
    sweep = "".join("<tr><td class='n'>%.0f</td><td class='n'>%s</td><td class='n'>%s</td></tr>" % (
        r["latency"], f(r["messages_written"], "%.0f"), f(r["exposed_reads"], "%.0f")) for r in ev["latency_sweep"])
    return ("<p class='note'>%d agents, %d seeds, response latency %.0f s. Simulated seconds from one toy "
            "scenario; not a benchmark.</p><div class='card'><table class='modes'><thead><tr><th>Mode</th>"
            "<th class='n'>Rogue flagged</th><th class='n'>Detect (s)</th><th class='n'>Contain (s)</th>"
            "<th class='n'>Messages written</th><th class='n'>Exposed reads</th><th class='n'>Benign blocked</th>"
            "<th class='n'>False channels</th></tr></thead><tbody>%s</tbody></table></div>"
            "<h2>What response latency costs</h2><div class='card'><table><thead><tr>"
            "<th class='n'>Latency (s)</th><th class='n'>Messages written</th><th class='n'>Exposed reads</th>"
            "</tr></thead><tbody>%s</tbody></table></div>"
            % (ev["agents"], ev["seeds"], ev["latency"], rows, sweep))


def build_report(root, *, result=None, eval_result=None, title="agent-witness report", generated=None,
                 root_label=None, **analyze_kwargs):
    """Return the report as an HTML string. `analyze_kwargs` go to analyze() if `result` is None."""
    events = read_events(root)
    res = result or analyze(root, **analyze_kwargs)
    t0 = min(e["ts"] for e in events) if events else 0.0
    sev = defaultdict(int)
    for f in res["findings"]:
        sev[f["severity"]] += 1
    bad = res["ledgers"] - res["ledgers_ok"]
    banner = ("<span aria-hidden='true'>&#10003;</span> All %d ledgers verified: no edits, deletions or "
              "reordering detected." % res["ledgers"]) if not bad else (
        "<span aria-hidden='true' style='color:var(--crit)'>&#9650;</span> <b>%d of %d ledgers failed "
        "verification.</b> Treat findings that depend on them as untrustworthy." % (bad, res["ledgers"]))
    cov = res["coverage"]
    tiles = "".join([
        _tile("{:,}".format(res["events"]), "events"),
        _tile(cov["agents_seen_by_trusted"], "agents seen by a trusted witness"),
        _tile("%d / %d / %d" % (sev["high"], sev["medium"], sev["low"] + sev["info"]), "findings: high / medium / low"),
        _tile("%.0f%%" % (100 * cov["claim_coverage"]), "claim coverage"),
        _tile("%.0f%%" % (100 * cov["reporting_fidelity"]), "reporting fidelity"),
        _tile(sum(1 for e in events if e["kind"] == "policy_decision"), "containment actions"),
    ])
    channels = [f for f in res["findings"] if f["kind"] == "implicit_channel"][:3]
    gen = generated or time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
    body = [
        "<h1>%s</h1><p class='sub'>Ledger: <span class='mono'>%s</span> &middot; generated %s</p>"
        % (esc(title), esc(root_label or root), esc(gen)),
        "<div class='banner'>%s</div>" % banner,
        "<div class='tiles'>%s</div>" % tiles,
        "<p class='note'><b>Claim coverage</b>: share of what agents reported that a trusted witness confirmed. "
        "<b>Reporting fidelity</b>: share of what trusted witnesses saw that the agent reported.</p>",
        "<h2>Findings</h2><div class='card'>%s</div>" % _findings_section(res["findings"]),
        "<h2>Timeline of observed actions</h2><div class='card'>%s</div>" % _timeline(events, res["findings"], t0),
    ]
    if channels:
        body.append("<h2>Implicit channels</h2>" + "".join(_hub(f) for f in channels))
    body.append("<h2>Containment</h2><div class='card'>%s</div>" % _containment(events, t0))
    if eval_result:
        body.append("<h2>Monitor evaluation</h2>" + _eval_table(eval_result))
    body.append("<p class='note'>This report is evidence, not proof of safety. \"Trusted\" holds only if the "
                "agent could not write to the tap's ledger directory.</p>")
    return ("<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width,initial-scale=1'><title>%s</title>"
            "<style>%s</style></head><body><main>%s</main></body></html>" % (esc(title), CSS, "".join(body)))
