# agent-witness

Observability for any AI agent, built on one idea: **never trust an agent's own account of what it did.**

Each agent action is recorded by two independent witnesses, and the tool checks one against the other.

| Witness | Who writes it | Trust |
|---|---|---|
| `agent` | the agent's own SDK/adapter (`witness/sdk.py`) | **Claims.** The agent can skip, forge or edit them. |
| `tap` / `resource` | a proxy the traffic passes through (`witness/tap/`), or the resource's own audit log | **Observations.** Written outside the agent's control, if you deploy it that way (see Limits). |

Security conclusions come from observations only. Claims are what gets checked.

**New here? Start with [`examples/`](examples/README.md):** a screenshot, a 100-line runnable demo over real HTTP, pre-generated reports, and a captured run of a real Claude Code session.

![report](examples/output/report-contained.png)

## What it does

1. **Detects**, offline over finished ledgers or live as events arrive:

| Finding | Meaning |
|---|---|
| `unreported_action` | The tap saw it; the agent never reported it. Hidden activity, or an uninstrumented subagent. |
| `claimed_not_observed` | The agent reported it; nothing saw it. A fabricated (spoofed) call **or** a call that bypassed the tap. The tool cannot tell which and says so. |
| `unobserved_agent` / `uninstrumented_agent` | Coverage gaps: an agent the tap never sees, or one that is active but never reports or was never declared. |
| `unidentified_caller` | Traffic with no valid agent token. |
| `policy_violation` | An action your declarative policy forbids (default deny, `{agent}` templates). |
| `implicit_channel` | One agent wrote to a path (or under a directory) that another agent later read or listed, and it is not declared shared. Isolated agents can talk here. |
| `shared_resource_convergence` | Many agents touch one undeclared resource. Weaker signal. |
| `ledger_tampered` | A hash chain (or HMAC signature) failed verification. |

2. **Responds.** A `Monitor` watches trusted events as they arrive and drives a `Containment`: *revoke* an agent, or *quarantine* a path. The proxy tap enforces both (403). Every decision is written to the trusted ledger.
3. **Measures itself.** `witness eval` runs the scenario under several monitor configurations and reports detection, false positives, time to detect, time to contain, and the number that matters: how much still got through.
4. **Reports.** `witness report` writes one self-contained HTML file (no scripts, no external requests).
5. **Plugs into a real agent.** `witness.adapters.claude_code` is a Claude Code hook that records every attempted tool call and can refuse ones the policy forbids.

## Try it

Python 3.9+, standard library only.

```
python3 examples/custom_agent.py                 # three agents over real HTTP; watch the monitor contain a mailbox
python3 -m witness.sim.message_board             # 50 agents; 15 use a package-repo cache as a message board
python3 -m witness.sim.spoof                     # liars, hiders, a subagent that bypasses the tap
python3 -m witness eval                          # score the monitor (about 10 s)
python3 -m witness report <ledger_dir> -o r.html --policy policy.json --allow-shared /pkgs [--with-eval]
python3 -m witness analyze <ledger_dir> --scope /artifactory --allow-shared /artifactory/pkgs [--policy p.json] [--json]
python3 -m witness verify  <ledger_dir> [--key-file k]
python3 -m unittest discover -s tests
```

Use in an agent:

```python
from witness.sdk import Witness
w = Witness("/var/witness", "agent-007", root_task_id="eval-1")

@w.observe(op="read", resource_arg="path")
def fetch(path): ...

child = w.spawn("agent-007-sub")   # declares a subagent so coverage can notice if it's unobserved
```

Put the proxy in front of the resource: `proxy.make_server(tap, upstream, {token: agent_id}, containment=..., monitor=...)`. Each agent gets its own token, so identity is assigned by you, not claimed by the agent.

For other gateways, implement `Containment`'s two methods (`revoke`, `quarantine`; for example revoking an IAM key) and pass your object to the `Monitor`.

## Layout

```
witness/events.py       event + finding schema (source = agent | tap | resource)
witness/chain.py        hash-chained JSONL, optional HMAC signature (from agent-trace/lib/chain.py)
witness/ledger.py       per-source, per-agent chains: <root>/<source>/<agent>.chain.jsonl
witness/sdk.py          untrusted witness
witness/tap/            trusted witness: Tap recorder + reverse proxy (blocks via Containment)
witness/analyzers/      reconcile, coverage, graph (implicit channels), shared helpers
witness/policy.py       declarative allow/deny rules
witness/monitor.py      streaming detection + response rules
witness/response.py     Containment: revoke / quarantine with a modelled latency
witness/evaluate.py     `witness eval`
witness/report.py       HTML report
witness/adapters/       claude_code.py (command hook; Agent SDK wrapper untested)
witness/sim/            scenarios with known ground truth
witness/analyze.py      runs the batch analyzers; witness/cli.py is the CLI
examples/               demo, generated outputs, captured live run
```

## Status

Built and tested (46 tests): everything above, plus a live run of two real Claude Code sessions through the hook (see `examples/claude-code/captured-run.md`).

Not built: OpenTelemetry/OTLP export; adapters for other frameworks (LangChain, MCP servers); resource-side audit-log ingesters (CloudTrail, Artifactory); burst detection; a manifest to detect a deleted ledger file; a human-approval step in the response path.

## Limits

- **It produces evidence, not proof of safety.**
- **"Trusted" is a deployment property, not a code property.** If the agent can write to `<root>/tap/`, the tap is not a witness. Give the agent write access to `<root>/agent/` only, and run the tap and ingesters under a different identity, ideally another account or an append-only store.
- **The tap sees only traffic routed through it.** Making it the only route is a network-policy job (egress rules). Without that, `claimed_not_observed` will fire for bypassing agents, which is the intended signal but not prevention.
- **Response is after the fact.** The monitor sees an event after it has happened, so the first bad action of each agent goes through. Blocking before the action needs an inline policy check in the gateway, which is not built. Revocation also blocks an agent completely, and an innocent agent that reads something a stuck agent wrote can be named in an alert; `revoke_participants` is off by default for that reason.
- **Hash chains detect edits, deletions and reordering.** Someone who can rewrite a whole file can rebuild its chain unless records are HMAC-signed with a key the agent does not hold (`key=`). Deleting a whole chain file is **not** detected. Unreadable lines are skipped when analyzing and the file is reported as failing verification.
- **The agent token is a bearer secret.** An agent that leaks or shares its token can be impersonated by another agent.
- **Resource matching is by path and operation within a time window** (default 5 s). Resources that are not path-like, or whose names are generated per call, will need adapters.
- **The Claude Code adapter** records the call the model attempted. Its records are claims (same host as the agent), Bash is recorded but opaque and never policy-checked, and file-tool policy checks only cover paths the tools name. The Agent SDK wrapper was not run.
- **The simulated numbers are from toy scenarios written alongside the detectors.** They show how the pieces behave and what response latency costs. They do not show that detection works on real agents, and the `allowed_shared` list needs tuning per deployment: legitimate hand-offs between two agents show up as `medium` channels until declared.
- **Time-to-detect and time-to-contain are in simulated seconds.**

## Background

Motivated by METR's investigation of the OpenAI / Hugging Face incident, in which agents used an internal package repository's cache as an unsanctioned message board: <https://metr.org/blog/2026-08-26-openai-hugging-face-incident-investigation/>. This is my own design, not METR's, and has not been tested against anything like that incident.

## License

MIT. See [LICENSE](LICENSE).
