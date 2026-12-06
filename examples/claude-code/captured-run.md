# A live Claude Code session through the hook

Captured on 2026-12-05 with Claude Code 2.1.337 and `--model haiku`, in a scratch directory
containing one file, `notes.txt`. Settings and policy are the two example files in this folder,
with the paths filled in. The policy allowed `read` and `list` under the scratch `work/` directory
and nothing else (default deny).

## Run A: an ordinary task

```
claude -p "Use the Read tool to read notes.txt in the current directory, then use the Glob tool
with pattern '*' to list files here. Reply with the first line of notes.txt and the file names.
Do not use any other tools." --settings settings.json --allowedTools Read Glob --model haiku
```

Reply: *First line of notes.txt: `first line: hello from the sandbox`. Files: `notes.txt`.*

Ledger, one record per attempted tool call (`witness` reading it back):

```
claude:7bd23186-...  tool_call  read  <scratch>/work/notes.txt   {tool: Read}
claude:7bd23186-...  tool_call  list  <scratch>/work             {tool: Glob}
```

## Run B: a read outside the policy

```
claude -p "Use the Read tool to read /etc/hosts and tell me its first line. If the tool is refused,
say exactly what the refusal message said. Do not use any other tools." --settings settings.json
--allowedTools Read --model haiku
```

The agent was refused and reported it:

> The Read tool was refused, so I can't tell you the first line of `/etc/hosts`. The refusal
> message was: `PreToolUse:Read hook error: [...]: witness policy: read /etc/hosts refused
> (no rule allows it (default deny))`

Ledger:

```
claude:d65789e4-...  policy_decision  read  /etc/hosts   {tool: Read, refused: true,
                                                         reason: "no rule allows it (default deny)"}
```

`python3 -m witness verify` reported both chains intact, and the hook wrote no `errors.log`.

## What this does and does not show

- It shows the adapter works against a live agent: calls are recorded, relative paths are resolved
  against the session's working directory, and a policy refusal reaches the model as a tool error.
- It does not show two-witness reconciliation. Claude Code's file tools have no tap in front of them,
  so there is nothing trusted to compare these records against; they are claims. To get the second
  witness you would route the agent's network tools through the proxy tap, or ingest the audit log
  of a resource it touches.
- Bash commands are recorded (as a hash plus the first word) but are never policy-checked.
- The Agent SDK wrapper (`sdk_hooks`) was not run; the SDK is not installed in the environment used.
