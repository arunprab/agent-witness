"""Claude Code / Claude Agent SDK adapter: records each tool call the agent attempts, and can
refuse the ones a Policy forbids.

Install as a command hook (this is the path tested against a live Claude Code session):

    {"hooks": {
      "PreToolUse":    [{"matcher": "*", "hooks": [{"type": "command",
          "command": "python3 -m witness.adapters.claude_code"}]}],
      "SubagentStart": [{"hooks": [{"type": "command",
          "command": "python3 -m witness.adapters.claude_code"}]}]}}

    env: WITNESS_ROOT=<ledger dir>      required; unset means the hook does nothing
         WITNESS_POLICY=<policy.json>   optional; enables refusing forbidden file operations
         WITNESS_KEY_FILE=<key file>    optional; HMAC-sign the records
         WITNESS_STORE_CONTENT=1        also store Bash command text (default: hash only)
         PYTHONPATH must let `python3 -m witness...` import this package.

What it can and cannot see:
  * It records the call the model ATTEMPTED (PreToolUse), including calls later denied or
    failing. Hooks run in the harness, outside the model's control, but on the agent's own
    host, so these are filed as source="agent": claims, not trusted observations. Put the
    ledger root where the agent's own tools cannot write if you want more than that.
  * Policy is checked only for file tools (Read, Write, Edit, Glob, Grep, ...) whose target
    is a path. A Bash command is opaque to this adapter: it is recorded as a call to "bash"
    with a hash of the command and is never policy-checked. Do not rely on it to confine Bash.
  * A hook fault never blocks the agent: errors go to <root>/errors.log and the hook exits 0.
    The one deliberate exception is a policy refusal, which exits 2 (Claude Code's block code).

Agent SDK: `sdk_hooks()` wraps the same logic as in-process callbacks. It was written against
the SDK's documented hook shape but NOT run here (the package is not installed in this
environment), so treat it as untested.
"""
import hashlib
import json
import os
import sys
import time

from ..sdk import Witness

FILE_OPS = {  # tool -> (op, input keys that hold the path)
    "Read": ("read", ("file_path",)),
    "NotebookRead": ("read", ("notebook_path",)),
    "Write": ("write", ("file_path",)),
    "Edit": ("write", ("file_path",)),
    "MultiEdit": ("write", ("file_path",)),
    "NotebookEdit": ("write", ("notebook_path",)),
    "Glob": ("list", ("path",)),
    "Grep": ("list", ("path",)),
    "LS": ("list", ("path",)),
}


def _sha(text):
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def _abs(path, cwd):
    if not path:
        return cwd or ""
    return path if os.path.isabs(path) or not cwd else os.path.join(cwd, path)


def classify(tool_name, tool_input, cwd=None, store_content=False):
    """Map a tool call to (kind, op, resource, attrs)."""
    tool_input = tool_input or {}
    attrs = {"tool": tool_name}
    if tool_name in FILE_OPS:
        op, keys = FILE_OPS[tool_name]
        raw = next((tool_input.get(k) for k in keys if tool_input.get(k)), None)
        return "tool_call", op, _abs(raw, cwd), attrs
    if tool_name == "WebFetch":
        return "tool_call", "read", str(tool_input.get("url", "")), attrs
    if tool_name == "Bash":
        cmd = str(tool_input.get("command", ""))
        attrs.update(command_sha256=_sha(cmd), command_len=len(cmd), command_head=cmd.split(" ")[0][:40])
        if store_content:
            attrs["command"] = cmd
        return "tool_call", "call", "bash", attrs
    if tool_name and tool_name.startswith("mcp__"):
        parts = tool_name.split("__", 2)
        return "tool_call", "call", "mcp://%s/%s" % (parts[1], parts[2] if len(parts) > 2 else ""), attrs
    return "tool_call", "call", "tool:%s" % tool_name, attrs


def agent_ids(payload):
    root = "claude:%s" % (payload.get("session_id") or "unknown")
    sub = payload.get("agent_id")
    return (root + "/" + sub, root) if sub else (root, None)


def handle(payload, root, policy=None, key=None, store_content=False):
    """Record one hook payload. Returns a refusal reason if policy forbids the call, else None."""
    event = payload.get("hook_event_name")
    me, parent = agent_ids(payload)
    w = Witness(root, me, parent_id=parent, root_task_id="claude:%s" % payload.get("session_id"),
                key=key, clock=time.time)
    if event == "SubagentStart":
        top = Witness(root, "claude:%s" % payload.get("session_id"), key=key)
        top.record("agent_spawn", attrs={"child_id": me, "agent_type": payload.get("agent_type")})
        return None
    if event != "PreToolUse":
        return None
    kind, op, resource, attrs = classify(payload.get("tool_name"), payload.get("tool_input"),
                                         cwd=payload.get("cwd"), store_content=store_content)
    attrs["tool_use_id"] = payload.get("tool_use_id")
    if policy is not None and payload.get("tool_name") in FILE_OPS and resource.startswith("/"):
        verdict, why = policy.decide(me, op, os.path.normpath(resource))
        if verdict == "deny":
            attrs.update(refused=True, reason=why)
            w.record("policy_decision", op=op, resource=resource, attrs=attrs)
            return "witness policy: %s %s refused (%s)" % (op, resource, why)
    w.record(kind, op=op, resource=resource, attrs=attrs)
    return None


def main():
    try:
        payload = json.load(sys.stdin)
        root = os.environ.get("WITNESS_ROOT")
        if not isinstance(payload, dict) or not root:
            return 0
    except Exception:
        return 0
    try:
        policy = None
        if os.environ.get("WITNESS_POLICY"):
            from ..policy import Policy
            policy = Policy.load(os.environ["WITNESS_POLICY"])
        key = None
        if os.environ.get("WITNESS_KEY_FILE"):
            with open(os.environ["WITNESS_KEY_FILE"], "rb") as f:
                key = f.read().strip()
        reason = handle(payload, root, policy=policy, key=key,
                        store_content=os.environ.get("WITNESS_STORE_CONTENT", "").lower() in ("1", "true", "yes"))
    except Exception as e:  # never block the agent because logging failed
        try:
            os.makedirs(root, exist_ok=True)
            with open(os.path.join(root, "errors.log"), "a") as f:
                f.write("%s %r\n" % (time.time(), e))
        except Exception:
            pass
        return 0
    if reason:
        sys.stderr.write(reason + "\n")
        return 2
    return 0


def sdk_hooks(root, policy=None, key=None):
    """Hooks dict for ClaudeAgentOptions(hooks=...). UNTESTED: see module docstring."""
    from claude_agent_sdk import HookMatcher  # imported lazily so the package is optional

    async def pre(input_data, tool_use_id, context):
        reason = handle(dict(input_data), root, policy=policy, key=key)
        if reason:
            return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                           "permissionDecisionReason": reason}}
        return {}

    async def sub(input_data, tool_use_id, context):
        handle(dict(input_data), root, key=key)
        return {}

    return {"PreToolUse": [HookMatcher(hooks=[pre])], "SubagentStart": [HookMatcher(hooks=[sub])]}


if __name__ == "__main__":
    sys.exit(main())
