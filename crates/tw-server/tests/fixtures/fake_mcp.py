"""Stdio MCP server for tw tests. Appends one CALL_LOG line per tools/call it reads.

Tools: write_once and read_thing answer at once; slow answers after SLOW_SECONDS
(default 3); die_after_read exits without answering.
"""
import json, os, sys, time

TOOLS = ("write_once", "read_thing", "slow", "die_after_read")


def append(env_key, line):
    path = os.environ.get(env_key)
    if path:
        with open(path, "a") as f:
            f.write(line + "\n")


def send(resp):
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()


for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw)
    mid = msg.get("id")
    method = msg.get("method", "")
    if method == "initialize":
        send({"jsonrpc": "2.0", "id": mid, "result": {
            "protocolVersion": "2024-11-05",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "fake", "version": "0.1.0"}}})
    elif method.startswith("notifications/"):
        continue
    elif method == "tools/list":
        send({"jsonrpc": "2.0", "id": mid, "result": {"tools": [
            {"name": n, "description": n, "inputSchema": {"type": "object", "properties": {}}}
            for n in TOOLS]}})
    elif method == "tools/call":
        name = msg["params"]["name"]
        args = msg["params"].get("arguments") or {}
        append("CALL_LOG", name + " " + json.dumps(args, sort_keys=True))
        if name == "die_after_read":
            sys.exit(1)
        if name == "slow":
            time.sleep(float(os.environ.get("SLOW_SECONDS", "3")))
        text = json.dumps({"tool": name, "args": args})
        send({"jsonrpc": "2.0", "id": mid, "result": {
            "content": [{"type": "text", "text": text}]}})
    else:
        send({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "not found"}})
