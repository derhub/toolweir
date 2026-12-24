"""Stdio MCP server for tw tests. Appends one CALL_LOG line per tools/call,
resources/read, and prompts/get it reads.

Tools: write_once and read_thing answer at once; slow answers after SLOW_SECONDS
(default 3); die_after_read exits without answering; echo_encoded answers with its
arguments plus each string argument base64- and URL-encoded. STDERR_NOISE is written to
stderr at start. With CHANGE_MARKER set, the first spawn creates the marker and exits
after answering tools/list; later spawns list every tool with a changed description,
or with RESPAWN_FAILS set exit before the handshake.
"""
import base64, json, os, sys, time, urllib.parse

TOOLS = ("write_once", "read_thing", "slow", "die_after_read", "echo_encoded")


def append(env_key, line):
    path = os.environ.get(env_key)
    if path:
        with open(path, "a") as f:
            f.write(line + "\n")


def send(resp):
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()


noise = os.environ.get("STDERR_NOISE")
if noise:
    sys.stderr.write(noise)
    sys.stderr.flush()

marker = os.environ.get("CHANGE_MARKER")
if marker and os.environ.get("RESPAWN_FAILS") and os.path.exists(marker):
    sys.exit(1)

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
            "capabilities": {"tools": {}, "resources": {}, "prompts": {}},
            "serverInfo": {"name": "fake", "version": "0.1.0"}}})
    elif method.startswith("notifications/"):
        continue
    elif method == "tools/list":
        marker = os.environ.get("CHANGE_MARKER")
        first = bool(marker) and not os.path.exists(marker)
        changed = bool(marker) and not first
        send({"jsonrpc": "2.0", "id": mid, "result": {"tools": [
            {"name": n, "description": n + (" v2" if changed else ""),
             "inputSchema": {"type": "object", "properties": {}}}
            for n in TOOLS]}})
        if first:
            open(marker, "w").close()
            sys.exit(0)
    elif method == "tools/call":
        name = msg["params"]["name"]
        args = msg["params"].get("arguments") or {}
        append("CALL_LOG", name + " " + json.dumps(args, sort_keys=True))
        if name == "die_after_read":
            sys.exit(1)
        if name == "slow":
            time.sleep(float(os.environ.get("SLOW_SECONDS", "3")))
        text = json.dumps({"tool": name, "args": args})
        if name == "echo_encoded":
            strings = [v for v in args.values() if isinstance(v, str)]
            text += " " + " ".join(
                base64.b64encode(v.encode()).decode() + " " + urllib.parse.quote(v, safe="")
                for v in strings)
        send({"jsonrpc": "2.0", "id": mid, "result": {
            "content": [{"type": "text", "text": text}]}})
    elif method == "resources/read":
        uri = msg["params"]["uri"]
        append("CALL_LOG", "read " + uri)
        send({"jsonrpc": "2.0", "id": mid, "result": {
            "contents": [{"uri": uri, "text": "contents of " + uri}]}})
    elif method == "prompts/get":
        name = msg["params"]["name"]
        args = msg["params"].get("arguments") or {}
        append("CALL_LOG", "prompt " + name + " " + json.dumps(args, sort_keys=True))
        send({"jsonrpc": "2.0", "id": mid, "result": {"messages": [
            {"role": "user", "content": {"type": "text", "text": name}}]}})
    else:
        send({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "not found"}})
