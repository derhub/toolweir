"""Stdio MCP server for toolweir tests. Appends one CALL_LOG line per tools/call,
resources/read, and prompts/get it reads.

Tools: write_once and read_thing answer at once; slow answers after SLOW_SECONDS
(default 3); die_after_read exits without answering; echo_encoded answers with its
arguments plus each string argument base64- and URL-encoded. keyed_write appends its
"key" to the APPLIED file and exits without answering; a repeat of a key is not applied
again and is answered, or per its "on_repeat" argument is an "error" or "die"s. find_key
says whether APPLIED holds its "key". make_thing answers with the structured id
"thing-<n>", or the integer its "big" string spells, as an error with "fails"; undo_thing answers unless a line "<its id> error" or "<its id> die" of the UNDO
file makes it report an error or exit without answering.
STDERR_NOISE is written to stderr at start. Each start appends a line to SPAWNS and then
sleeps the seconds the DELAY file holds, if it exists. With CHANGE_MARKER set, the first
spawn creates the marker and exits after answering tools/list; later spawns list every tool with a changed description,
or with RESPAWN_FAILS set exit before the handshake. The tools READ_ONLY names, separated by
commas, are listed with readOnlyHint.
While the OUTAGE file holds "now", a spawn exits before the handshake; while it holds "next",
the process that answers tools/list makes it hold "now" and exits after the answer.
"""
import base64, json, os, sys, time, urllib.parse

TOOLS = ("write_once", "read_thing", "slow", "die_after_read", "echo_encoded",
         "keyed_write", "find_key", "make_thing", "undo_thing")
READ_ONLY = os.environ.get("READ_ONLY", "").split(",")


def append(env_key, line):
    path = os.environ.get(env_key)
    if path:
        with open(path, "a") as f:
            f.write(line + "\n")


def applied():
    path = os.environ.get("APPLIED")
    if not path or not os.path.exists(path):
        return []
    with open(path) as f:
        return f.read().splitlines()


def content_of(env_key):
    path = os.environ.get(env_key)
    if not path or not os.path.exists(path):
        return ""
    with open(path) as f:
        return f.read().strip()


def send(resp):
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()


noise = os.environ.get("STDERR_NOISE")
if noise:
    sys.stderr.write(noise)
    sys.stderr.flush()

delay = content_of("DELAY")
append("SPAWNS", "spawn")
if delay:
    time.sleep(float(delay))

if content_of("OUTAGE") == "now":
    sys.exit(1)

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
        last = content_of("OUTAGE") == "next"
        if last:
            with open(os.environ["OUTAGE"], "w") as f:
                f.write("now")
        send({"jsonrpc": "2.0", "id": mid, "result": {"tools": [
            {"name": n, "description": n + (" v2" if changed else ""),
             "inputSchema": {"type": "object", "properties": {}},
             **({"annotations": {"readOnlyHint": True}} if n in READ_ONLY else {})}
            for n in TOOLS]}})
        if first:
            open(marker, "w").close()
            sys.exit(0)
        if last:
            sys.exit(0)
    elif method == "tools/call":
        name = msg["params"]["name"]
        args = msg["params"].get("arguments") or {}
        append("CALL_LOG", name + " " + json.dumps(args, sort_keys=True))
        if name == "die_after_read":
            sys.exit(1)
        if name == "slow":
            time.sleep(float(os.environ.get("SLOW_SECONDS", "3")))
        if name == "keyed_write":
            repeated = args.get("key") in applied()
            if not repeated:
                append("APPLIED", str(args.get("key")))
            if not repeated or args.get("on_repeat") == "die":
                sys.exit(1)
            send({"jsonrpc": "2.0", "id": mid, "result": {
                "content": [{"type": "text", "text": "paid"}],
                "isError": args.get("on_repeat") == "error"}})
            continue
        if name == "find_key":
            found = {"id": "pay-1"} if args.get("key") in applied() else None
            send({"jsonrpc": "2.0", "id": mid, "result": {
                "content": [], "structuredContent": {"payment": found}}})
            continue
        if name == "make_thing":
            made = int(args["big"]) if "big" in args else "thing-" + str(args.get("n"))
            result = {"content": [], "structuredContent": {"id": made}}
            if args.get("fails"):
                result["isError"] = True
            send({"jsonrpc": "2.0", "id": mid, "result": result})
            continue
        if name == "undo_thing":
            undo = content_of("UNDO").splitlines()
            if str(args.get("id")) + " die" in undo:
                sys.exit(1)
            send({"jsonrpc": "2.0", "id": mid, "result": {
                "content": [], "isError": str(args.get("id")) + " error" in undo}})
            continue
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
