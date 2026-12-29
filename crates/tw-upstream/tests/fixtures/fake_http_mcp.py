"""An MCP server over Streamable HTTP that is its own OAuth provider.

Usage: fake_http_mcp.py <dir>. Prints its base URL, then serves until killed. Every
request is appended to <dir>/requests.jsonl. The words in <dir>/mode, read per request,
change what it does:

  open            needs no login
  bare            its 401 names no way to log in
  no-list         lets everyone in but answers tools/list with 401
  expires=<n>     lifetime of the tokens issued from now on (3600)
  no-refresh      issues no refresh token
  revoked         refuses every access token issued so far, once the word is new
  refresh=<code>  answers a refresh with this HTTP status and a body naming the token
  call=<code>     answers tools/call with this HTTP status and a body naming the token
  error=<code>    answers tools/call with this HTTP status and a JSON-RPC error with its id
  gone            answers tools/call with 404, as if the session had ended
  cut=<code>      ends the event stream that answers tools/call before the reply, and
                  answers the request to resume it with this HTTP status
  task            answers tools/call with a task that goes on
  quote-url       answers tools/list with an error that quotes the URL it was asked at
  no-resource     has no resource metadata, as a server older than RFC 9728
  no-iss          leaves out the iss its metadata promises
  resource-at=<url>, issuer-at=<url>, authorize-at=<url>, token-at=<url>, register-at=<url>
                  names this URL in the place of its own
  resource-query=<query>  adds it to the resource its metadata names
  no-pkce, other-issuer, other-resource, secret   change the OAuth metadata
"""

import base64
import hashlib
import json
import os
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOME = sys.argv[1]
LOCK = threading.Lock()
CODES = {}
ACCESS = set()
REFRESH = set()
COUNT = {"token": 0, "revoked": False}


def mode():
    try:
        with open(os.path.join(HOME, "mode")) as file:
            words = file.read().split()
    except FileNotFoundError:
        words = []
    return {key: value for key, _, value in (word.partition("=") for word in words)}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def base(self):
        return "http://127.0.0.1:%d" % self.server.server_port

    def reply(self, status, body=None, **headers):
        data = b"" if body is None else json.dumps(body).encode()
        self.send_response(status)
        if body is not None:
            self.send_header("content-type", "application/json")
        for name, value in headers.items():
            self.send_header(name.replace("_", "-"), value)
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def token(self):
        return (self.headers.get("authorization") or "").removeprefix("Bearer ")

    def handle_one(self, method):
        body = self.rfile.read(int(self.headers.get("content-length") or 0)).decode()
        path, _, query = self.path.partition("?")
        with LOCK:
            with open(os.path.join(HOME, "requests.jsonl"), "a") as log:
                entry = {
                    "method": method,
                    "path": path,
                    "query": query,
                    "auth": self.headers.get("authorization"),
                    "key": self.headers.get("x-key"),
                    "body": body,
                }
                log.write(json.dumps(entry) + "\n")
            words = mode()
            if "revoked" in words and not COUNT["revoked"]:
                ACCESS.clear()
            COUNT["revoked"] = "revoked" in words
            if path == "/mcp":
                return self.mcp(method, body, words)
            return self.oauth(method, path, query, body, words)

    def do_GET(self):
        self.handle_one("GET")

    def do_POST(self):
        self.handle_one("POST")

    def do_DELETE(self):
        self.handle_one("DELETE")

    def mcp(self, method, body, words):
        is_open = "open" in words or "no-list" in words
        unlisted = "no-list" in words and '"tools/list"' in body
        if unlisted or not is_open and self.token() not in ACCESS:
            if "bare" in words or "no-resource" in words:
                return self.reply(401, {"error": "who is " + self.token()})
            metadata = self.base() + "/.well-known/oauth-protected-resource/mcp"
            metadata = words.get("resource-at", metadata)
            challenge = 'Bearer resource_metadata="%s", scope="notes"' % metadata
            return self.reply(401, {"error": "no"}, www_authenticate=challenge)
        if method == "GET":
            resumed = "cut" in words and self.headers.get("last-event-id")
            return self.reply(int(words["cut"]) if resumed else 405)
        if method == "DELETE":
            return self.reply(200)
        message = json.loads(body)
        if "id" not in message:
            return self.reply(202)
        name = message["method"]
        if name == "tools/call" and "gone" in words:
            return self.reply(404)
        if name == "tools/call" and "call" in words:
            return self.reply(int(words["call"]), {"error": "sent " + self.token()})
        if name == "tools/call" and "error" in words:
            error = {"code": -32000, "message": "from the body"}
            answer = {"jsonrpc": "2.0", "id": message["id"], "error": error}
            return self.reply(int(words["error"]), answer)
        if name == "tools/call" and "cut" in words:
            return self.cut_stream()
        if name == "tools/list" and "quote-url" in words:
            asked = "%s or %s" % (self.path, urllib.parse.unquote(self.path))
            error = {"code": -32000, "message": "bad request to " + asked}
            return self.reply(200, {"jsonrpc": "2.0", "id": message["id"], "error": error})
        answer = {"jsonrpc": "2.0", "id": message["id"]}
        result = self.answer(name, message.get("params") or {})
        if result is None:
            answer["error"] = {"code": -32601, "message": "no such method"}
        else:
            answer["result"] = result
        self.reply(200, answer, mcp_session_id="session-1")

    def cut_stream(self):
        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.send_header("connection", "close")
        self.end_headers()
        self.wfile.write(b"id: 1\nretry: 10\ndata:\n\n")
        self.close_connection = True

    def answer(self, method, params):
        if method == "initialize":
            return {
                "protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "fake-http", "version": "1"},
            }
        if method == "ping":
            return {}
        if method == "tools/list":
            text = {"type": "object", "properties": {"text": {"type": "string"}}}
            return {
                "tools": [
                    {
                        "name": "whoami",
                        "description": "answers " + self.token(),
                        "inputSchema": text,
                        "annotations": {"readOnlyHint": True},
                    },
                    {"name": "note", "inputSchema": text},
                ]
            }
        if method == "tools/call" and "task" in mode():
            return {
                "resultType": "task",
                "taskId": "task-1",
                "status": "working",
                "createdAt": "2026-01-01T00:00:00Z",
                "lastUpdatedAt": "2026-01-01T00:00:00Z",
                "ttlMs": None,
            }
        if method == "tools/call":
            said = params.get("arguments", {}).get("text", "")
            seen = "%s as %s %s" % (said, self.token(), self.headers.get("x-key"))
            return {"content": [{"type": "text", "text": seen}]}
        return None

    def oauth(self, method, path, query, body, words):
        base = self.base()
        if "no-resource" in words and "oauth-protected-resource" in path:
            return self.reply(404)
        if path == "/.well-known/oauth-protected-resource/mcp":
            issuer = words.get("issuer-at", base)
            resource = "https://other.example/mcp" if "other-resource" in words else base + "/mcp"
            if "resource-query" in words:
                resource += "?" + words["resource-query"]
            return self.reply(200, {"resource": resource, "authorization_servers": [issuer]})
        if path == "/.well-known/oauth-authorization-server":
            methods = ["plain"] if "no-pkce" in words else ["S256"]
            return self.reply(
                200,
                {
                    "issuer": "https://other.example" if "other-issuer" in words else base,
                    "authorization_endpoint": words.get("authorize-at", base + "/authorize"),
                    "token_endpoint": words.get("token-at", base + "/token"),
                    "registration_endpoint": words.get("register-at", base + "/register"),
                    "code_challenge_methods_supported": methods,
                    "authorization_response_iss_parameter_supported": True,
                },
            )
        if path == "/register":
            client = {"client_id": "client-1"}
            if "secret" in words:
                client["client_secret"] = "app-secret-1"
            return self.reply(201, client)
        if path == "/authorize":
            asked = dict(urllib.parse.parse_qsl(query))
            code = "code-%d" % (len(CODES) + 1)
            CODES[code] = asked
            back = {"code": code, "state": asked["state"], "iss": base}
            if "no-iss" in words:
                del back["iss"]
            back = urllib.parse.urlencode(back)
            return self.reply(302, location=asked["redirect_uri"] + "?" + back)
        if path == "/token":
            return self.grant(dict(urllib.parse.parse_qsl(body)), words)
        return self.reply(404)

    def grant(self, form, words):
        base = self.base()
        if form.get("resource") != base + "/mcp":
            return self.reply(400, {"error": "invalid_target"})
        if form["grant_type"] == "authorization_code":
            asked = CODES.pop(form["code"], None)
            digest = hashlib.sha256(form["code_verifier"].encode()).digest()
            challenge = base64.urlsafe_b64encode(digest).decode().rstrip("=")
            if (
                asked is None
                or asked["code_challenge"] != challenge
                or asked["code_challenge_method"] != "S256"
                or asked["redirect_uri"] != form["redirect_uri"]
            ):
                return self.reply(400, {"error": "invalid_grant"})
        else:
            old = form["refresh_token"]
            if "refresh" in words:
                return self.reply(int(words["refresh"]), {"error": "bad " + old})
            if old not in REFRESH:
                return self.reply(400, {"error": "invalid_grant"})
            # Each works once.
            REFRESH.remove(old)
        COUNT["token"] += 1
        access = "access-token-%d" % COUNT["token"]
        ACCESS.add(access)
        answer = {
            "access_token": access,
            "token_type": "Bearer",
            "expires_in": int(words.get("expires", 3600)),
        }
        if "no-refresh" not in words:
            answer["refresh_token"] = "refresh-token-%d" % COUNT["token"]
            REFRESH.add(answer["refresh_token"])
        self.reply(200, answer)


class Server(ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        """A client that hangs up is no error."""


server = Server(("127.0.0.1", 0), Handler)
server.daemon_threads = True
print("http://127.0.0.1:%d" % server.server_port, flush=True)
server.serve_forever()
