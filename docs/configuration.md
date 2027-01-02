# Configuration

## Files

| | macOS | Linux |
| --- | --- | --- |
| Configuration | `~/Library/Application Support/toolweir/tw/` | `~/.config/toolweir/tw/` |
| Data | `~/Library/Application Support/toolweir/tw/` | `~/.local/share/toolweir/tw/` |

`--home <dir>` or `TW_HOME` puts both in one directory, and gives it its own secrets and logins.
They are in the system keychain under the name and the real path of the directory; those of the
default home are under the name alone. A home never uses those of another:

- After moving or renaming a home, set its secrets and log in again.
- A home that used the shared entries of an earlier version reports them as not set. Set them
  again in that home. The old entries stay with the default home.

- `servers.toml`, `policy.toml`, `secrets.toml`: configuration. A missing file is an empty one,
  an unknown key is an error.
- `tw.db`: the log. Payloads in it are encrypted with a key kept in the keychain. If that key is
  lost, the payloads are too.
- `daemon.json`, `daemon.log`: state of the background server.

`toolweir validate` checks the files without opening the keychain, the store or a server.
`toolweir doctor` also checks the secrets and starts every server. It calls no tool.

## Servers

```toml
[servers.tracker]
transport = "stdio"
command = "tracker-mcp"
args = ["--quiet"]
env = { TRACKER_TOKEN = "${secret:tracker_token}" }

[servers.wiki]
transport = "http"
url = "https://wiki.example.com/mcp"
headers = { Authorization = "Bearer ${secret:wiki_token}" }
max_calls_per_minute = 60
```

Names match `^[a-z][a-z0-9_]{0,63}$`. A URL is `https`, or `http` to a loopback address.

`${secret:<name>}` works in `args`, `env` values, `headers` values and URL query values. A
literal header or query value is redacted from results; see
[over-redaction](architecture.md#known-limits).

A stdio server inherits the environment of `toolweir`, except the HTTP token variable.

| Key | Default | Meaning |
| --- | --- | --- |
| `call_timeout_ms` | 30000 | After this a sent write is unknown |
| `max_retries` | 0 | For reads, and for calls that were not sent |
| `retry_backoff_ms` | 200 | First wait between retries; at most 30 s |
| `max_calls_per_minute` | 0 | 0 is no limit |
| `circuit_breaker_threshold` | 0 | Failures in a row that stop calls; 0 is off |
| `circuit_breaker_cooldown_ms` | 30000 | How long they stay stopped |

### Logins

```bash
toolweir oauth login <server>
```

This is for an `http` server without an `Authorization` header. The login uses PKCE and
registers a client by itself. If the server does not allow that, name a public client:

```toml
[servers.wiki.oauth]
client_id = "my-client"
scopes = ["read"]
redirect_port = 8912
```

The login is stored in the keychain for this home, refreshed when needed, and bound to the exact `url`. There
is no command to remove it. A public server with an authorization server at a private address is
[not supported](architecture.md#known-limits).

## Policy

Without an entry, a tool is a write that needs approval. An entry changes that for one schema:

```toml
[server.tracker.tool.list_issues]
class = "read"
decision = "allow"
schema = "sha256:..."

[server.tracker.tool.create_issue]
class = "write"
decision = "approve"
schema = "sha256:..."
compensate = { tool = "close_issue", args = { id = "$result/id" } }
dry_run = { result = { id = "T-0" } }
```

The hash comes from the approval prompt. This prints it and, without a terminal, sends nothing:

```bash
toolweir call tracker.list_issues '{}' </dev/null
```

If the server changes the tool, the hash no longer matches. The tool is then a write that needs
approval again, and gets no secrets.

| Key | Meaning |
| --- | --- |
| `class` | `read` or `write` |
| `decision` | `allow`, `approve` or `deny`. Nothing lifts a deny |
| `ask` | When a write granted to a [reviewed script](workflows.md#reviewed-scripts-and-skills) asks: `once`, with the review, or `every_time` |
| `schema` | The reviewed schema hash |
| `secrets` | Names of the secrets this tool may receive |
| `compensate` | The call that undoes this one, for `rollback` |
| `dry_run` | The structured result a dry run gives for this write |
| `upstream_key` | The argument the server uses to recognize a repeated write |
| `probe` | A read that shows whether an unknown write was applied |

`compensate.tool` and `probe.tool` are tools of the same server, without the server name:
`close_issue`, not `tracker.close_issue`. A name that starts with a server name is an error. If
the server itself lists the tool as `tracker.close_issue`, add an empty
`[server.tracker.tool."tracker.close_issue"]` table. Other wrong names are found only at
rollback, as `upstream:unknown_tool`.

Templates take values from `$args/<pointer>`, `$result/<pointer>` (the structured result) and
`$upstream_key`. A reference is the whole value, not part of a string.

Even under `allow`, approval is asked when:

- the entry says `ask = "every_time"`;
- the server marks the tool as destructive;
- another run sent the same write in the last 7 days;
- a [fork](workflows.md#forks) requires it.

### Settling unknown writes

```toml
[server.tracker.tool.add_payment]
class = "write"
decision = "approve"
schema = "sha256:..."
upstream_key = { arg = "/key", window_hours = 24 }
probe = { tool = "find_payment", args = { key = "$upstream_key" }, done_if = "$result/payment/id" }
```

`toolweir` fills in the key. If the outcome is unknown, the write is sent once more with the same
key inside the window. If it is still unknown, the probe is asked. A value at `done_if` means
done; no value proves nothing, and the write stays unknown. A probe needs `upstream_key` and must
pass `"$upstream_key"`.

Set `upstream_key` only if the server really ignores a second write with the same key.

### Resources, prompts and files

```toml
[server.tracker]
read = "allow"      # tw.read, the default
prompt = "allow"    # tw.prompt, the default

[fs.root.work]
path = "/srv/work"  # absolute
read = "allow"      # the default
write = "approve"   # the default
```

Scripts reach files only below a named root, with `tw.fs`.

## Secrets

```bash
toolweir secret set tracker_token
printf '%s' "$TOKEN" | toolweir secret set tracker_token
```

A value has at least 4 bytes. To pass a secret as an argument, name it, and list it in the
tool's `secrets`:

```bash
toolweir call tracker.connect '{"token":{"$secret":"tracker_token"}}'
```

Arguments, scripts and signals that hold the value itself are refused. Do not store a common
word as a secret, because everything that holds it is then refused or redacted.

[Varlock](https://varlock.dev) can supply values instead, through `secrets.toml`:

```toml
[varlock]
dir = "/srv/project"        # where .env.schema is
# bin = "varlock"
# proxy_prefix = "__VL_"    # send the placeholder __VL_<VAR>__ for the varlock proxy to fill in

[secret.tracker_token]
varlock = "TRACKER_TOKEN"
```

## Import from another client

`toolweir import-mcp <file>` reads the `mcpServers` or `mcp` table of a JSON file. It prints the
`servers.toml` text, the values in it that stay plain text, the secrets it would store, and what
it skipped and why. `--apply` appends the servers, stores the secrets and lists the values that
stay plain text again. Existing servers and secrets are never overwritten.

- `${VAR}`, `${env:VAR}` and `{env:VAR}` become `${secret:var}`. The environment is not read;
  set each one listed as `Not set yet`.
- A header, under `headers` or as `Name: value` in an argument with or after `--header` or `-H`,
  is stored as a secret if its name means a credential, or if its value is anything but
  plain words, a date, a version or a number of up to 8 digits. `X-Mode: full` stays text,
  `X-Pin: 482913` and `X-Access: opaque` do not. `X-Country-Code` and `X-Access-Level` do not
  count as names of credentials. Values under 4 bytes stay text unless the name has a word such as
  `KEY` or `TOKEN`.
- Three or more words of 3 letters or more in a header are stored as a passphrase:
  `correct-horse-battery`. A list with commas (`issues,pull_requests`), a path (`acme/web/api`)
  and the value of a header whose name ends in `Tools` or `Toolsets` stay text.
- `env` values and other arguments are stored if their name or value looks like a credential. Numbers
  that measure something, such as `TOKEN_EXPIRES_IN=3600`, stay text; a number of 4 digits or
  more under a name such as `PIN`, `OTP` or `SESSION_ID` is stored.
- **It can miss credentials.** One that does not look like one stays in `servers.toml` as plain
  text: a password of one or two plain words in a header such as `X-Team`, a passphrase with
  commas or slashes for spaces, or one in a URL path. Read the lines
  `Stays plain text in <server>`, which the preview and `--apply` print.
- It can also store too much, such as `AUTH_MODE=oauth`, `X-Access: read` or
  `X-Title: My Great Application`; scripts with that text are then refused.
  Replace such a reference with the plain value before the first use.
- The imported file keeps its credentials. Remove them there yourself.
- Skipped: disabled servers, the `sse` transport, servers with `cwd`, `envFile` or
  `headersHelper`, and credentials or variables in the command or in the URL outside its query.

## Serving agents

`toolweir mcp` serves one client over stdio. To share one process between clients:

```bash
toolweir daemon start    # 127.0.0.1:8787; change it with --addr
toolweir daemon status
toolweir daemon stop
```

Clients then use `toolweir daemon attach` as their command. It forwards stdio to the daemon and
takes the token from `daemon.json`. The daemon listens on loopback only.

`toolweir mcp --http <addr>` serves `/mcp` in the foreground, and `/healthz` without a token.
The bearer token comes from `TW_HTTP_TOKEN`. An address other hosts can reach needs that token
and `--allow-non-loopback`. The connection is plain HTTP, so put TLS in front of it.

Changes to the configuration files apply without a restart. `search` caches tool lists for 60
seconds.

## Commands

| Command | Purpose |
| --- | --- |
| `call <server>.<tool> '<json>'` | Call one tool. `--step <label>`, `--approve` |
| `runs list`, `runs show <run>` | Runs and their calls |
| `approve <run> <call>`, `deny <run> <call>` | Decide a waiting call. `approve --yes` |
| `resolve <run> <call> done\|not-done` | Settle an unknown write. `--result <json>` with `done` |
| `signal <run> <name> '<json>'` | Send a signal. `--id <id>` |
| `resume <run>` | Go on with a run |
| `fork <run> --at <step>` | Run again from a step |
| `rollback <run>` | Undo a run's writes |
| `purge` | Delete what is past retention |
| `scripts review\|keep\|list\|show\|withdraw` | Reviewed scripts and skills |
| `secret set <name>` | Store a secret |
| `oauth login <server>` | Log in to a server |
| `mcp`, `daemon start\|status\|stop\|attach` | Serve agents |
| `doctor`, `validate [manifest...]` | Check the setup. `--json` |
| `import-mcp <file>` | Import servers. `--apply` |

`call --step` makes a call unique: the same label with the same arguments is blocked as a
duplicate, and with other arguments it is refused.

Exit codes: 0 is success, also when a run waits for something; 1 is failure; 3 is an unknown
outcome that needs `resolve`.
