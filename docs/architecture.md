# Architecture

`toolweir` is one binary. Its core is an append-only event log in SQLite: what a run did is
what the log says, and state is computed from it.

| Crate | Role |
| --- | --- |
| `tw-model` | Ids, events, shared types |
| `tw-store` | The log, sealed payloads, leases, retention |
| `tw-policy` | `policy.toml`, tool classes, argument templates |
| `tw-secrets` | Keychain vault, varlock, scrubbing |
| `tw-upstream` | MCP clients over stdio and HTTP, logins, limits |
| `tw-gateway` | The path every call takes: policy, approval, log, send, settle, undo |
| `tw-sandbox` | JavaScript in QuickJS-NG, compiled to wasm, run by wasmtime |
| `tw-server` | CLI, `search` and `execute`, daemon |

## Invariants

- The intent to send a write is committed before it is sent. A crash at any point leaves either
  no send or a call known to be open.
- A write that may have reached the server is never retried. The one exception is a single
  resend under the same upstream key, inside the window policy gives for that key.
- An unreviewed tool, or one whose schema changed since its review, is a write that needs
  approval.
- The agent cannot approve, settle, review, or change policy.
- A script has no I/O of its own. Every effect goes through the gateway.
- Resuming replays the recorded outcomes in order. A script that does not repeat its recorded
  calls ends as `diverged` and sends nothing.
- A secret is a name in scripts, logs and prompts. Its value is put in just before sending and
  scrubbed from what comes back.

## Decisions

- **Two tools instead of one per upstream tool.** Tool lists cost context on every turn. The
  agent searches for what it needs and keeps intermediate results in the script.
- **Policy is pinned to a schema hash.** A review covers the tool that was seen. A server that
  changes a tool loses the trust given to it, not only its name.
- **`readOnlyHint` is ignored, `destructiveHint` is not.** A server may ask for more care, not
  for less. Only a dry run mentions the hint: it asks whether to believe it for that run.
- **Approval in a terminal only.** An approval prompt through the agent's own client could be
  answered by the agent's side.
- **Unknown is a state, not an error.** Treating a lost reply as failure repeats writes;
  treating it as success loses them.
- **Forks ask before new writes.** A fork of an unedited script asks before every write that no
  run above it sent, whatever policy allows, because a changed answer to a read can lead the
  same script to another write. The new writes of an edited script follow policy.
- **Payloads are deleted before events.** Arguments and results may be sensitive; what is needed
  to block a repeated write is not.
- **Older stores are refused, not upgraded.** They compared arguments in another way, so a write
  could be sent again without asking.

## Known limits

**Retention and rollback.** Payloads are deleted 30 days after a run and the runs related to it
ended. Rollback then no longer has the ids a compensator needs. It names each write and sends
nothing until each has `--skip` or `--compensated`. Such a run cannot be forked either.

**Older stores.** A store with a schema below 6 that holds runs is refused and left untouched.
Finish its runs with the `toolweir` that wrote it, or move `tw.db`, `tw.db-wal` and `tw.db-shm`
away. An empty store does not know what was sent before.

**Large integers.** JavaScript numbers are exact up to 9007199254740991 (2^53 - 1). Larger
integers in results reach a script as strings. A larger number in a request throws `RangeError`
and nothing is sent; pass it as a string. Integers over 64 bits in a server's answer are already
rounded when they arrive. `JSON.parse` on result text rounds as well, so read
`structuredContent`. `toolweir call` sends integers exactly as typed and refuses those it
cannot.

**Redaction marker.** Results show `[REDACTED]` in place of a secret. A write whose arguments
hold that text is refused (`args:redacted`), because it would store the marker where the value
was. Approval does not lift this, and it also applies when a person wrote the text. Reads are
not checked. A marker that is encoded or cut is not recognized.

**Over-redaction.** Every header value and URL query value in `servers.toml` is treated as a
credential, except `true` and `false`. With `?mode=full`, the word `full` is redacted in all
results, also of scripts that never call that server, and `tw.fs` refuses files that hold it. A
credential in the URL path is not recognized at all.

**Private authorization servers.** A login to an MCP server at a public address may only lead
to public addresses. A public server whose authorization server has a private address is not
supported, for login or refresh, also over a VPN or with split DNS. The rule has no off switch.
Behind an HTTP proxy it is weaker, because the proxy resolves the names.

**No removal, no cancel.** There is no command to remove a stored login or secret; a new login
or value replaces the old one. The entries are in the system keychain under `toolweir.tw.oauth`
and `toolweir.tw.secret`; in a home other than the default one, `@` and its path follow the name.
There is no command to cancel a run. `rollback` and `fork` end an unfinished run, and `deny`
lets a waiting script go on with an error.

**Platforms.** Tested on macOS only.
