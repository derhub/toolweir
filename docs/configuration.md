# Configuration, Secrets & CLI

## Directory Layout

```text
~/.config/toolweir/
|-- .env.schema          # Varlock secret schema
|-- config.toml          # Upstream MCP servers (${VAR} refs) and sandbox limits
|-- scripts/             # Approved deterministic JS macros (<name>.toml + <name>.js)
|-- skills/              # Approved markdown playbooks (<name>.md)
`-- staging/             # Quarantined proposals awaiting review (never loaded by execute)

~/.local/share/toolweir/
`-- toolweir.db          # Local search index, call-sequence telemetry, durable workflow runs and step journal
```

Starter templates: [examples/config.toml](../examples/config.toml) and [examples/env.schema.example](../examples/env.schema.example) (copy to `~/.config/toolweir/.env.schema`).

## Upstream Servers

Configure upstream MCP servers under `[servers.<name>]` in `config.toml`. Server names must match `^[a-z][a-z0-9_]{0,63}$` so they map cleanly to `mcp.<server>.<tool>(args)`.

- `transport = "stdio"`: spawns a local child process with `command`, `args`, and resolved `env`.
- `transport = "http"`: connects to a Streamable HTTP MCP server at `url` forwarding all resolved `headers` (both `Authorization` and custom headers such as `X-API-Key`).
- Startup resilience: `required` (default `false`) allows `toolweir serve` to start with a failing server marked degraded instead of aborting startup; `lazy` (default `false`) defers spawning/connecting until the first `mcp.<server>.*` call while keeping previously cached tool schemas searchable in SQLite. Dead stdio or HTTP connections reconnect transparently on the next call.
- Optional per-server retry policy: `max_retries` (default `0`, opt-in so non-idempotent tools are not retried automatically) and `retry_backoff_ms` (default `200`, exponential backoff capped at 30s) for transient upstream failures and per-call timeouts.
- Optional per-server circuit breaker: `circuit_breaker_threshold` (default `0`, disabled) trips the circuit after that many consecutive failures and fast-fails subsequent calls for `circuit_breaker_cooldown_ms` (default `30000`) before allowing a half-open probe.
- Optional per-server rate limit: `max_calls_per_minute` (default `0`, unlimited) caps upstream calls in a 60-second sliding window.
- The retry policy, circuit breaker, and rate limit apply to every upstream request a script makes to the server: tool calls and `$resources` / `$prompts` reads share one breaker state and one rate-limit window.
- Optional tool filters: `allow_tools` and `deny_tools` accept exact tool names or `*` wildcard globs (`deny_tools` takes precedence). Filtered tools are excluded from both `search` and `execute`. `confirm_tools` accepts globs for tools that require explicit human approval (MCP `elicitation/create` or native prompt, fail-closed) before `execute` invokes them. It applies to tools only, not to `$resources` or `$prompts`.
- Optional OAuth 2.1 PKCE (`[servers.<name>.oauth]`): configure `authorization_url`, `token_url`, `client_id`, optional `scopes`, and optional `redirect_port`, or omit `[servers.<name>.oauth]` on any HTTP MCP server and let `toolweir auth login <server>` auto-discover endpoints via RFC 9728, RFC 8414, and RFC 7591 dynamic client registration. Tokens are stored with `0600` permissions under `~/.local/share/toolweir/tokens/<server>.json` (never in `config.toml`), scrubbed automatically, and refreshed when expired.

## Sandbox Limits & Batching

Configure execution bounds under `[sandbox]` in `config.toml`:

- `timeout_ms` (default `30000`): overall wall-clock timeout for a single `execute` call.
- `upstream_timeout_ms` (default `15000`): per-call timeout for each `mcp.<server>.<tool>(args)` invocation; rejects only that promise so scripts can handle partial failures with `try/catch` or `Promise.allSettled`.
- `max_concurrent_calls` (default `8`): maximum number of in-flight `mcp.*` calls allowed concurrently during `Promise.all` batching.
- `max_result_bytes` (default `65536`): maximum serialized byte size of the JSON value returned by `execute`; oversized returns fail with an error instructing the script to filter or summarize in JS.
- `verify_script_integrity` (default `false`): when `true`, verifies every active script's SHA-256 against `~/.local/share/toolweir/script_hashes.json` (recorded on promotion, import, and rollback) before execution.
- `max_loop_iterations`, `max_recursion_limit`, `max_stack_size`, `max_log_bytes`: synchronous execution and log-buffer caps.

## Secrets & Varlock Modes

`config.toml` references credentials via `${VAR_NAME}` placeholders rather than plaintext tokens. Two [Varlock](https://varlock.dev) modes are supported under `[varlock]`:

- `mode = "direct"` (default): loads values via `varlock load --format json` when `varlock` is enabled and on `PATH`, merged with process environment variables (supporting `varlock run -- toolweir serve`). Missing `${VAR_NAME}` references fail at startup.
- `mode = "proxy"`: requires `proxy_url`; expands `${VAR_NAME}` into deterministic placeholders without reading plaintext secrets into `toolweir` memory, injects `HTTP_PROXY` and `HTTPS_PROXY` into stdio upstreams, and routes HTTP upstreams through `proxy_url`.

In both modes, resolved secret values or placeholders are replaced with `[REDACTED]` if echoed in sandbox return values, logs, or errors.

## CLI Commands

Every command accepts `--config-dir <path>`, `--data-dir <path>`, `--project-dir <path>` (auto-discovers `.toolweir.toml` and `.toolweir/{scripts,skills}` upward from cwd, merging project servers and overriding global assets of the same name), and `--profile <name>` (or `TOOLWEIR_PROFILE`, selecting `[profiles.<name>]` server allow/exclude lists and optional sandbox overrides).

- `toolweir init [--force]`: scaffold `~/.config/toolweir/config.toml` and `~/.config/toolweir/.env.schema` (skipping existing files unless `--force` is passed) and print MCP client snippets for Claude Code, Cursor, and OpenCode.
- `toolweir serve`: start the MCP server over `stdio` (logs write to `stderr` so `stdout` carries only JSON-RPC frames) with live hot-reload for `config.toml`, `scripts/`, and `skills/` (`--no-watch` disables hot-reload).
- `toolweir serve --http 127.0.0.1:8787 [--bearer-token <token>] [--allow-non-loopback]`: serve MCP over Streamable HTTP/SSE at `/mcp` and expose `GET /healthz` for readiness checks. Binds loopback-only by default; `--bearer-token` (or `TOOLWEIR_HTTP_TOKEN`) enforces `Authorization: Bearer <token>` on `/mcp`. Shuts down upstream clients cleanly on `SIGINT`/`SIGTERM`.
- `toolweir list`: list active scripts, active skills, and quarantined proposals in `staging/`.
- `toolweir review [name] [--approve | --discard]`: inspect, approve (committing atomically and refreshing search), or discard staged proposals.
- `toolweir import <path>`: import an existing `.toml` (with paired `.js`) script or `.md` skill into active storage and refresh search.
- `toolweir doctor [--json]`: verify config and secret resolution, Varlock/proxy setup, SQLite FTS5 + active assets, and live upstream MCP server reachability (exits 0 on pass/warn, 1 on any error, never prints secret values).
- `toolweir run <script> [--args '<json>'] [--staged]`: execute an active script from `scripts/` (or a quarantined draft from `staging/` with `--staged`) directly from the terminal against configured upstreams and print JSON output to stdout.
- `toolweir stats [--json] [--limit <n>]`: display execution counts, top called tools, top call sequences, and workflow promotion candidates recorded in `toolweir.db`.
- `toolweir import-mcp <path> [--apply]`: import upstream servers from a Claude Code / Cursor (`mcpServers`) or OpenCode (`mcp`) JSON config into `config.toml` and `.env.schema`, replacing literal secrets with `${VAR_NAME}` placeholders (dry-run by default; `--apply` merges without overwriting existing servers).
- `toolweir search <query> [--limit <n>] [--json]`: query the local FTS5 index across active scripts, skills, and cached upstream tool signatures directly from the terminal.
- `toolweir history [--limit <n>] [--json] [--export <path>]`: show recent sandbox execution records (with p50/p95 latency) or export scrubbed records as JSONL.
- `toolweir daemon <start [--addr 127.0.0.1:8787] | status [--json] | stop>`: manage a shared background daemon so multiple editors can attach via `toolweir serve --attach` without duplicating upstream servers.
- `toolweir validate [--json]`: statically validate `config.toml`, all active scripts (manifest + JS syntax), all active skills, and all staged proposals (exits 0 when valid, 1 on any issue).
- `toolweir auth <login <server> [--no-browser] | status [--json] | logout <server>>`: manage OAuth 2.1 PKCE login and stored tokens for remote HTTP MCP servers.
- `toolweir rollback <name> [--kind script|skill] [--version vNNNN] [--list]`: list saved asset snapshots or roll back an active script/skill to a previous version (snapshotting current active files first and refreshing FTS5).
- `toolweir diff <name> [--kind script|skill] [--version vNNNN]`: show line differences between a saved snapshot and the current active script or skill.
- `toolweir workflow list`: list durable workflow runs with their status and waiting step, newest first.
- `toolweir workflow inspect <run_id>`: print a workflow run and its step journal as JSON.
- `toolweir workflow resolve <run_id> <step> [--value <json> | --error <message>]`: settle a pending workflow step without running the script (see [Durable Workflows](workflows.md)).
- `toolweir workflow resume <run_id>`: run the stored script of a suspended workflow run again.
- `toolweir workflow cancel <run_id>`: cancel a running or suspended workflow run.
