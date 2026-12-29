# toolweir

**One local binary. Two MCP tools. Zero context bloat.**

Connect as many [Model Context Protocol (MCP)](https://modelcontextprotocol.io) servers as you want behind a single local runtime. Instead of dumping dozens of verbose JSON tool schemas and massive API responses into your LLM's context window, `toolweir` exposes strictly two tools:

- **`search`**: instant local full-text search across your saved scripts, playbooks, and compact TypeScript-style upstream tool signatures.
- **`execute`**: runs LLM-written JavaScript in a fresh, locked-down sandbox that calls `mcp.<server>.<tool>(args)` and `scripts.<name>(args)` locally and returns only the final result. `toolweir.workflow(runId, body)` makes a run durable: each side effect goes through `ctx.run(name, fn)`, is journaled, and replays instead of re-running after a suspension ([docs/workflows.md](docs/workflows.md)).

When a workflow proves useful, the agent can propose saving it via `toolweir.propose(...)`, gated behind an explicit human approval prompt so agent-written code never becomes active without your sign-off.

## Quick Start

### 1. Install

Requires a Rust 2024 toolchain (`cargo`) and a system C compiler for bundled [SQLite](https://sqlite.org). The compiled binary has zero external runtime dependencies.

```bash
cargo install --path crates/tw-server
```

### 2. Initialize config and secrets

```bash
toolweir init
```

This scaffolds `config.toml` and `.env.schema` in the config directory (`~/.config/toolweir/` on Linux, `~/Library/Application Support/toolweir/` on macOS) and prints ready-to-paste MCP client snippets. Reference credentials with `${VAR_NAME}` placeholders instead of plaintext tokens:

```toml
[servers.github]
transport = "stdio"
command = "npx"
args = ["-y", "@modelcontextprotocol/server-github"]
env = { GITHUB_PERSONAL_ACCESS_TOKEN = "${GITHUB_TOKEN}" }
```

### 3. Point your MCP client at `toolweir`

Run over `stdio` (Claude Code, Cursor, OpenCode, T3 Code):

```bash
toolweir serve
```

Or serve Streamable HTTP/SSE locally on loopback:

```bash
export TOOLWEIR_HTTP_TOKEN="$(openssl rand -hex 32)"
toolweir serve --http 127.0.0.1:8787
```

Clients send `Authorization: Bearer <token>` to `/mcp`; `GET /healthz` needs no token. Set the token through `TOOLWEIR_HTTP_TOKEN` rather than `--bearer-token`, which other local users can read in the process list.

- An empty token is an error. Leave the variable unset to serve loopback without authentication.
- Stdio upstream servers and the Varlock binary do not inherit `TOOLWEIR_HTTP_TOKEN`.
- Binding a non-loopback address requires both `--allow-non-loopback` and a token. Traffic is plain HTTP, so put TLS in front of it on an untrusted network.
- On loopback only `localhost`, `127.0.0.1`, and `::1` are accepted as the `Host` header. A non-loopback bind accepts any `Host`, and relies on the token.

## Why toolweir

- **Minimal context footprint**: upstream schemas stay indexed locally in SQLite FTS5; intermediate payloads stay inside the JS sandbox.
- **Sandboxed by default**: every `execute` call runs in a fresh isolated JS context with loop, stack, and wall-clock timeout limits, with no filesystem, `process.env`, or arbitrary network globals. The wall-clock timeout ends code only where it yields; see [Caveats](docs/architecture.md#caveats).
- **Approved project files**: a repo's `.toolweir.toml`, `.toolweir/scripts/`, and `.toolweir/skills/` load only after `toolweir allow` shows and approves them, and stop loading when any of them changes.
- **No plaintext secrets**: integrates with [Varlock](https://varlock.dev) (`direct` or `proxy` egress mode) and redacts any echoed secret before output reaches the LLM.
- **Human-gated promotion**: approve repeated workflows into reusable scripts or skills in-chat, or quarantine drafts in `staging/` for `toolweir review`.
- **Live hot-reload**: edit `config.toml`, `scripts/`, `skills/`, or approved project files without restarting `toolweir serve`.

## Documentation

- [Configuration, Secrets & CLI](docs/configuration.md): config layout, Varlock direct/proxy modes, HTTP transport flags, and CLI commands.
- [Workflow Promotion & Staging](docs/promotion.md): `toolweir.propose(...)`, human approval flow, and script/skill asset formats.
- [Durable Workflows](docs/workflows.md): `toolweir.workflow(...)` journaled runs, suspension and resume, and the `toolweir workflow` CLI.
- [Architecture & Decisions](docs/architecture.md): design invariants, tradeoffs, and caveats.
