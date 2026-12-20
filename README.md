# toolweir

Single-binary local Model Context Protocol (MCP) runtime and sandboxed JavaScript execution layer written in Rust.

`toolweir` aggregates upstream MCP servers behind strictly two exposed MCP tools (`search` and `execute`), resolves upstream credentials via [Varlock](https://varlock.dev) (or process environment variables), and enforces a human-in-the-loop approval gate before promoting repeated agent workflows into reusable scripts or skills.

## Surface

Connected MCP clients see only two tools:

- `search(query: string, limit?: number)`: full-text search over SQLite FTS5 indexing saved scripts (3x boost), saved skills (2x boost), and compact TypeScript-style signatures of upstream MCP tools (1x).
- `execute(code: string)`: runs JavaScript in a fresh, isolated `boa_engine` context per call with Tokio-backed async `mcp.<server>.<tool>(args)`, `scripts.<name>(args)`, `toolweir.propose(spec)`, and captured `console.log`. No filesystem, `process.env`, or raw network globals are exposed.

## Build & Install

Requires a Rust toolchain (`rustc` / `cargo`, edition 2024) and a C compiler at build time for `rusqlite` (`bundled` SQLite with FTS5). The compiled binary has zero external runtime dependencies.

```bash
cargo build --release
# or install to ~/.cargo/bin/toolweir
cargo install --path .
```

## Directory Layout

```text
~/.config/toolweir/
├── .env.schema          # Varlock secret schema
├── config.toml          # Upstream MCP servers (${VAR} refs) and sandbox limits
├── scripts/             # Approved deterministic JS macros (<name>.toml + <name>.js)
├── skills/              # Approved markdown playbooks (<name>.md)
└── staging/             # Quarantined proposals awaiting review (never loaded by execute)

~/.local/share/toolweir/
└── toolweir.db          # SQLite database (FTS5 search index + call-sequence telemetry)
```

Starter templates live in [examples/config.toml](examples/config.toml) and [examples/env.schema.example](examples/env.schema.example) (copy to `~/.config/toolweir/.env.schema`).

## CLI Commands

- `toolweir serve`: starts the MCP stdio server exposing `search` and `execute`. Logs write to `stderr` so `stdout` carries only JSON-RPC frames.
- `toolweir list`: prints active scripts, active skills, and quarantined proposals in `staging/`.
- `toolweir review [name] [--approve | --discard]`: inspects, approves (committing atomically and refreshing FTS5), or discards staged proposals.
- `toolweir import <path>`: imports an existing `.toml` (with paired `.js`) script or `.md` skill into active storage and updates FTS5.

All commands accept `--config-dir <path>` and `--data-dir <path>` overrides.

## Secrets & Scrubbing

`config.toml` references credentials using `${VAR_NAME}` placeholders rather than plaintext tokens. On startup, `toolweir` loads values via `varlock load --format json` (when `varlock` is enabled and on `PATH`) and merges process environment variables (supporting `varlock run -- toolweir serve`). Resolved secret values are injected only into upstream MCP child processes or HTTP headers and are redacted (`[REDACTED]`) from sandbox return values, logs, and errors if an upstream server echoes them.

## Promotion Gate

Inside `execute`, calling `toolweir.propose({ kind, name, description, inputs, requires_mcp, code, instructions })` never writes directly to `scripts/` or `skills/`. Instead it triggers an MCP `elicitation/create` prompt in the client (falling back to a macOS dialog or interactive TTY prompt, and failing closed to `Deferred` when non-interactive):

- **Approved**: writes atomically to `scripts/` and/or `skills/` and re-indexes FTS5 immediately.
- **Declined / Deferred**: writes a draft to `staging/<name>.json` for manual inspection via `toolweir review`.
