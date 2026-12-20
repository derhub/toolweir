# toolweir

Single-binary local [Model Context Protocol (MCP)](https://modelcontextprotocol.io) runtime and sandboxed JavaScript execution layer.

`toolweir` aggregates upstream MCP servers behind strictly two exposed tools (`search` and `execute`), resolves upstream credentials via [Varlock](https://varlock.dev) or process environment variables, and gates promotion of repeated agent workflows into reusable scripts or skills behind explicit operator approval.

## MCP Tool Surface

Connected MCP clients see only two tools regardless of how many upstream servers, scripts, or skills are configured:

- `search(query: string, limit?: number)`: full-text search returning compact matches ranked with approved scripts first, approved skills second, and compact TypeScript-style signatures for upstream MCP tools third.
- `execute(code: string)`: runs JavaScript in a fresh, isolated context per call with async `mcp.<server>.<tool>(args)`, `scripts.<name>(args)`, `toolweir.propose(spec)`, and captured `console.log`. Filesystem, `process.env`, raw auth headers, and arbitrary network access are unavailable.

## Storage & Contracts

```text
~/.config/toolweir/
├── .env.schema          # Varlock secret schema
├── config.toml          # Upstream MCP servers (${VAR} refs) and sandbox limits
├── scripts/             # Approved deterministic JS macros (<name>.toml + <name>.js)
├── skills/              # Approved markdown playbooks (<name>.md)
└── staging/             # Quarantined proposals awaiting review (never loaded by execute)

~/.local/share/toolweir/
└── toolweir.db          # Local search index and call-sequence telemetry
```

Starter config templates live in [examples/config.toml](examples/config.toml) and [examples/env.schema.example](examples/env.schema.example) (copy to `~/.config/toolweir/.env.schema`).

### Secrets & Scrubbing

`config.toml` references credentials with `${VAR_NAME}` placeholders instead of plaintext values. On startup, `toolweir` loads values via `varlock load --format json` when `varlock` is enabled and available, merged with process environment variables (supporting `varlock run -- toolweir serve`). Resolved secret values are injected only into upstream MCP child processes or HTTP headers and are replaced with `[REDACTED]` if echoed in sandbox return values, logs, or errors.

### Promotion Gate

Calling `toolweir.propose({ kind, name, description, inputs, requires_mcp, code, instructions })` inside `execute` never writes directly to `scripts/` or `skills/`. It triggers an MCP `elicitation/create` prompt in the client, falling back to a macOS dialog or interactive TTY prompt when the client does not support elicitation, and failing closed to staging when non-interactive:

- Approved proposals commit atomically to `scripts/` and/or `skills/` and re-index immediately.
- Declined or deferred proposals write only to `staging/<name>.json` for manual inspection via `toolweir review`.

## Usage

- `toolweir serve`: start the MCP stdio server exposing `search` and `execute` (logs write to `stderr` so `stdout` carries only JSON-RPC frames).
- `toolweir list`: list active scripts, active skills, and quarantined proposals in `staging/`.
- `toolweir review [name] [--approve | --discard]`: inspect, promote, or discard staged proposals.
- `toolweir import <path>`: import an existing `.toml` (with paired `.js`) script or `.md` skill into active storage and refresh the index.

Every command accepts `--config-dir <path>` and `--data-dir <path>` overrides.

## Decisions

- **Strictly two MCP tools (`search`, `execute`)** (vs forwarding every upstream tool directly): keeps verbose JSON Schemas and large intermediate payloads out of the LLM context window.
- **Fresh JS context per `execute` call** (vs persistent shared runtime): prevents cross-run global state leaks and guarantees every run starts under clean sandbox limits.
- **Fail-closed promotion gate** (vs auto-saving repeated workflows): ensures agent-generated code never becomes executable in `scripts/` without explicit operator approval.
- **Bundled [SQLite](https://sqlite.org) FTS5** (vs external search daemon): keeps the runtime a single binary with zero external runtime dependencies.

## Prerequisites & Caveats

- Building from source requires a Rust 2024 toolchain (`rustc` / `cargo`) and a system C compiler for bundled SQLite; the resulting binary has no external runtime dependencies:

```bash
cargo build --release
cargo install --path .
```

- v1 serves MCP over `stdio` only; local HTTP/SSE server transport is not yet implemented.
- When `varlock` is not installed on `PATH`, `toolweir` falls back to process environment variables and still errors at startup if any `${VAR_NAME}` referenced in `config.toml` is missing.
