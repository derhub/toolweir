# Architecture & Decisions

## Core Invariants

- **Strict 2-tool MCP surface**: both `stdio` and Streamable HTTP transports expose only `search` and `execute`. Any other tool name is rejected.
- **Search priority**: full-text search ranks approved scripts first, approved skills second, and compact TypeScript-style upstream tool signatures third.
- **Sandbox isolation**: each `execute` call runs in a fresh JavaScript context with bounded loop iterations, recursion depth, stack size, log buffer size, result size, and wall-clock timeout. Only `mcp.*` (tools plus `$resources` and `$prompts`), `scripts.*`, `toolweir.{propose,search,describe,status,sleep,kv,workflow}`, `btoa`/`atob`, and captured `console.log` are exposed.
- **Quarantine boundary**: `staging/` is write-only during `execute`; neither `search` nor `scripts.*` nor hot-reload reads from `staging/`.
- **Fail-safe hot-reload**: filesystem changes to `config.toml`, `scripts/`, `skills/`, and approved project files refresh the search index, runtime limits, scrubber, and upstream MCP server connections live. Invalid edits or failed upstream reconnects log a warning and keep the last valid snapshot active.
- **Resilient startup & schema cache**: discovered upstream tool schemas are persisted in SQLite (`cached_tools`). Warm starts serve MCP `initialize` and `search` immediately from the cache while connecting non-lazy upstreams, and lazy ones with no cached schemas, in the background; optional failing servers start degraded instead of blocking healthy servers.

## Decisions

- **Strictly two MCP tools (`search`, `execute`)** (vs forwarding every upstream tool directly): keeps verbose JSON Schemas and large intermediate payloads out of the LLM context window.
- **Fresh JS context per `execute` call** (vs persistent shared runtime): prevents cross-run global state leaks and guarantees every run starts under clean sandbox limits.
- **Fail-closed promotion gate** (vs auto-saving repeated workflows): ensures agent-generated code never becomes executable in `scripts/` without explicit operator approval.
- **Bundled [SQLite](https://sqlite.org) FTS5** (vs external search daemon): keeps the runtime a single binary with zero external runtime dependencies.
- **Durable workflows on an own SQLite journal** (vs an external workflow engine such as [Restate](https://restate.dev)): run state, step journal, and the cross-process claim live in the `toolweir.db` file that already holds the search index. A compare-and-swap claim in SQL covers the separate `serve`, daemon, and CLI processes, so no second service or source of truth is needed. Replay rests on the rule that nondeterministic reads go through `ctx.run`; see [Durable Workflows](workflows.md).
- **Direct HTTP server on the shared HTTP stack** (vs adding a full web framework): serves a single `/mcp` endpoint with Bearer auth and loopback guard without extra framework dependencies.

## Caveats

- `[sandbox] timeout_ms` is enforced only where the JS context yields to the runtime, because [Boa](https://github.com/boa-dev/boa) 0.22 offers no interrupt handle, only a budgeted async evaluation of a script. The timeout ends:
  - the first synchronous segment of the code (everything before its first `await`), including nested JS function calls and `scripts.<name>()` calls (a script body is compiled as a JS function and runs in the caller's frame up to its own first `await`; a script that does not compile throws its `SyntaxError` when called and none of its code runs), which yields every few thousand VM instructions;
  - a promise job queue that keeps refilling itself, which yields between batches of jobs;
  - pending `mcp.*` and other host calls.

  It cannot end a single synchronous stretch that runs after the first `await` (inside a promise job) or inside a native callback such as an `Array.prototype.forEach` callback, a getter, or a generator step: Boa runs those to completion without yielding. Such a stretch is bounded only by `max_loop_iterations` (counted per call frame, so loops in nested function calls multiply) and `max_recursion_limit`; until it returns, `execute` does not return and a workflow lease can expire while the run is still live.

- Local Streamable HTTP/SSE serves `/mcp` over loopback by default; place a TLS-terminating reverse proxy in front of `toolweir` if exposing it beyond localhost.
- When `varlock` is not installed on `PATH` in `mode = "direct"`, `toolweir` falls back to process environment variables and still errors at startup if any `${VAR_NAME}` referenced in `config.toml` is missing.
