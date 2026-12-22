# Workflow Promotion & Staging

`toolweir` tracks structural call sequences in local telemetry. When a workflow succeeds across repeated runs or chains multiple upstream calls, `execute` returns a lightweight `promotion_hint` letting the agent know it can offer to save the workflow.

## Approval Gate

Inside `execute`, the agent proposes a reusable asset by calling:

```js
await toolweir.propose({
  kind: "script", // "script" | "skill" | "both"
  name: "sync_invoices",
  description: "Summarize unpaid invoices",
  requires_mcp: ["stripe"],
  inputs: { since: { type: "string", required: true } },
  code: "async function run(args) { /* ... */ }",
});
```

`toolweir.propose(...)` never writes directly to `scripts/` or `skills/`. Input names must match `^[A-Za-z_][A-Za-z0-9_]{0,63}$` and input types must be one of `string`, `number`, `integer`, `int`, `boolean`, `bool`, `array`, `object` or `any` (any letter case). The approval prompt carries each input and the full code and instructions, with control, format and invisible (default-ignorable) characters escaped. It triggers an MCP `elicitation/create` prompt in the client, falling back to a macOS confirmation dialog or interactive TTY prompt when the client does not advertise elicitation, and failing closed to staging when non-interactive. A proposal too long for the macOS dialog skips it, so without a TTY it stays in staging for `toolweir review`:

- **Approved**: writes atomically to `scripts/` and/or `skills/` and re-indexes search immediately so the asset is callable on the very next turn. If any step fails, the previously active files are restored.
- **Declined or Deferred**: writes a draft to `staging/<name>.json`. `execute` never loads from `staging/`.

## Manual Review

Inspect, promote, or discard quarantined drafts from the CLI:

```bash
toolweir review
toolweir review sync_invoices
toolweir review sync_invoices --approve
toolweir review sync_invoices --discard
```

## Asset Formats

- **Script (`kind: "script"`)**: `<name>.toml` (typed `inputs` schema and `requires_mcp` dependency list) paired with `<name>.js`, callable via `await scripts.<name>(args)`.
- **Skill (`kind: "skill"`)**: `<name>.md` with a `---` delimited frontmatter block of one `key: value` line each, not full YAML (`name`, `description` as a double-quoted escaped string, optional `requires_mcp` as an inline list), and a markdown playbook body.
- **Both (`kind: "both"`)**: deterministic script files paired with a markdown skill explaining when and how to invoke `scripts.<name>(args)`.

## Versioning & Rollback

Overwriting an existing active script or skill via promotion or `toolweir import` automatically snapshots the previous files under `versions/<kind>/<name>/vNNNN/` in the data directory: `~/Library/Application Support/toolweir` on macOS, `$XDG_DATA_HOME/toolweir` (default `~/.local/share/toolweir`) on Linux.

```bash
toolweir rollback sync_invoices --list
toolweir diff sync_invoices
toolweir rollback sync_invoices
```

Rolling back snapshots the current active version first so every rollback is reversible, and refreshes the FTS5 index immediately.
