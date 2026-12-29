# toolweir

A local gateway between an agent and its [MCP](https://modelcontextprotocol.io) servers. It
replaces their tool lists with two tools and keeps a log of every call, so a write is not sent
twice by accident, can wait for approval, and can be undone.

- `search` finds upstream tools, reviewed scripts and skills, with short call signatures.
- `execute` runs JavaScript in a sandbox. The script calls tools with `tw.call`, and only what
  it returns reaches the agent.

A tool nobody has reviewed counts as a write that needs approval. Approval happens in a
terminal. The agent has no tool to approve a call, settle one, review a script or change policy.

## Status

- Built from source only. There is no release and no published package.
- Tested on macOS only. On Linux, secrets go through the Secret Service; that is untested. Other
  platforms are not supported.

## Quick start

### 1. Build

Building needs a Rust toolchain with edition 2024, the `wasm32-unknown-unknown` target, and
LLVM's `clang` and `llvm-ar` (for example from `brew install llvm`). The first build needs the
network. [crates/tw-sandbox/README.md](crates/tw-sandbox/README.md) lists where the tools are
looked up.

```bash
rustup target add wasm32-unknown-unknown
cargo install --locked --path crates/tw-server
```

### 2. Add a server

Import the servers of another MCP client. The first command only shows what would be written:

```bash
toolweir import-mcp path/to/mcp.json
toolweir import-mcp path/to/mcp.json --apply
```

Read the preview for credentials it missed; see
[Import](docs/configuration.md#import-from-another-client). Or write `servers.toml` by hand, in
`~/Library/Application Support/toolweir/tw/` on macOS and `~/.config/toolweir/tw/` on Linux:

```toml
[servers.tracker]
transport = "stdio"
command = "tracker-mcp"
env = { TRACKER_TOKEN = "${secret:tracker_token}" }
```

```bash
toolweir secret set tracker_token   # reads the value from the terminal or stdin
toolweir doctor                     # starts each server, calls no tool
```

`tracker` and its tools stand for a real server in all examples.

### 3. Connect the agent

```json
{
  "mcpServers": {
    "toolweir": { "command": "toolweir", "args": ["mcp"] }
  }
}
```

The agent can now run a script such as:

```js
const open = await tw.call("tracker.list_issues");
const count = open.structuredContent.issues.length;
const made = await tw.call(
  "tracker.create_issue",
  { title: "Weekly report", body: `${count} open` },
  { step: "report" },
);
return { id: made.structuredContent.id };
```

### 4. Approve

With no policy yet, the script stops at its first call. The agent gets
`"status": "awaiting_approval"` with the run and call ids. Decide in a terminal:

```bash
toolweir runs list
toolweir approve <run> <call>   # shows the tool and arguments, asks, then goes on
toolweir deny <run> <call>      # the script gets a ToolDenied error
```

The prompt prints the tool's schema hash. Put it in `policy.toml` to stop being asked; see
[Policy](docs/configuration.md#policy).

## When a call's outcome is unknown

If the connection is lost after a write was sent, the server may or may not have applied it.
`toolweir` does not guess. The run waits with status `needs_resolution`, and a command exits
with 3. Check the server, then settle the call:

```bash
toolweir resolve <run> <call> done --result '{"structuredContent":{"id":"T-9"}}'
toolweir resolve <run> <call> not-done
```

`not-done` sends a script's write again at once, without asking again if it was approved before.

## Limits to know first

- A stored login cannot be removed and a run cannot be cancelled; there are no commands for it.
- Rollback needs a compensator per tool, and payloads are deleted 30 days after a run ended.
  From then on rollback sends nothing by itself.
- Integers beyond 9007199254740991 reach scripts as strings and must be sent as strings.
- Arguments that hold `[REDACTED]` are refused in every write.
- A public MCP server whose authorization server has a private address is not supported.

[Known limits](docs/architecture.md#known-limits) has the details and the reasons.

## Documentation

- [Configuration](docs/configuration.md): files, servers, policy, secrets, logins, import,
  commands
- [Scripts and runs](docs/workflows.md): script API, approval, unknown outcomes, waits, forks,
  rollback, reviewed scripts
- [Architecture](docs/architecture.md): invariants, decisions, known limits

## License

MIT
