# Scripts and runs

`execute` runs the body of an async JavaScript function. Every script is a run: its calls are
logged, and it can stop, wait and go on later, also after a crash.

`execute` takes one of:

- `code`: the script text
- `script` and optional `input`: a [reviewed script](#reviewed-scripts-and-skills)
- `run`: the id of an earlier run, to read its state, or to continue it if it can go on

`dryRun: true` with `code` or `script` sends reads and no write. A write gets the `dry_run`
result from policy, or an empty result without `structuredContent`.

The answer of a dry run tells what a live run would do:

- Each of its `writes` has its `args`, with known secrets and server credentials redacted, and
  `undo`: `declared` when policy or the review of the script names a `compensate` for the tool
  that rollback may call, `restores_file` for a file, `none_known` otherwise.
  Arguments over 4 KiB of JSON are cut to `argsCut`, and `argsBytes` is their size.
  `toolweir runs show <run>` prints them whole.
- `reads` lists what was sent, with the number of `calls` and the `basis` for calling it a read:
  `policy`, `protocol` for resources and prompts, or `server_says_not_checked`.

A tool without a policy entry is a write. If its server says that it only reads, a dry run asks once
whether to believe that, with [`toolweir approve` or `toolweir deny`](#approval). The question shows
the arguments of the waiting call, with secrets redacted. After a yes every call of the tool in this
run is sent as a read, also with other arguments. After a no they are all held back as writes. A live
run never takes the server's word.

The answer holds `run`, `status`, `result` or `error`, what the run is `waitingFor`, and its
`writes`. The run goes on if the client stops waiting; ask again with `run`.

| Status | What it needs |
| --- | --- |
| `running` | Nothing; read it again later |
| `awaiting_approval` | `toolweir approve` or `toolweir deny` |
| `needs_resolution` | `toolweir resolve` |
| `awaiting_signal` | `toolweir signal`, or its timeout |
| `sleeping` | Time |
| `needs_auth` | `toolweir oauth login`, then `execute` with `run`, or `toolweir resume` |
| `interrupted` | `toolweir resume` |
| `completed`, `failed`, `diverged` | Over |

## Script API

| Call | Effect |
| --- | --- |
| `tw.call("server.tool", args, { step })` | Call a tool |
| `tw.read(server, uri)` | Read a resource |
| `tw.prompt(server, name, args)` | Get a prompt |
| `tw.fs.read(root, path)` | Read a text file |
| `tw.fs.write(root, path, text, { step })` | Write a text file |
| `tw.sleep(ms)` | Wait |
| `tw.signal(name, { timeoutMs })` | Wait for a signal; `undefined` after the timeout |
| `tw.run(name, input)` | Run a reviewed script |
| `tw.secret(name)` | Refer to a secret, as an argument value only |

`tw.call` returns the MCP result, so data is usually in `.structuredContent` or `.content`.

`step` labels a write. Give one to each write that a fork may need to name. In one run, a label
stands for one write.

There is no `fetch`, `setTimeout` or `WeakRef`. `Math.random` is seeded, and `Date.now` is the
time of the last delivered result, so a resumed run sees the same values.

| Error | Meaning |
| --- | --- |
| `ToolError` | The tool reported an error; see `.result` |
| `ToolDenied` | Policy or a person refused; nothing was sent |
| `NotSent` | The call did not reach the server |
| `DuplicateBlocked` | This write was already sent |
| `ScriptError` | A script run with `tw.run` failed |

Files are UTF-8 text up to 1 MiB, below a root named in policy. Missing directories are not
created. Files of `toolweir` itself, binary files, and files that hold a known secret are
refused.

Integers beyond 9007199254740991 arrive as strings and must be sent as strings. A number beyond
it throws `RangeError`, and nothing is sent.

Limits of a run: 5,000 calls and waits, 16 calls in flight, 8 scripts at once, 64 MiB of heap
per script, 10 seconds of computing between two calls. One wait is at most 366 days. One server
process runs 8 scripts for its clients at a time.

## Approval

```bash
toolweir approve <run> <call>
toolweir deny <run> <call>
```

`approve` shows the tool, its class, schema hash and arguments, and whether the same write was
sent before. Yes sends the call and resumes the script. No leaves it waiting. `deny` resumes the
script with a `ToolDenied` error, which it may catch. For a read of a [dry run](#scripts-and-runs)
that only the server calls one, it holds the call back as a write instead.

Only what is typed after the question answers it: on macOS and Linux, input typed or pasted before it
is discarded. Without a terminal the answer is no. `approve --yes`, `call --approve` and `rollback --approve`
answer yes instead. They do not lift a `deny` in policy.

## Unknown outcomes

A write is unknown when it was sent and no answer came: a crash, a timeout, a lost connection, or
an HTTP error. It is not repeated and the script does not go on. Check the server, then:

```bash
toolweir resolve <run> <call> done --result '{"structuredContent":{"id":"T-9"}}'
toolweir resolve <run> <call> not-done
```

Both resume the script. After `done` it goes on with `--result` as what `tw.call` returned; give
it if the script or a later rollback uses the result. After `not-done` the write is **sent
again at once, without a new approval** if it was approved before. Answer `not-done` only when
the server shows that the write is missing. For a `toolweir call` run nothing is sent again.

If policy gives the tool an `upstream_key` or a `probe`, `toolweir runs`, `resume`, `resolve` and
the start of `toolweir mcp` try to [settle it](configuration.md#settling-unknown-writes) first.

## Waits

```js
const ship = await tw.signal("ship", { timeoutMs: 86400000 });
if (ship === undefined) return "timed out";
await tw.sleep(60000);
return ship.version;
```

```bash
toolweir signal <run> ship '{"version":"1.2.0"}'
```

A signal may be sent before the script waits for it. `--id` makes sending it again harmless. A
running `toolweir mcp` or daemon wakes the run; without one, use `toolweir resume <run>`.

## Forks

A fork runs a script again and reuses what the parent did up to and including a step:

```bash
toolweir fork <run> --at one --keep two --rerun three --dry-run
toolweir fork <run> --at one --keep two --rerun three
```

- A step is a label, or a call id from `runs show`.
- Each write the parent sent after `--at` needs `--keep` (reuse its result) or `--rerun` (send it
  again). `--all keep` or `--all rerun` covers the ones not named. There is no default.
- `--script <file>` runs an edited script.
- `--dry-run` shows what would happen and sends no write.

**Forks ask before new writes.** If the script is unedited, every write that no run above the
fork sent waits for approval, whatever policy allows. That includes the writes after the point
where the parent stopped. In an edited script, new writes follow policy, and a write that looks
like an edit of a parent's write waits for approval.

Forking an unfinished run ends it. A run with an unknown write cannot be forked until it is
resolved. Signals the parent did not use must be sent again. Dry runs and `toolweir call` runs
cannot be forked.

## Rollback

```bash
toolweir rollback <run>
```

Rollback undoes a run's writes, the last completed first, each with the `compensate` call of its
tool. File writes need none; the earlier contents are put back, unless the file changed since.
Each undo follows the policy of the call it makes and may ask.

Before anything is sent, every write needs a compensator or a decision. Rollback stops at the
first undo that fails or is declined. Say how to go on with that call:

| Option | Meaning |
| --- | --- |
| `--retry <call>` | Try the undo again |
| `--skip <call>` | Leave the write as it is |
| `--compensated <call>` | It was undone by hand |

Rollback refuses a run with an unknown write until it is resolved, and ends an unfinished run. It
leaves writes that were reused from a parent, and names the run to roll back for those. A
rollback cannot itself be rolled back.

## Retention

Times count from the end of the last related run (forks, parents, rollbacks):

| Deleted | After |
| --- | --- |
| Payloads: arguments, results, scripts | 30 days |
| Events | 180 days |
| What blocks a repeated write | 365 days |

**After 30 days rollback cannot undo by itself.** It names each write, sends nothing, and needs
`--skip` or `--compensated` for each. The run cannot be forked.

Unfinished runs and runs with an unknown write are kept whole. A running `toolweir mcp` deletes
once a day; otherwise run `toolweir purge`.

## Reviewed scripts and skills

A reviewed script can be run by name, with `tw.run("weekly_report", input)` or `execute`. Its
granted calls are sent without asking, except [writes that cannot be
undone](#when-a-granted-write-asks). A manifest describes it:

```toml
name = "weekly_report"
description = "Opens the weekly report issue."
file = "weekly.js"

[[grant]]
tool = "tracker.create_issue"
compensate = { tool = "close_issue", args = { id = "$result/id" } }
```

```bash
toolweir validate weekly.toml
toolweir scripts review weekly.toml
toolweir scripts list
toolweir scripts withdraw weekly_report
```

- `review` shows the text and grants and asks. It needs a terminal; no option replaces the
  answer. Each grant line says what undoes the call (`undo`) and when it asks (`ask`) under the
  current policy. `scripts show <name>` prints the same later, with secrets redacted.
- A review is refused if its text, description or a grant line would not be shown in full, because
  what is recorded is the unredacted text. `toolweir` redacts secrets, every header and query value of
  4 or more characters in `servers.toml` (except `true` and `false` in a query), and text escaped too
  deeply to check. So with `?mode=full` no script with the word `full` can be reviewed. Reword the
  script, or change the value.
- The review covers exactly this text and these tool schemas. `toolweir` keeps the reviewed text,
  so editing the file changes nothing until the next review. If the schema of a granted tool
  changes, review again.
- Any agent may run it, with any input. Grant a write only if every input is acceptable.
- A `deny` in policy still holds, and secrets still need the tool's `secrets` entry.
- `runs = ["other_script"]` names the reviewed scripts it may run. If one of them is reviewed
  again, this one needs a new review.
- A grant takes a `compensate`, written as in `policy.toml`. Its server must list that tool.

### Keeping what a run did

Tell the agent "keep this" after a run that did what you want. It answers with one command:

```bash
toolweir scripts keep <run> --name daily_sync \
  --undo 'tracker.create_issue={ tool = "close_issue", args = { id = "$result/id" } }' \
  --once 'tracker.log_time'
```

It asks for the description that agents find the script by. Type it there as one line, or pass `--description`.
A paste of several lines is refused.

Then `keep` shows the same review as `scripts review` and needs the same answer on a terminal. The text
and the granted tools are those in the log of the run, not what the agent says they are.

- The run must be live and completed, of `code`, and not older than 30 days. Dry runs, forks and runs
  that called `tw.run` are refused. So is a run of a tool whose schema changed since.
- `--undo` is the `compensate` of a manifest, and `--once` its `ask = "once"`. Both repeat.
- Agents are told not to give the command for a tool name with a character outside `A-Za-z0-9_.-`,
  which a shell could act on. Write a manifest and use `scripts review` for such a tool.
- Keeping another run under the same name replaces the review. The earlier one is not kept.
- If only the server says that a tool reads, `toolweir` takes it for a write and it asks every time.
  The review prints the `policy.toml` entry that makes it a read.
- `input` exists only when a script runs by name. A script to be kept reads it like this:
  `const { day = "2027-01-31" } = typeof input === "undefined" ? {} : input;`

A skill is reviewed text for the agent, at most 64 KiB. Set `kind = "skill"` and point `file` at
it. The agent finds it with `search` and reads it with the query `skill:<name>`.

### When a granted write asks

A granted write asks every time, unless it can be undone: the grant or its policy entry has a
`compensate`. If both name one, only that of policy counts. One that rollback would refuse, because
policy denies that tool or calls it a read, does not count.

This also holds for scripts reviewed before. To change it, set `ask` in the grant, or in the tool's
[policy entry](configuration.md#policy), which wins:

- `ask = "once"`: the review was the only question.
- `ask = "every_time"`: it asks even if it can be undone.

A write that another run sent in the last 7 days asks as well, whatever `ask` says. So do:

- a tool the review does not grant, such as one on a branch that the kept run did not take
- a file write, unless its root has `write = "allow"` in policy
