# Durable Workflows

`toolweir.workflow(runId, body)` journals each `ctx.*` step in `toolweir.db`, so a run can stop and continue later. Waiting on a sleep, a signal, or a process restart all resume through the same path: the body runs again from the top, and finished steps return their stored results.

Not exactly-once. Side effects outside `ctx.run` run again on every replay. A `ctx.run` interrupted mid-call stays pending and is not re-run; an operator settles it with `toolweir workflow resolve`.

Two rules cause most failures:

- Editing a script between suspend and resume can fail the run permanently when the step order changes. The run becomes `failed` and cannot be retried under the same `runId` until it is pruned (see [Limits](#limits)).
- Never call `ctx.*` inside a `ctx.run` fn; the runtime does not refuse it. Called before the fn's first `await`, the inner step succeeds live, but replay skips the outer fn, so the next replay fails the run with divergence. Called after an `await`, the outer step never settles: the `execute` fails with "JavaScript promise did not settle" (or times out while other work is pending), and the run stays suspended on the outer step until `toolweir workflow resolve`.

## API

- `toolweir.workflow(runId, body)`: `runId` is a string chosen by the script; `body` is `async (ctx) => ...`. Returns the body's value. Call it at most once per `execute`.
- `ctx.run(name, fn)`: runs `fn` live once and journals its result. Replay returns the stored value without calling `fn`.
- `ctx.sleep(name, ms)`: suspends until the wake time, then resolves to `undefined`. Nothing schedules the wake-up; a later `execute` or `toolweir workflow resume` must reach the step after the wake time.
- `ctx.waitForSignal(name)`: suspends until `toolweir workflow resolve <runId> <name>` settles the step, and returns the resolved value.
- Step names are unique per run across all three kinds. Reusing a name throws in the body.

## Names

`runId` and step names follow one rule. A name that breaks it is refused before anything is journaled, with an error that does not echo the name.

- No control characters, which includes tab, newline, and escape.
- At most 128 characters. The charset is otherwise unrestricted.
- No resolved secret value. `toolweir workflow resolve` refuses such a `run_id` or step as well.

The rule applies on every call, so a stored run whose names break it cannot resume; `list`, `inspect`, `resolve`, and `cancel` still work on it, apart from the secret rule in `resolve`. CLI output and workflow errors show control, format and invisible characters in stored names as escapes.

```js
// scripts/order.js: same shape as the v17 CLI test script
async function run(args) {
  return await toolweir.workflow(args.orderId, async (ctx) => {
    const charge = await ctx.run("charge", () => mcp.<server>.<tool>({ id: args.orderId }));
    await ctx.sleep("settle-delay", 60000);
    const approval = await ctx.waitForSignal("approve");
    return { charge, approval };
  });
}
```

Use `ctx.waitForSignal` for approvals that outlive one call. A `ctx.run` that already journaled its result does not call its `fn` again, so an approval gate inside a `ctx.run` prompts only on the live call.

## Run identity and the script hash

- A run stores the script text and its SHA-256. Claiming an existing `runId` with different text fails with "started by a different script; use a new runId".
- A completed `runId` with the same script returns the stored result without running the body. A different script fails the same way. Both hold until the run is pruned (see [Limits](#limits)).
- For `toolweir run <name>`, the stored text is only the wrapper `return await scripts.<name>(args);` with the arguments inlined. The hash covers the wrapper, not the script file. Editing `scripts/<name>.js` between suspend and resume does not change the hash. `toolweir workflow resume` reloads the current file, and step divergence is the only check that catches the edit.
- `toolweir run <name> --staged` inlines the staged draft text, so resume runs that stored text, not the file.
- For direct `execute` code, the hash covers the whole submitted code.

## Replay and step order

- Each `ctx.*` call takes the next sequence number when it is called, not when it settles. Issue order fixes the seq, so `Promise.all` and `Promise.race` replay identically.
- Results reach the body in seq order, not completion order.
- On each `execute`, the body re-runs from the top. Journaled steps return their stored results. The first new step runs live, or journals as pending when it cannot settle in this call.
- Divergence: the call at seq N has a different kind or name from the journal entry, or the body finishes before it reaches every journaled step. The run becomes `failed` with a message such as `diverged at step N`. The body cannot catch this; it ends the run.
- Non-determinism: wrap `Date.now()`, `Math.random()`, and any external read in `ctx.run`. The runtime does not patch these globals. A branch that skips the rule shows up as divergence only when it changes step order or names.
- Code outside `ctx.*` runs on every `execute`, including replays. An `mcp.*` call made directly in the body runs again on each resume.

## Suspension

- A step that cannot settle in this call halts the run: an unresolved signal, a sleep not yet due, or a `ctx.run` pending from an earlier call. The run waits for live `ctx.run` calls to finish and journal their results, then ends the body. User `catch` and `finally` do not run for a halt.
- A suspended `execute` returns `{"workflow": {"run_id", "status": "suspended", "waiting": {seq, kind, name, wake_at_ms}}}`. `waiting` is the lowest-seq pending step.
- A pending `ctx.run` is not re-run on resume. The run stays suspended on it until `toolweir workflow resolve <runId> <name>` settles it.
- A pending `ctx.sleep` whose wake time has passed resolves to `undefined` on the next call that reaches it.
- Each `execute` gets its own `[sandbox] timeout_ms` budget. Replayed steps are instant, so the budget covers new steps. A timeout while a `ctx.run` is in flight leaves that step pending, and the run stays suspended on it.
- A claim lease is `timeout_ms + 5000` ms. A second `execute` on the same `runId` while the lease is held fails with "executing in another call; retry after it returns". After expiry, a new call can reclaim the run; the older call's new journal writes then fail. The timeout cannot end a long synchronous stretch after the first `await` (see the timeout caveat in [Architecture](architecture.md)), so such a stretch can outlive the lease.

## Failure and cancellation

- A body that throws ends the run as `failed`. The error text is stored. `workflow resume` refuses it, and the same `runId` cannot be reused until the run is pruned (see [Limits](#limits)).
- A `ctx.run` that throws journals `failed`. The live call and every replay throw a plain `Error` with the stored message; the error class is not kept. The body may catch it.
- A `ctx.run` result with no JSON form (a BigInt, a cyclic object) journals `failed` with "workflow step result is not JSON: <reason>", and the live call throws that `Error` as replay does. A body result with no JSON form fails the run with "workflow result is not JSON: <reason>".
- `toolweir workflow cancel` on a running or suspended run sets it to `cancelled`. An `execute` already in progress does not stop immediately. Its next new journal write (a new step) throws a JS error with "is cancelled" in the body. A body that catches that error and returns a value still returns it to the caller, but the stored status stays `cancelled`.
- A `ctx.run` in flight when cancelled still runs to completion, and its result is written to the journal.
- Cancelling a completed or failed run is refused. Cancelling a cancelled run is a no-op.

## Secrets

- Step results, step errors, and the body's result are scrubbed before they are journaled, and live results are scrubbed too. Live and replayed values match, and a secret shows as `[REDACTED]` in both.
- A script whose text contains a resolved secret value is refused at start: "reference secrets through server config".
- `toolweir workflow inspect` prints stored scripts and values, all scrubbed.

## CLI

- `toolweir workflow list`: one tab-separated line per run: `run_id`, status, waiting `kind:name` or `-`, and `updated_at_ms`, newest first.
- `toolweir workflow inspect <run_id>`: the run and its journal as JSON.
- `toolweir workflow resolve <run_id> <step> [--value <json> | --error <message>]`: settles a pending step by name without running the script. Defaults to `null`. Writes only; it never resumes.
- `toolweir workflow resume <run_id>`: runs the stored script again, with upstream servers connected from the current config. Refused for completed, failed, and cancelled runs.
- `toolweir workflow cancel <run_id>`: cancels a running or suspended run.

## Limits

- Retention: completed, failed, and cancelled runs last updated more than 30 days ago are deleted with their journals when `toolweir.db` is opened. Running and suspended runs are kept at any age. Pruning a finished run frees its `runId`: reusing it starts a new run, and every side effect runs again. Do not rely on a `runId` for deduplication beyond 30 days.
- One `toolweir.workflow` call per `execute`. A second call fails.
- `toolweir.workflow` throws "disabled in dry-run mode" under dry-run (`toolweir run --dry-run`), so dry-run stubs are never journaled as step results.
- No wake-up scheduler. A suspended run advances only when something runs `execute` or `toolweir workflow resume`.
