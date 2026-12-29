# tw-sandbox

Runs `execute` scripts. A script lives in QuickJS-NG compiled to core wasm, inside
wasmtime, with no WASI and no I/O. It submits effects and the host settles them in the
order their outcomes were committed, so replaying a run's log reproduces the script.

## Building

`build.rs` compiles `guest/` (its own cargo workspace, with its own lockfile) to
`wasm32-unknown-unknown` and embeds the result. It needs:

- `rustup target add wasm32-unknown-unknown`
- LLVM's `clang` with the wasm32 target, and `llvm-ar`. Apple's `ar` writes an empty
  library for wasm objects.

The tools are looked up in this order:

1. `CC_wasm32_unknown_unknown` and `AR_wasm32_unknown_unknown`
2. `WASI_SDK_PATH/bin` ([wasi-sdk](https://github.com/WebAssembly/wasi-sdk); only its
   compiler is used)
3. `llvm-ar` on `PATH`, then in Homebrew's `llvm`; a `clang` beside it is preferred

The first build fetches the guest's crates; later ones work offline. The module carries no
machine path, but its bytes depend on the C compiler, and with them its hash.

## Modules and resume

Each run records the hash of its guest module and the store keeps the bytes. A resumed run
uses its recorded module, so upgrading `toolweir` does not change a suspended run. A script that
does not repeat its recorded calls ends as `Diverged` and nothing is sent.

## Forks and dry runs

A fork is a new run with its parent's lineage and seed. It runs on the current module, since
it matches calls by step and arguments, not by position, so its script may be edited. A
matched call gets the parent's result and sends nothing, unless the user chose to rerun it.
A write that looks like an edit of an unmatched parent write waits for approval, also when
policy allows it. Forking an unfinished run ends that run. A fork of a fork also matches the
writes its parent was to take over and did not reach. One of them that was to be rerun waits
for approval, because that choice was made for the parent.

What a fork takes over is delivered in the order the parent recorded. What it waits for or
reads again may turn out otherwise than in the parent, and lead the same script to another
write. A fork of an unedited script, one equal to that of any run above it, therefore asks
before every write that no run above it sent, whatever policy allows. This also holds for the
writes that come after the point where the parent stopped, so going on with a half-done run by
a fork means to approve each write that is left. A new write of an edited script is up to
policy alone. A write that a sibling fork already sent is refused without asking.

Once any script run has asked about a call, every later call it makes to the same target with
the same arguments waits for approval as well or is refused, whatever the user answered and
also after a resume. Neither a policy that allows it nor a choice to rerun it sends it. A
result kept from the parent is still reused, because that sends nothing.

A dry run sends reads and no write. A write gets the policy's `dry_run` result for its tool
as `structuredContent`, or an empty result. It reserves nothing, so it does not notice that
two writes of one script share a label, and it cannot be forked.

## What a script can rely on

- `Date.now()` is the time of the latest delivery and does not move while the script
  computes. `Math.random()` and `crypto` draw from the seed of the run.
- Calls start in issue order, at most 16 at a time. When the script returns, calls it did
  not await still run to their end. When it throws, calls not started yet are dropped.
- When a call waits for approval or has an unknown outcome, calls in flight finish and the
  run suspends.
- `ToolError`, `ToolDenied`, `DuplicateBlocked` and `NotSent` are the names of the errors
  a call rejects with.
- JavaScript holds no integer beyond 9007199254740991 exactly. In whatever `toolweir` gives a script
  (results, also reused ones and those of errors, results of `tw.run`, `input`, signal
  payloads) such an integer is the string of its digits, the same on replay and in a fork.
- A number beyond that range may already be rounded, so a request that holds one throws a
  `RangeError` and sends nothing, and a script that returns one fails. Both want a string. The
  host checks the JSON it receives, so it does not matter how the script held the number.
- `JSON` and `BigInt` are those of any JavaScript: a `BigInt` has no JSON form.

What `toolweir` cannot see:

- A script that parses a text itself, such as the text content of a result, gets rounded
  numbers from `JSON.parse`. Sent as numbers they are refused, but once the script turns one
  into a string, `toolweir` cannot tell that its digits are wrong.
- An integer of more than 64 bits in a result from a server is already rounded when `toolweir` reads
  it. It arrives as a number, and its text is not to be used as an id.

## Limits

| Limit | Value | Effect |
| --- | --- | --- |
| Script heap | 64 MiB | the run fails, even if the script catches the error |
| Linear memory | 256 MiB | the run fails |
| JavaScript stack | 256 KiB | catchable `RangeError` |
| Fuel, live stretches only | 10^10 per run and process | the run fails |
| Time between two host calls | 10 s | the run fails; a replay can be resumed again |
| Calls | 5,000 per run | the run fails |
| Requests, logs and result | 8 MiB per stretch | the run fails |
