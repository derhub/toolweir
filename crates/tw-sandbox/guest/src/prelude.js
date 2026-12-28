// Evaluates to a function that installs the script's globals over the native helpers
// and returns { start, settle }. The script can redefine any global it sees, so
// everything used after start is captured here first.
(function (submit, log, finish, random, randomByte) {
  "use strict";
  const { stringify, parse } = JSON;
  const { freeze, create, defineProperty } = Object;
  const AsyncFunction = (async () => {}).constructor;
  const Bytes = Uint8Array;
  const isView = ArrayBuffer.isView;
  const pending = create(null);

  const describe = (error) => {
    try {
      if (!(error instanceof Error)) return "uncaught " + (stringify(error) ?? String(error));
      return `${error.name}: ${error.message}\n${error.stack ?? ""}`.trim();
    } catch {
      return "uncaught value that cannot be shown";
    }
  };

  // `read` turns what the host settles the request with into what the script gets.
  const effect = (request, read = (ok) => ok) =>
    new Promise((resolve, reject) => {
      const op = submit(stringify(request));
      if (op === -2) throw new RangeError("a number beyond 9007199254740991 may already be rounded; pass it as a string. Nothing was sent");
      if (op < 0) throw new TypeError(`invalid tw.${request.op} request: check the names, step label and arguments`);
      pending[op] = { resolve: (ok) => resolve(read(ok)), reject };
    });

  const define = (target, name, value) =>
    defineProperty(target, name, { value, writable: false, enumerable: true, configurable: false });

  define(globalThis, "tw", freeze({
    call: (tool, args = {}, opts = {}) => effect({ op: "call", tool, args, step: opts.step }),
    read: (server, uri) => effect({ op: "read", server, uri }),
    prompt: (server, name, args = {}) => effect({ op: "prompt", server, name, args }),
    fs: freeze({
      read: (root, path) => effect({ op: "fs.read", root, path }),
      write: (root, path, contents, opts = {}) => effect({ op: "fs.write", root, path, contents, step: opts.step }),
    }),
    sleep: (ms) => effect({ op: "sleep", ms }, () => undefined),
    signal: (name, opts = {}) => effect({ op: "signal", name, timeoutMs: opts.timeoutMs }, (received) => received[0]),
    run: (script, input = {}) => effect({ op: "run", script, input }),
    // No prototype, so string conversion throws; the vault value never enters the guest.
    secret: (name) => freeze(Object.assign(create(null), { $secret: `${name}` })),
  }));

  const show = (value) => (typeof value === "string" ? value : stringify(value) ?? String(value));
  const print = (...values) => log(values.map(show).join(" "));
  define(globalThis, "console", freeze({ log: print, info: print, debug: print, warn: print, error: print }));

  Math.random = random;
  define(globalThis, "crypto", freeze({
    getRandomValues(array) {
      if (!isView(array)) throw new TypeError("getRandomValues needs a typed array");
      if (array.byteLength > 65536) throw new RangeError("getRandomValues fills at most 65536 bytes");
      const bytes = new Bytes(array.buffer, array.byteOffset, array.byteLength);
      for (let i = 0; i < bytes.length; i++) bytes[i] = randomByte();
      return array;
    },
  }));

  // Their timing depends on garbage collection or the host clock, which replay cannot repeat.
  for (const name of ["WeakRef", "FinalizationRegistry", "setTimeout", "setInterval", "fetch"]) {
    delete globalThis[name];
  }

  return {
    async start(source) {
      try {
        finish(true, stringify(await new AsyncFunction(`"use strict"; ${source}\n`)()) ?? "null");
      } catch (error) {
        finish(false, describe(error));
      }
    },
    settle(op, json) {
      const { resolve, reject } = pending[op];
      delete pending[op];
      const outcome = parse(json);
      if (!outcome.error) return resolve(outcome.ok);
      const { name, message, result } = outcome.error;
      const error = new Error(message);
      error.name = name;
      if (result !== undefined) error.result = result;
      reject(error);
    },
  };
})
