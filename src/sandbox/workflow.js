// Evaluated once per context. Takes the native workflow hooks and returns the
// `toolweir.workflow` function; the hooks stay reachable only through it.
(function (hooks) {
  "use strict";

  const never = () => new Promise(() => {});
  const message = (error) => (error instanceof Error ? error.message : String(error));

  return function workflow(runId, body) {
    const start = hooks.start(String(runId));
    if (start.finished) {
      return Promise.resolve(start.value);
    }

    // One chain releases step results strictly in seq order, so settlement
    // order is fixed by issue order live and on replay.
    let tail = Promise.resolve();
    const release = (outcome) => {
      const settled = outcome.then(
        (value) => ({ ok: true, value }),
        (error) => ({ ok: false, error }),
      );
      tail = tail.then(() => settled);
      return tail.then((result) => {
        if (result.ok) return result.value;
        throw result.error;
      });
    };

    // A halted step never settles; the host ends the run without running any
    // user catch or finally.
    const resultOf = (step) => {
      if (step.action === "halt") {
        tail = never();
        return tail;
      }
      if (step.action === "error") return release(Promise.reject(new Error(step.error)));
      return release(Promise.resolve(step.value));
    };

    const ctx = Object.freeze({
      run(name, fn) {
        const step = hooks.step("run", String(name));
        if (step.action !== "live") return resultOf(step);
        let outcome;
        try {
          outcome = Promise.resolve(fn());
        } catch (error) {
          outcome = Promise.reject(error);
        }
        return release(
          outcome.then(
            (value) => hooks.settle(step.seq, true, value),
            (error) => {
              throw new Error(hooks.settle(step.seq, false, message(error)));
            },
          ),
        );
      },
      sleep(name, ms) {
        return resultOf(hooks.step("sleep", String(name), Number(ms))).then(() => undefined);
      },
      waitForSignal(name) {
        return resultOf(hooks.step("signal", String(name)));
      },
    });

    let outcome;
    try {
      outcome = Promise.resolve(body(ctx));
    } catch (error) {
      outcome = Promise.reject(error);
    }
    return outcome.then(
      (value) => {
        const end = hooks.finish(true, value);
        return end.release ? end.value : never();
      },
      (error) => {
        const end = hooks.finish(false, message(error));
        if (end.release) throw error;
        return never();
      },
    );
  };
});
