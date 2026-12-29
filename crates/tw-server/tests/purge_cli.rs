//! `toolweir purge`, and the purge of a serving `toolweir mcp`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::*;

#[test]
fn an_old_run_loses_its_payloads_and_then_its_events() {
    let home = Home::fake("");
    home.decide(&[("write_once", "allow")]);
    home.tw(&["call", "fake.write_once", WRITE_ARGS]);
    let run = home.only_run();
    let purge = |days| {
        home.age(days);
        let out = home.tw(&["purge"]);
        (stdout(&out), stderr(&out), out.status.code())
    };

    let fresh = purge(0);
    let month = purge(31);
    let shown = home.tw(&["runs", "show", &run]);
    let half_year = purge(150);
    let gone = home.tw(&["runs", "show", &run]);

    let said = |counts: &str| (format!("purged {counts}\n"), String::new(), Some(0));
    assert_eq!(
        (fresh, month, half_year),
        (
            said("shredded_runs=0 event_runs=0 ledger_rows=0"),
            said("shredded_runs=1 event_runs=0 ledger_rows=0"),
            said("shredded_runs=0 event_runs=1 ledger_rows=0"),
        )
    );
    assert_eq!(
        (field(&shown, "state"), stderr(&gone), gone.status.code()),
        (
            "completed".to_owned(),
            format!(
                "toolweir: retention deleted the events of run {run}; it cannot be shown, resumed, forked, or rolled back\n"
            ),
            Some(1)
        )
    );
}

#[test]
fn a_serving_mcp_purges_by_itself() {
    let home = Home::fake("");
    home.decide(&[("write_once", "allow")]);
    home.tw(&["call", "fake.write_once", WRITE_ARGS]);
    let run = home.only_run();
    home.age(181);

    let mcp = home.mcp(&[], &[]).initialize();
    wait_until("the run is gone", || {
        !home.tw(&["runs", "show", &run]).status.success()
    });

    assert_eq!(
        mcp.finish(),
        "toolweir: purged shredded_runs=1 event_runs=1 ledger_rows=0\n"
    );
}
