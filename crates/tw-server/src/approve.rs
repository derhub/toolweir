//! Terminal approval for `toolweir call`, `toolweir rollback`, `toolweir approve`, and
//! `toolweir scripts review`. TTY only: without a terminal on stdin the call is declined, so nothing is approved by
//! piping an answer in.

use std::collections::BTreeSet;
use std::io::{self, IsTerminal, Write};

use serde_json::{Map, Value};
use tw_gateway::{ApprovalRequest, Approver, Gateway, GatewayError};
use tw_model::{Class, SchemaHash, Target, WallMs};

use crate::cli::{escape_control, escape_keeping_layout};
use crate::terminal;

pub(crate) struct TerminalApprover {
    /// `--approve` of `toolweir call` or `toolweir rollback`: the user approved on the command line.
    pub(crate) preapproved: bool,
}

impl Approver for TerminalApprover {
    fn approve(&self, request: &ApprovalRequest<'_>) -> bool {
        let message = tool_call_message(request);
        if self.preapproved {
            eprintln!("{message}\nApproved by --approve.");
            return true;
        }
        prompt_tty(&message, "--approve", request)
    }
}

/// Shows the call a script waits for and asks for it, unless `yes` already answers.
pub(crate) fn confirm(
    gateway: &Gateway,
    request: &ApprovalRequest<'_>,
    yes: bool,
) -> Result<bool, GatewayError> {
    let message = if request.claimed_read {
        let args = gateway.redacted(&pretty(request.args))?;
        claimed_read_message(request.target, &args)
    } else {
        tool_call_message(request)
    };
    if yes {
        eprintln!("{message}\nApproved by --yes.");
        return Ok(true);
    }
    Ok(prompt_tty(&message, "--yes", request))
}

fn pretty(args: &Map<String, Value>) -> String {
    // `{:#}` on a `Value` is its pretty JSON and cannot fail.
    format!("{:#}", Value::Object(args.clone()))
}

/// Asks whether to believe the server that `target` only reads. `args` are those of the waiting
/// call, already redacted.
fn claimed_read_message(target: &Target, args: &str) -> String {
    format!(
        "Send {} as a read in this test?\nThe server says it only reads. toolweir did not check that: if it is wrong, this test changes real data.\nYes covers every call of this tool in this run, and nothing else. Later calls may send different values than this one.\nArgs:\n{}",
        escape_control(&target.to_string()),
        escape_keeping_layout(args)
    )
}

/// Text every approval prompt shows. The tool name and arguments come from the user and
/// the upstream, so hidden characters are escaped and the name cannot add lines.
pub(crate) fn tool_call_message(request: &ApprovalRequest<'_>) -> String {
    let args = pretty(request.args);
    let class = match request.class {
        Class::Read => "read",
        Class::Write => "write",
    };
    let is_file = matches!(request.target, Target::Fs { .. });
    let kind = if is_file { "" } else { "upstream call " };
    let schema = if is_file {
        String::new()
    } else if request.schema == SchemaHash::UNLISTED {
        "\nSchema: unlisted (the server could not be listed)".to_owned()
    } else {
        format!("\nSchema: {}", request.schema)
    };
    let directory = request.directory.map_or_else(String::new, |directory| {
        let directory = escape_control(&directory.display().to_string());
        format!("\nDirectory: {directory}")
    });
    let repeats = request.repeats.map_or_else(String::new, |earlier| {
        format!(
            "\nAlready sent: run {} call {} at {}, with the same arguments. Approving sends it again.",
            earlier.run,
            earlier.call,
            utc_minute(earlier.at)
        )
    });
    let carried_over = if request.carried_over {
        "\nCarried over: sending this write again was chosen when a run was forked. That choice alone does not send it."
    } else {
        ""
    };
    let not_in_parent = if request.not_in_parent {
        "\nNot sent before: the run this one was forked from did not send this write. The same script came to it now: it goes on where that run stopped, or something it read or waited for turned out otherwise."
    } else {
        ""
    };
    let changed = request.changed.map_or_else(String::new, |earlier| {
        format!(
            "\nLooks like an edit of run {} call {}, sent at {}. Approving sends this one as well.\n{}",
            earlier.sent.run,
            earlier.sent.call,
            utc_minute(earlier.sent.at),
            escape_keeping_layout(&args_diff(earlier.args, request.args))
        )
    });
    format!(
        "Approve toolweir {kind}{}?{carried_over}{not_in_parent}{repeats}{changed}{directory}\nClass: {class}{schema}\nArgs:\n{}",
        escape_control(&request.target.to_string()),
        escape_keeping_layout(&args)
    )
}

/// One `-` and one `+` line per argument that differs, each on a line of its own: compact
/// JSON holds no raw newline, so a value cannot fake another line.
fn args_diff(old: &Map<String, Value>, new: &Map<String, Value>) -> String {
    let names: BTreeSet<&String> = old.keys().chain(new.keys()).collect();
    let line = |sign: char, name: &String, args: &Map<String, Value>| {
        let value = args.get(name)?;
        Some(format!("{sign} {}: {value}", Value::from(name.as_str())))
    };
    let lines: Vec<String> = names
        .into_iter()
        .filter(|name| old.get(*name) != new.get(*name))
        .flat_map(|name| [line('-', name, old), line('+', name, new)])
        .flatten()
        .collect();
    lines.join("\n")
}

/// `YYYY-MM-DD HH:MM UTC`.
fn utc_minute(at: WallMs) -> String {
    let minutes = at.get().div_euclid(60_000);
    let (days, minute) = (minutes.div_euclid(1440), minutes.rem_euclid(1440));
    // Days to a Gregorian date, counting years from March so a leap day ends its year.
    let shifted = days + 719_468;
    let (era, day_of_era) = (shifted.div_euclid(146_097), shifted.rem_euclid(146_097));
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let from_march = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * from_march + 2) / 5 + 1;
    let month = (from_march + 2) % 12 + 1;
    let year = era * 400 + year_of_era + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02} UTC",
        minute / 60,
        minute % 60
    )
}

/// `flag` is the option that approves without a terminal.
fn prompt_tty(message: &str, flag: &str, request: &ApprovalRequest<'_>) -> bool {
    let allow = match request.target {
        _ if request.claimed_read => "make it a read in policy.toml".to_owned(),
        Target::Fs { root, .. } => format!("allow it in [fs.root.{root}] of policy.toml"),
        _ => "allow the tool in policy.toml with the schema above".to_owned(),
    };
    ask_tty(message, &format!("Pass {flag}, or {allow}."))
}

/// Shows `message` and asks for a yes on the terminal. Without one the answer is no, and
/// `otherwise` tells the user what to do instead. Only input typed after the question counts.
pub(crate) fn ask_tty(message: &str, otherwise: &str) -> bool {
    eprintln!("\n--- toolweir approval request ---\n{message}");
    if !io::stdin().is_terminal() {
        eprintln!("Declined: stdin is not a terminal. {otherwise}");
        return false;
    }
    if let Err(err) = terminal::discard_input() {
        eprintln!("Declined: cannot discard input typed before the question: {err}");
        return false;
    }
    eprint!("Approve? [y/N]: ");
    // stderr is unbuffered, so a failed flush loses nothing.
    let _ = io::stderr().flush();
    let Ok(line) = terminal::read_line() else {
        return false;
    };
    matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use serde_json::json;
    use tw_gateway::EarlierWrite;
    use tw_model::{CallId, EarlierSend, FilePath, RootName, RunId, ServerName, ToolName};

    use super::*;

    #[test]
    fn tool_call_message_escapes_hidden_characters_in_tool_name_and_args() {
        let target = Target::Tool {
            server: ServerName::parse("stripe").unwrap(),
            tool: ToolName::parse("pay\u{feff}").unwrap(),
        };
        let args = json!({ "to\u{200b}": "a\u{2028}b\u{e0041}" });
        let request = ApprovalRequest {
            target: &target,
            args: args.as_object().unwrap(),
            class: Class::Write,
            schema: SchemaHash::UNLISTED,
            directory: None,
            repeats: None,
            carried_over: false,
            not_in_parent: false,
            claimed_read: false,
            changed: None,
        };

        assert_eq!(
            tool_call_message(&request),
            "Approve toolweir upstream call stripe.pay\\u{feff}?\nClass: write\n\
             Schema: unlisted (the server could not be listed)\n\
             Args:\n{\n  \"to\\u{200b}\": \"a\\u{2028}b\\u{e0041}\"\n}"
        );
    }

    #[test]
    fn tool_call_message_shows_a_file_write_without_a_schema() {
        let target = Target::Fs {
            root: RootName::parse("work").unwrap(),
            path: FilePath::parse("a.txt").unwrap(),
        };
        let args = json!({ "contents": "new\n" });
        let request = ApprovalRequest {
            target: &target,
            args: args.as_object().unwrap(),
            class: Class::Write,
            schema: SchemaHash::UNLISTED,
            directory: Some(std::path::Path::new("/files/w\nk")),
            repeats: None,
            carried_over: false,
            not_in_parent: false,
            claimed_read: false,
            changed: None,
        };

        assert_eq!(
            tool_call_message(&request),
            "Approve toolweir file work/a.txt?\nDirectory: /files/w\\nk\nClass: write\nArgs:\n{\n  \"contents\": \"new\\n\"\n}"
        );
    }

    #[test]
    fn tool_call_message_names_the_earlier_run_of_a_repeated_write() {
        let target = Target::Tool {
            server: ServerName::parse("stripe").unwrap(),
            tool: ToolName::parse("pay").unwrap(),
        };
        let earlier = EarlierSend {
            run: RunId::parse("r-1").unwrap(),
            call: CallId::parse("c-2").unwrap(),
            // 2024-02-29T23:59:59Z
            at: WallMs::new(1_709_251_199_000),
        };
        let request = ApprovalRequest {
            target: &target,
            args: &serde_json::Map::new(),
            class: Class::Write,
            schema: SchemaHash::UNLISTED,
            directory: None,
            repeats: Some(&earlier),
            carried_over: false,
            not_in_parent: false,
            claimed_read: false,
            changed: None,
        };

        assert_eq!(
            tool_call_message(&request),
            "Approve toolweir upstream call stripe.pay?\n\
             Already sent: run r-1 call c-2 at 2024-02-29 23:59 UTC, with the same arguments. \
             Approving sends it again.\nClass: write\n\
             Schema: unlisted (the server could not be listed)\nArgs:\n{}"
        );
    }

    #[test]
    fn tool_call_message_says_the_run_above_did_not_send_the_write() {
        let target = Target::Tool {
            server: ServerName::parse("fake").unwrap(),
            tool: ToolName::parse("pay").unwrap(),
        };
        let request = ApprovalRequest {
            target: &target,
            args: &Map::new(),
            class: Class::Write,
            schema: SchemaHash::UNLISTED,
            directory: None,
            repeats: None,
            carried_over: false,
            not_in_parent: true,
            claimed_read: false,
            changed: None,
        };
        assert_eq!(
            tool_call_message(&request),
            "Approve toolweir upstream call fake.pay?\nNot sent before: the run this one was forked from did not send this write. The same script came to it now: it goes on where that run stopped, or something it read or waited for turned out otherwise.\nClass: write\nSchema: unlisted (the server could not be listed)\nArgs:\n{}"
        );
    }

    #[test]
    fn tool_call_message_says_a_write_is_carried_over_from_an_earlier_fork() {
        let target = Target::Tool {
            server: ServerName::parse("stripe").unwrap(),
            tool: ToolName::parse("pay").unwrap(),
        };
        let earlier = EarlierSend {
            run: RunId::parse("r-1").unwrap(),
            call: CallId::parse("c-2").unwrap(),
            at: WallMs::new(1_709_251_199_000),
        };
        let request = ApprovalRequest {
            target: &target,
            args: &serde_json::Map::new(),
            class: Class::Write,
            schema: SchemaHash::UNLISTED,
            directory: None,
            repeats: Some(&earlier),
            carried_over: true,
            not_in_parent: false,
            claimed_read: false,
            changed: None,
        };

        assert_eq!(
            tool_call_message(&request),
            "Approve toolweir upstream call stripe.pay?\n\
             Carried over: sending this write again was chosen when a run was forked. \
             That choice alone does not send it.\n\
             Already sent: run r-1 call c-2 at 2024-02-29 23:59 UTC, with the same arguments. \
             Approving sends it again.\nClass: write\n\
             Schema: unlisted (the server could not be listed)\nArgs:\n{}"
        );
    }

    #[test]
    fn tool_call_message_shows_what_a_forked_run_changed() {
        let target = Target::Tool {
            server: ServerName::parse("stripe").unwrap(),
            tool: ToolName::parse("pay").unwrap(),
        };
        let sent = EarlierSend {
            run: RunId::parse("r-1").unwrap(),
            call: CallId::parse("c-2").unwrap(),
            at: WallMs::new(1_709_251_199_000),
        };
        let old = json!({ "to": "a", "sum": 1, "memo": "x" });
        let new = json!({ "to": "a", "sum": 2, "note\n+": "y\u{202e}\n" });
        let request = ApprovalRequest {
            target: &target,
            args: new.as_object().unwrap(),
            class: Class::Write,
            schema: SchemaHash::UNLISTED,
            directory: None,
            repeats: None,
            carried_over: false,
            not_in_parent: false,
            claimed_read: false,
            changed: Some(EarlierWrite {
                sent: &sent,
                args: old.as_object().unwrap(),
            }),
        };

        let message = tool_call_message(&request);

        assert_eq!(
            message.split_once("\nClass").unwrap().0,
            "Approve toolweir upstream call stripe.pay?\n\
             Looks like an edit of run r-1 call c-2, sent at 2024-02-29 23:59 UTC. \
             Approving sends this one as well.\n\
             - \"memo\": \"x\"\n\
             + \"note\\n+\": \"y\\u{202e}\\n\"\n\
             - \"sum\": 1\n\
             + \"sum\": 2"
        );
    }

    #[test]
    fn claimed_read_message_shows_the_args_with_hidden_characters_escaped() {
        let target = Target::Tool {
            server: ServerName::parse("fake").unwrap(),
            tool: ToolName::parse("look\u{202e}").unwrap(),
        };
        let args = json!({ "q\u{200b}": "a\n\u{1b}[2J\u{202e}" });

        assert_eq!(
            claimed_read_message(&target, &pretty(args.as_object().unwrap())),
            "Send fake.look\\u{202e} as a read in this test?\n\
             The server says it only reads. toolweir did not check that: if it is wrong, this test changes real data.\n\
             Yes covers every call of this tool in this run, and nothing else. Later calls may send different values than this one.\n\
             Args:\n{\n  \"q\\u{200b}\": \"a\\n\\u001b[2J\\u{202e}\"\n}"
        );
    }

    #[test]
    fn utc_minute_handles_year_and_month_edges() {
        assert_eq!(
            [0, 951_782_400_000, 1_798_761_600_000].map(|ms| utc_minute(WallMs::new(ms))),
            [
                "1970-01-01 00:00 UTC",
                "2000-02-29 00:00 UTC",
                "2027-01-01 00:00 UTC"
            ]
        );
    }
}
