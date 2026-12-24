//! Terminal approval for `tw call` and `tw approve`. Adapted from the legacy `src/promotion/approval.rs`
//! (`tool_call_message`, `prompt_tty`), TTY only: without a terminal on stdin the call
//! is declined, so nothing is approved by piping an answer in.

use std::io::{self, IsTerminal, Write};

use serde_json::Value;
use tw_gateway::{ApprovalRequest, Approver};
use tw_model::{Class, SchemaHash};

use crate::cli::{escape_control, escape_keeping_layout};

pub(crate) struct TerminalApprover {
    /// `tw call --approve`: the user approved the arguments on the command line.
    pub(crate) preapproved: bool,
}

impl Approver for TerminalApprover {
    fn approve(&self, request: &ApprovalRequest<'_>) -> bool {
        let message = tool_call_message(request);
        if self.preapproved {
            eprintln!("{message}\nApproved by --approve.");
            return true;
        }
        prompt_tty(&message, "--approve")
    }
}

/// Shows the call a script waits for and asks for it, unless `yes` already answers.
pub(crate) fn confirm(request: &ApprovalRequest<'_>, yes: bool) -> bool {
    let message = tool_call_message(request);
    if yes {
        eprintln!("{message}\nApproved by --yes.");
        return true;
    }
    prompt_tty(&message, "--yes")
}

/// Text every approval prompt shows. The tool name and arguments come from the user and
/// the upstream, so hidden characters are escaped and the name cannot add lines.
pub(crate) fn tool_call_message(request: &ApprovalRequest<'_>) -> String {
    // `{:#}` on a `Value` is its pretty JSON and cannot fail.
    let args = format!("{:#}", Value::Object(request.args.clone()));
    let class = match request.class {
        Class::Read => "read",
        Class::Write => "write",
    };
    let schema = if request.schema == SchemaHash::UNLISTED {
        "unlisted (the server could not be listed)".to_owned()
    } else {
        request.schema.to_string()
    };
    format!(
        "Approve tw upstream call {}?\nClass: {class}\nSchema: {schema}\nArgs:\n{}",
        escape_control(&request.target.to_string()),
        escape_keeping_layout(&args)
    )
}

/// `flag` is the option that approves without a terminal.
fn prompt_tty(message: &str, flag: &str) -> bool {
    eprintln!("\n--- tw approval request ---\n{message}");
    if !io::stdin().is_terminal() {
        eprintln!(
            "Declined: stdin is not a terminal. Pass {flag}, or allow the tool in policy.toml with the schema above."
        );
        return false;
    }
    eprint!("Approve? [y/N]: ");
    // stderr is unbuffered, so a failed flush loses nothing.
    let _ = io::stderr().flush();
    let mut line = String::new();
    if io::stdin().read_line(&mut line).is_err() {
        return false;
    }
    matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use serde_json::json;
    use tw_model::{ServerName, Target, ToolName};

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
        };

        assert_eq!(
            tool_call_message(&request),
            "Approve tw upstream call stripe.pay\\u{feff}?\nClass: write\n\
             Schema: unlisted (the server could not be listed)\n\
             Args:\n{\n  \"to\\u{200b}\": \"a\\u{2028}b\\u{e0041}\"\n}"
        );
    }
}
