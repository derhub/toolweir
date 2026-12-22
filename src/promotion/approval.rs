use std::io::{self, IsTerminal, Write};
#[cfg(any(target_os = "macos", test))]
use std::path::Path;
#[cfg(any(target_os = "macos", all(test, unix)))]
use std::path::PathBuf;
use std::process::Command;

use async_trait::async_trait;

use super::{ApprovalDecision, PromotionError, Proposal, ProposalKind};
use crate::store::{escape_control, escape_keeping_layout};
use crate::types::ServerName;

impl Proposal {
    /// Text every approval prompt shows the operator, including all code and
    /// instructions being approved.
    pub fn approval_message(&self) -> String {
        let reqs = if self.requires_mcp.is_empty() {
            "none".to_owned()
        } else {
            self.requires_mcp
                .iter()
                .map(ServerName::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        };
        let preview = match &self.kind {
            ProposalKind::Script { code } => format!("Code:\n{}", escape_keeping_layout(code)),
            ProposalKind::Skill { instructions } => {
                format!("Instructions:\n{}", escape_keeping_layout(instructions))
            }
            ProposalKind::Both { code, instructions } => format!(
                "Code:\n{}\n\nInstructions:\n{}",
                escape_keeping_layout(code),
                escape_keeping_layout(instructions)
            ),
        };
        let inputs: String = self
            .inputs
            .iter()
            .map(|(name, spec)| {
                format!(
                    "\n  {} ({}, {}): {}",
                    escape_control(name),
                    escape_control(&spec.param_type),
                    if spec.required {
                        "required"
                    } else {
                        "optional"
                    },
                    escape_control(&spec.description)
                )
            })
            .collect();
        let inputs = if inputs.is_empty() {
            inputs
        } else {
            format!("\nInputs:{inputs}")
        };
        format!(
            "Approve promoting {} '{}'?\nDescription: {}\nRequires MCP: {reqs}{inputs}\n\n{preview}",
            self.kind.label(),
            self.name,
            escape_control(&self.description),
        )
    }
}

/// Text every prompt for a `confirm_tools` call shows the operator.
pub(crate) fn tool_call_message(
    server: &ServerName,
    tool: &str,
    args: &serde_json::Value,
) -> String {
    // `{:#}` on a `Value` is its pretty JSON and cannot fail.
    let args_str = format!("{args:#}");
    // A tool name comes from the upstream server, so it may not add lines of its own.
    format!(
        "Approve Toolweir upstream call mcp.{server}.{}?\nArgs:\n{}",
        escape_control(tool),
        escape_keeping_layout(&args_str)
    )
}

/// Human-in-the-loop approval gate invoked before any proposed asset enters active storage
/// or any `confirm_tools`-matched upstream tool is called.
#[async_trait]
pub trait ApprovalGate: Send + Sync {
    async fn request(&self, proposal: &Proposal) -> Result<ApprovalDecision, PromotionError>;

    async fn confirm_tool_call(
        &self,
        _server: &ServerName,
        _tool: &str,
        _args: &serde_json::Value,
    ) -> Result<ApprovalDecision, PromotionError> {
        Ok(ApprovalDecision::Deferred)
    }
}

/// Fallback gate using macOS native dialog (`osascript`) or interactive TTY prompt.
/// Fails closed (`Deferred`) when running non-interactively so nothing is ever auto-approved.
#[derive(Debug, Default, Clone)]
pub struct NativePromptGate;

impl NativePromptGate {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl ApprovalGate for NativePromptGate {
    async fn request(&self, proposal: &Proposal) -> Result<ApprovalDecision, PromotionError> {
        Ok(prompt_operator(
            &proposal.approval_message(),
            Overflow::Defer,
        ))
    }

    async fn confirm_tool_call(
        &self,
        server: &ServerName,
        tool: &str,
        args: &serde_json::Value,
    ) -> Result<ApprovalDecision, PromotionError> {
        Ok(prompt_operator(
            &tool_call_message(server, tool, args),
            Overflow::ShowFile,
        ))
    }
}

/// Longest summary, in lines and in characters, shown in the native dialog.
/// `display dialog` cuts longer text off without a scroll bar, so the operator would
/// approve code they never saw.
#[cfg(any(target_os = "macos", test))]
const DIALOG_MAX_LINES: usize = 20;
#[cfg(any(target_os = "macos", test))]
const DIALOG_MAX_CHARS: usize = 1_000;

#[cfg(any(target_os = "macos", test))]
fn fits_native_dialog(summary: &str) -> bool {
    summary.lines().count() <= DIALOG_MAX_LINES && summary.chars().count() <= DIALOG_MAX_CHARS
}

/// Dialog text for a summary too long for the dialog: its leading part, then a
/// last line that states how much is shown and names the file holding all of it.
#[cfg(any(target_os = "macos", test))]
fn overflow_dialog_text(summary: &str, full_text: &Path) -> String {
    let total = summary.chars().count();
    let trailer = |shown: usize| {
        format!(
            "[Truncated: first {shown} of {total} characters shown. Full text: {}]",
            full_text.display()
        )
    };
    // `shown <= total`, so the trailer built with `total` is the widest one.
    let budget = DIALOG_MAX_CHARS.saturating_sub(trailer(total).chars().count() + 1);
    let head: String = summary
        .split_inclusive('\n')
        .take(DIALOG_MAX_LINES - 1)
        .flat_map(str::chars)
        .take(budget)
        .collect();
    let head = head.trim_end_matches('\n');
    format!("{head}\n{}", trailer(head.chars().count()))
}

/// Full summary in a new `0600` file under the per-user temp dir, removed on drop.
#[cfg(any(target_os = "macos", all(test, unix)))]
struct FullTextFile(PathBuf);

#[cfg(any(target_os = "macos", all(test, unix)))]
impl FullTextFile {
    fn write(summary: &str) -> io::Result<Self> {
        use std::os::unix::fs::OpenOptionsExt;
        use std::sync::atomic::{AtomicU64, Ordering};

        static SEQ: AtomicU64 = AtomicU64::new(0);
        let nanos = crate::clock::unix_nanos();
        let path = std::env::temp_dir().join(format!(
            "toolweir-approval-{}-{nanos}-{}.txt",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        // `create_new` refuses an existing path, symlinks included.
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        let file_guard = Self(path);
        file.write_all(summary.as_bytes())?;
        file.sync_all()?;
        Ok(file_guard)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

#[cfg(any(target_os = "macos", all(test, unix)))]
impl Drop for FullTextFile {
    fn drop(&mut self) {
        if let Err(err) = std::fs::remove_file(&self.0) {
            tracing::warn!(path = %self.0.display(), error = %err, "failed to remove the approval text");
        }
    }
}

/// What to do with a summary too long for the native dialog when no TTY is attached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Overflow {
    /// Leave it deferred; promotions go through `toolweir review`.
    Defer,
    /// Show a truncated dialog that names a private file with the full text.
    ShowFile,
}

/// Asks the operator through the native dialog when `summary` fits it, else the TTY,
/// else (for `Overflow::ShowFile`) a truncated dialog pointing at the full text.
/// With none of these, the decision is deferred.
fn prompt_operator(summary: &str, overflow: Overflow) -> ApprovalDecision {
    #[cfg(target_os = "macos")]
    let fits = fits_native_dialog(summary);
    #[cfg(target_os = "macos")]
    if fits && let Some(decision) = prompt_macos_dialog(summary) {
        return decision;
    }

    if let Some(decision) = prompt_tty(summary) {
        return decision;
    }

    #[cfg(target_os = "macos")]
    if !fits
        && overflow == Overflow::ShowFile
        && let Some(decision) = prompt_macos_overflow_dialog(summary)
    {
        return decision;
    }
    #[cfg(not(target_os = "macos"))]
    let _ = overflow;

    // Fail-closed: never auto-approve when no interactive operator channel is available.
    ApprovalDecision::Deferred
}

/// Truncated dialog for a long summary; the full text stays readable in a
/// private file until the operator answers.
#[cfg(target_os = "macos")]
fn prompt_macos_overflow_dialog(summary: &str) -> Option<ApprovalDecision> {
    // Without the dialog the decision stays deferred, so nothing is approved.
    let full_text = FullTextFile::write(summary)
        .inspect_err(|err| tracing::warn!(error = %err, "failed to write the approval text"))
        .ok()?;
    prompt_macos_dialog(&overflow_dialog_text(summary, full_text.path()))
}

#[cfg(target_os = "macos")]
fn prompt_macos_dialog(summary: &str) -> Option<ApprovalDecision> {
    if std::env::var("TOOLWEIR_DISABLE_OSASCRIPT").is_ok() {
        return None;
    }
    let escaped = summary.replace('\\', "\\\\").replace('"', "\\\"");
    let script = format!(
        "display dialog \"{escaped}\" with title \"Toolweir Approval\" buttons {{\"Defer\", \"Decline\", \"Approve\"}} default button \"Defer\""
    );
    let output = Command::new("osascript")
        .args(["-e", &script])
        .output()
        .inspect_err(|err| tracing::warn!(error = %err, "failed to run osascript"))
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    if stdout.contains("button returned:Approve") {
        return Some(ApprovalDecision::Approved);
    }
    if stdout.contains("button returned:Decline") {
        return Some(ApprovalDecision::Declined {
            reason: Some("declined via macOS dialog".to_owned()),
        });
    }
    Some(ApprovalDecision::Deferred)
}

fn prompt_tty(summary: &str) -> Option<ApprovalDecision> {
    if !io::stdin().is_terminal() {
        return None;
    }
    eprintln!("\n--- Toolweir Promotion Request ---\n{summary}");
    eprint!("Approve? [y/N/d(efer)]: ");
    // stderr is unbuffered, so a failed flush loses nothing.
    let _ = io::stderr().flush();
    let mut line = String::new();
    io::stdin()
        .read_line(&mut line)
        .inspect_err(|err| tracing::warn!(error = %err, "failed to read the approval answer"))
        .ok()?;
    let decision = match line.trim().to_ascii_lowercase().as_str() {
        "y" | "yes" => ApprovalDecision::Approved,
        "n" | "no" => ApprovalDecision::Declined {
            reason: Some("declined via TTY".to_owned()),
        },
        _ => ApprovalDecision::Deferred,
    };
    Some(decision)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::{Path, fits_native_dialog, overflow_dialog_text, tool_call_message};
    use crate::types::ServerName;

    #[test]
    fn tool_call_message_escapes_hidden_characters_in_tool_name_and_args() {
        let server = ServerName::parse("stripe").expect("server name");
        let args = serde_json::json!({ "to\u{200b}": "a\u{2028}b\u{e0041}" });

        assert_eq!(
            tool_call_message(&server, "pay\nArgs:\u{feff}", &args),
            "Approve Toolweir upstream call mcp.stripe.pay\\nArgs:\\u{feff}?\n\
             Args:\n{\n  \"to\\u{200b}\": \"a\\u{2028}b\\u{e0041}\"\n}"
        );
    }

    #[test]
    fn overflow_dialog_shows_leading_lines_and_names_the_full_text_file() {
        let summary = (1..=30)
            .map(|i| format!("line {i:02}"))
            .collect::<Vec<_>>()
            .join("\n");
        let head = (1..=19)
            .map(|i| format!("line {i:02}"))
            .collect::<Vec<_>>()
            .join("\n");

        let text = overflow_dialog_text(&summary, Path::new("/tmp/full.txt"));

        assert_eq!(
            (fits_native_dialog(&text), text),
            (
                true,
                format!(
                    "{head}\n[Truncated: first 151 of 239 characters shown. Full text: /tmp/full.txt]"
                )
            )
        );
    }

    #[test]
    fn overflow_dialog_cuts_a_wide_line_to_fit() {
        let summary = format!("Approve?\n{}", "x".repeat(1_500));

        let text = overflow_dialog_text(&summary, Path::new("/tmp/full.txt"));

        assert_eq!(
            (fits_native_dialog(&text), text),
            (
                true,
                format!(
                    "Approve?\n{}\n[Truncated: first 925 of 1509 characters shown. Full text: /tmp/full.txt]",
                    "x".repeat(916)
                )
            )
        );
    }

    #[cfg(unix)]
    #[test]
    fn full_text_file_is_private_and_holds_the_whole_summary() {
        use std::os::unix::fs::PermissionsExt;

        let summary = format!("Approve?\n{}", "y".repeat(5_000));

        let file = super::FullTextFile::write(&summary).expect("write full text");
        let observed = (
            std::fs::read_to_string(file.path()).expect("read back"),
            std::fs::metadata(file.path())
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777,
        );
        let path = file.path().to_path_buf();
        drop(file);

        assert_eq!((observed, path.exists()), ((summary, 0o600), false));
    }

    #[test]
    fn short_summary_fits_the_native_dialog() {
        assert!(fits_native_dialog(
            "Approve promoting script 'x'?\nCode:\nreturn 1;"
        ));
    }

    #[test]
    fn long_or_tall_summaries_do_not_use_the_native_dialog() {
        let tall = "line\n".repeat(25);
        let wide = "x".repeat(1_001);

        assert_eq!(
            (fits_native_dialog(&tall), fits_native_dialog(&wide)),
            (false, false)
        );
    }
}
