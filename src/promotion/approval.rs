use std::io::{self, IsTerminal, Write};
use std::process::Command;

use async_trait::async_trait;

use super::{ApprovalDecision, PromotionError, Proposal};
use crate::types::ServerName;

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

    fn summary_text(proposal: &Proposal) -> String {
        let reqs = if proposal.requires_mcp.is_empty() {
            "none".to_owned()
        } else {
            proposal
                .requires_mcp
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        };
        format!(
            "Approve Toolweir {} '{}'?\nDescription: {}\nRequires MCP: {}",
            proposal.kind.label(),
            proposal.name,
            proposal.description,
            reqs
        )
    }
}

#[async_trait]
impl ApprovalGate for NativePromptGate {
    async fn request(&self, proposal: &Proposal) -> Result<ApprovalDecision, PromotionError> {
        let summary = Self::summary_text(proposal);
        Ok(prompt_operator(&summary))
    }

    async fn confirm_tool_call(
        &self,
        server: &ServerName,
        tool: &str,
        args: &serde_json::Value,
    ) -> Result<ApprovalDecision, PromotionError> {
        let args_str = serde_json::to_string_pretty(args).unwrap_or_else(|_| "{}".to_owned());
        let summary =
            format!("Approve Toolweir upstream call mcp.{server}.{tool}?\nArgs:\n{args_str}");
        Ok(prompt_operator(&summary))
    }
}

fn prompt_operator(summary: &str) -> ApprovalDecision {
    #[cfg(target_os = "macos")]
    if let Some(decision) = prompt_macos_dialog(summary) {
        return decision;
    }

    if let Some(decision) = prompt_tty(summary) {
        return decision;
    }

    // Fail-closed: never auto-approve when no interactive operator channel is available.
    ApprovalDecision::Deferred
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
    let _ = io::stderr().flush();
    let mut line = String::new();
    io::stdin().read_line(&mut line).ok()?;
    let decision = match line.trim().to_ascii_lowercase().as_str() {
        "y" | "yes" => ApprovalDecision::Approved,
        "n" | "no" => ApprovalDecision::Declined {
            reason: Some("declined via TTY".to_owned()),
        },
        _ => ApprovalDecision::Deferred,
    };
    Some(decision)
}
