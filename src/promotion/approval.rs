use std::io::{self, IsTerminal, Write};
use std::process::Command;

use async_trait::async_trait;

use super::{ApprovalDecision, PromotionError, Proposal};

/// Human-in-the-loop approval gate invoked before any proposed asset can enter active storage.
#[async_trait]
pub trait ApprovalGate: Send + Sync {
    async fn request(&self, proposal: &Proposal) -> Result<ApprovalDecision, PromotionError>;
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

        #[cfg(target_os = "macos")]
        {
            if std::env::var("TOOLWEIR_DISABLE_OSASCRIPT").is_err() {
                let escaped = summary.replace('\\', "\\\\").replace('"', "\\\"");
                let script = format!(
                    "display dialog \"{escaped}\" with title \"Toolweir Approval\" buttons {{\"Defer\", \"Decline\", \"Approve\"}} default button \"Defer\""
                );
                if let Ok(output) = Command::new("osascript").args(["-e", &script]).output() {
                    let stdout = String::from_utf8_lossy(&output.stdout);
                    if output.status.success() {
                        if stdout.contains("button returned:Approve") {
                            return Ok(ApprovalDecision::Approved);
                        }
                        if stdout.contains("button returned:Decline") {
                            return Ok(ApprovalDecision::Declined {
                                reason: Some("declined via macOS dialog".to_owned()),
                            });
                        }
                        return Ok(ApprovalDecision::Deferred);
                    }
                }
            }
        }

        if io::stdin().is_terminal() {
            eprintln!("\n--- Toolweir Promotion Request ---\n{summary}");
            eprint!("Approve? [y/N/d(efer)]: ");
            let _ = io::stderr().flush();
            let mut line = String::new();
            if io::stdin().read_line(&mut line).is_ok() {
                return match line.trim().to_ascii_lowercase().as_str() {
                    "y" | "yes" => Ok(ApprovalDecision::Approved),
                    "n" | "no" => Ok(ApprovalDecision::Declined {
                        reason: Some("declined via TTY".to_owned()),
                    }),
                    _ => Ok(ApprovalDecision::Deferred),
                };
            }
        }

        // Fail-closed: never auto-approve when no interactive operator channel is available.
        Ok(ApprovalDecision::Deferred)
    }
}
