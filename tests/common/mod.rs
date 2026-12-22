#![allow(dead_code)]

use async_trait::async_trait;
use rmcp::model::ContentBlock;
use std::process::Child;
use toolweir::promotion::{ApprovalDecision, ApprovalGate, PromotionError, Proposal};

pub struct FixedGate(pub ApprovalDecision);

#[async_trait]
impl ApprovalGate for FixedGate {
    async fn request(&self, _proposal: &Proposal) -> Result<ApprovalDecision, PromotionError> {
        Ok(self.0.clone())
    }
}

pub fn text_from_result(content: &[ContentBlock]) -> String {
    content
        .iter()
        .filter_map(|c| match c {
            ContentBlock::Text(t) => Some(t.text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub struct KillOnDrop(pub Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
