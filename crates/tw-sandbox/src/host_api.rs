//! The JSON a script exchanges with the host: effect requests in, outcomes back. A
//! request is untrusted input; whatever does not parse here never reaches the gateway.

use serde::Deserialize;
use serde_json::{Map, Value, json};
use tw_gateway::{CallRequest, Delivered};
use tw_model::{
    FilePath, PromptName, ResourceUri, RootName, ServerName, StepLabel, Target, ToolName,
};

/// Rules a refusal is reported to the script as `DuplicateBlocked` for.
const STEP_RULES: &str = "step:";

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
enum Request {
    Call {
        tool: String,
        args: Map<String, Value>,
        step: Option<String>,
    },
    Read {
        server: String,
        uri: String,
    },
    Prompt {
        server: String,
        name: String,
        args: Map<String, Value>,
    },
    #[serde(rename = "fs.read")]
    FsRead {
        root: String,
        path: String,
    },
    #[serde(rename = "fs.write")]
    FsWrite {
        root: String,
        path: String,
        contents: String,
        step: Option<String>,
    },
}

/// The request in `bytes`, or `None` when it is malformed.
pub(crate) fn parse_request(bytes: &[u8]) -> Option<CallRequest> {
    let (target, args, label) = match serde_json::from_slice(bytes).ok()? {
        Request::Call { tool, args, step } => {
            let (server, tool) = tool.split_once('.')?;
            let target = Target::Tool {
                server: ServerName::parse(server).ok()?,
                tool: ToolName::parse(tool).ok()?,
            };
            (target, args, step)
        }
        Request::Read { server, uri } => {
            let target = Target::Resource {
                server: ServerName::parse(server).ok()?,
                uri: ResourceUri::parse(uri).ok()?,
            };
            (target, Map::new(), None)
        }
        Request::Prompt { server, name, args } => {
            let target = Target::Prompt {
                server: ServerName::parse(server).ok()?,
                prompt: PromptName::parse(name).ok()?,
            };
            (target, args, None)
        }
        Request::FsRead { root, path } => (file(&root, &path)?, Map::new(), None),
        Request::FsWrite {
            root,
            path,
            contents,
            step,
        } => {
            let args = Map::from_iter([("contents".to_owned(), Value::from(contents))]);
            (file(&root, &path)?, args, step)
        }
    };
    let label = label.map(StepLabel::parse).transpose().ok()?;
    Some(CallRequest {
        target,
        args,
        label,
    })
}

fn file(root: &str, path: &str) -> Option<Target> {
    Some(Target::Fs {
        root: RootName::parse(root).ok()?,
        path: FilePath::parse(path).ok()?,
    })
}

/// What a call's promise settles with. Built only from what the log holds, so a live and
/// a replayed delivery are the same bytes. `None` when the script must not learn of the
/// outcome because the run waits on it.
pub(crate) fn outcome_json(delivered: Delivered) -> Option<Value> {
    let refused = |rule: &str| {
        let name = if rule.starts_with(STEP_RULES) {
            "DuplicateBlocked"
        } else {
            "ToolDenied"
        };
        error(name, format!("nothing was sent: refused by {rule}"))
    };
    Some(match delivered {
        Delivered::Ok { result, .. } => json!({ "ok": result }),
        Delivered::ToolError { result, .. } => json!({ "error": {
            "name": "ToolError",
            "message": "the tool reported an error; see .result",
            "result": result,
        }}),
        Delivered::NotSent { reason, .. } => error("NotSent", reason),
        Delivered::Denied { rule, .. } => refused(rule.as_str()),
        Delivered::DuplicateBlocked { .. } => refused("step:duplicate"),
        Delivered::LabelArgsChanged { .. } => refused("step:label_args_changed"),
        Delivered::Unknown { .. } | Delivered::AwaitingApproval { .. } => return None,
    })
}

fn error(name: &str, message: String) -> Value {
    json!({ "error": { "name": name, "message": message } })
}
