//! The JSON a script exchanges with the host: effect requests in, outcomes back. A
//! request is untrusted input; whatever does not parse here never reaches the gateway.

use serde::{Deserialize, Deserializer};
use serde_json::{Map, Value, json};
use tw_gateway::{CallRequest, Delivered, REDACTED_RULE, REDACTED_WHY, ScriptRequest, WaitRequest};
use tw_model::{
    FilePath, PromptName, ResourceUri, RootName, RuleId, ScriptName, ServerName, SignalName,
    StepLabel, Target, ToolName, unsafe_number,
};

/// Rules a refusal is reported to the script as `DuplicateBlocked` for.
const STEP_RULES: &str = "step:";
/// The longest a script may sleep or wait for a signal: 366 days.
const MAX_WAIT_MS: f64 = 366.0 * 24.0 * 60.0 * 60.0 * 1000.0;

/// What a script asks the host for.
#[derive(Debug)]
pub(crate) enum HostRequest {
    Call(CallRequest),
    Wait(WaitRequest),
    Run(ScriptRequest),
}

/// Why a request never reaches the gateway.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Unusable {
    Malformed,
    /// It holds a number that JavaScript may have rounded, so an id may be that of another
    /// object.
    RoundedNumber,
}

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
    Sleep {
        ms: f64,
    },
    Signal {
        name: String,
        #[serde(default, rename = "timeoutMs", deserialize_with = "number")]
        timeout_ms: Option<f64>,
    },
    Run {
        script: String,
        input: Map<String, Value>,
    },
}

/// A number that is there. A script's `NaN` arrives as `null`, which must not read as "no
/// timeout".
fn number<'de, D: Deserializer<'de>>(json: D) -> Result<Option<f64>, D::Error> {
    f64::deserialize(json).map(Some)
}

/// The request in `bytes`. Its numbers are checked here, in the JSON the script handed over,
/// so it does not matter how the script wrote or held them.
pub(crate) fn parse_request(bytes: &[u8]) -> Result<HostRequest, Unusable> {
    let request: Value = serde_json::from_slice(bytes).map_err(|_| Unusable::Malformed)?;
    if unsafe_number(&request).is_some() {
        return Err(Unusable::RoundedNumber);
    }
    host_request(request).ok_or(Unusable::Malformed)
}

/// `None` when the request is malformed.
fn host_request(request: Value) -> Option<HostRequest> {
    let (target, args, label) = match serde_json::from_value(request).ok()? {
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
        Request::Sleep { ms } => {
            return Some(HostRequest::Wait(WaitRequest::Sleep { ms: whole_ms(ms)? }));
        }
        Request::Signal { name, timeout_ms } => {
            let timeout_ms = match timeout_ms {
                Some(ms) => Some(whole_ms(ms)?),
                None => None,
            };
            let name = SignalName::parse(name).ok()?;
            return Some(HostRequest::Wait(WaitRequest::Signal { name, timeout_ms }));
        }
        Request::Run { script, input } => {
            let name = ScriptName::parse(script).ok()?;
            return Some(HostRequest::Run(ScriptRequest { name, input }));
        }
    };
    let label = label.map(StepLabel::parse).transpose().ok()?;
    Some(HostRequest::Call(CallRequest {
        target,
        args,
        label,
    }))
}

/// A time to wait in whole milliseconds, never shorter than asked for.
fn whole_ms(ms: f64) -> Option<u64> {
    (0.0..=MAX_WAIT_MS).contains(&ms).then(|| ms.ceil() as u64)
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
        let mut message = format!("nothing was sent: refused by {rule}");
        if rule == REDACTED_RULE {
            message = format!("{message}: {REDACTED_WHY}");
        }
        error(name, message)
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
        Delivered::Unknown { .. }
        | Delivered::AwaitingApproval { .. }
        | Delivered::NeedsAuth { .. } => return None,
    })
}

/// What the promise of a refused `tw.run` settles with.
pub(crate) fn run_refused(rule: &RuleId) -> Value {
    error(
        "ToolDenied",
        format!("the script was not run: refused by {rule}"),
    )
}

/// What the promise of a `tw.run` settles with when the script threw.
pub(crate) fn run_failed(message: String) -> Value {
    error("ScriptError", message)
}

/// A reviewed script with its input in scope as `input`. On the line the script starts on, so
/// its line numbers stay.
pub(crate) fn with_input(source: &str, input: &Map<String, Value>) -> String {
    let input = Value::Object(input.clone()).to_string();
    // As text, because a member `__proto__` of an object literal is no member.
    format!("const input = JSON.parse({}); {source}", Value::from(input))
}

fn error(name: &str, message: String) -> Value {
    json!({ "error": { "name": name, "message": message } })
}
