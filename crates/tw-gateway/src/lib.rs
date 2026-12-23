//! The single effect path of the event-sourced core. Every upstream call goes through
//! [`Gateway::invoke`]: classify, decide, limits, approval, one write-ahead `Intended`
//! transaction, binding of secret handles, one send, and a terminal event committed
//! before the outcome is returned. Results and error text are scrubbed of every bound
//! secret before they are persisted or returned. No other workspace crate depends on
//! `tw-upstream`.

mod failpoint;
mod invoke;
mod limits;
mod recover;

use std::time::Duration;

use serde_json::{Map, Value};
use thiserror::Error;
use tw_model::{
    BlobRef, CallId, DigestKey, IdentifierError, LineageId, RuleId, RunId, ServerName,
    StepAssigner, StepLabel, Target, ToolName, UnknownCause,
};
use tw_policy::Policy;
use tw_secrets::{Scrubber, Vault, VaultError};
use tw_store::{Blob, EffectRow, Epoch, Store, StoreError};
use tw_upstream::Upstream;

pub use limits::{CircuitBreaker, CircuitBreakerConfig, RateLimiter};
pub use recover::Recovered;
pub use tw_upstream::{ConfigError, ServerConfig, ServersFile};

/// Lease time past the call timeout, so a live holder never loses its run mid-call.
const LEASE_MARGIN: Duration = Duration::from_secs(30);

#[derive(Debug, Error)]
pub enum GatewayError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Identifier(#[from] IdentifierError),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("random source failed: {0}")]
    Random(String),
    #[error("cannot load secret {name} for scrubbing: {source}")]
    Vault { name: String, source: VaultError },
    #[error("unknown upstream server {0}")]
    UnknownServer(ServerName),
    #[error("upstream {server} lists no tool {tool:?}")]
    UnknownTool { server: ServerName, tool: ToolName },
    #[error("run {0} is held by a live tw process; retry after it exits")]
    RunBusy(RunId),
    #[error("run {run}: blob {blob} is missing")]
    MissingBlob { run: RunId, blob: i64 },
    #[error("run {run}: blob {blob} was shredded")]
    ShreddedBlob { run: RunId, blob: i64 },
}

/// Asks the user whether one call may be sent.
pub trait Approver {
    fn approve(&self, request: &ApprovalRequest<'_>) -> bool;
}

/// What an approval is asked for. The answer binds to exactly these arguments.
#[derive(Debug, Clone, Copy)]
pub struct ApprovalRequest<'a> {
    pub target: &'a Target,
    pub args: &'a Map<String, Value>,
    pub class: tw_model::Class,
    pub schema: tw_model::SchemaHash,
}

/// One `tw.call(target, args, { step })`.
#[derive(Debug, Clone)]
pub struct CallRequest {
    pub server: ServerName,
    pub tool: ToolName,
    pub args: Map<String, Value>,
    pub label: Option<StepLabel>,
}

/// The outcome of one invoke, already committed to the log.
#[derive(Debug, Clone, PartialEq)]
pub enum Delivered {
    Ok {
        call: CallId,
        result: Value,
    },
    /// The tool reported an error; it may still have changed state, so it is never retried.
    ToolError {
        call: CallId,
        result: Value,
    },
    /// Every send attempt failed before the request was written.
    NotSent {
        call: CallId,
        reason: String,
    },
    Unknown {
        call: CallId,
        cause: UnknownCause,
    },
    Denied {
        call: CallId,
        rule: RuleId,
    },
    /// The lineage already holds this step's effect key; nothing was written or sent.
    DuplicateBlocked {
        holder: Option<EffectRow>,
    },
    /// The step label was already used with other arguments. A label matches history
    /// only with equal arguments, but sending would reuse its effect key, so the call
    /// is refused; nothing was written or sent.
    LabelArgsChanged {
        holder: EffectRow,
    },
}

/// A run this process holds the lease on.
#[derive(Debug)]
pub struct RunHandle {
    pub run: RunId,
    pub lineage: LineageId,
    epoch: Epoch,
    steps: StepAssigner,
}

pub struct Gateway {
    store: Store,
    upstream: Upstream,
    policy: Policy,
    key: DigestKey,
    vault: Vault,
    /// Every secret value known to this process; scrubbed from all it stores or returns.
    scrubber: Scrubber,
    /// Whether `scrubber` holds every policy and vault secret yet; done on first need,
    /// so commands that read no upstream reply never touch the secrets.
    seeded: bool,
    /// Unique per process (pid plus a random nonce), so two processes never share a
    /// lease and the epoch fences each of them.
    owner: String,
    breaker: CircuitBreaker,
    rate: RateLimiter,
    approver: Box<dyn Approver>,
}

impl Gateway {
    pub fn new(
        store: Store,
        servers: ServersFile,
        policy: Policy,
        key: DigestKey,
        vault: Vault,
        approver: Box<dyn Approver>,
    ) -> Result<Self, GatewayError> {
        Ok(Self {
            store,
            upstream: Upstream::new(servers.servers),
            policy,
            key,
            vault,
            scrubber: Scrubber::default(),
            seeded: false,
            owner: format!("tw:{}:{}", std::process::id(), random_hex(8)?),
            breaker: CircuitBreaker::new(),
            rate: RateLimiter::new(),
            approver,
        })
    }

    pub fn store(&self) -> &Store {
        &self.store
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    pub fn vault(&self) -> &Vault {
        &self.vault
    }

    /// Starts a run of the one-line script `tw.call(t, a)`, the shape S3 replays. A new
    /// lineage is minted unless one is given.
    pub fn start_run(
        &mut self,
        lineage: Option<LineageId>,
        input: &Value,
    ) -> Result<RunHandle, GatewayError> {
        let run = RunId::parse(format!("r-{}", random_hex(10)?))?;
        let lineage = match lineage {
            Some(lineage) => lineage,
            None => LineageId::parse(format!("l-{}", random_hex(10)?))?,
        };
        let epoch = self.store.acquire(&run, &self.owner, now(), LEASE_MARGIN)?;
        let input = self
            .store
            .put_blob(&run, tw_model::canonical_json(input).as_bytes())?;
        let mut seed = [0u8; 32];
        fill_random(&mut seed)?;
        let started = tw_model::Body::RunStarted {
            script: tw_model::ScriptHash::of(CALL_SCRIPT.as_bytes()),
            input,
            mode: tw_model::Mode::Live,
            seed: tw_model::Seed::from_bytes(seed),
            policy: self.policy.hash,
            lineage: lineage.clone(),
        };
        let _ = self.store.append(&run, epoch, started)?;
        Ok(RunHandle {
            run,
            lineage,
            epoch,
            steps: StepAssigner::default(),
        })
    }

    /// Appends `Finished`. `Ok` completes the run with `result`; `Err` fails it with the
    /// message.
    pub fn finish(
        &mut self,
        run: &RunHandle,
        end: Result<&Value, &str>,
    ) -> Result<(), GatewayError> {
        let (end, completed) = match end {
            Ok(result) => (result.clone(), true),
            Err(message) => (Value::from(message), false),
        };
        let bytes = tw_model::canonical_json(&self.scrubber.scrub_json(&end));
        let blob = self.store.put_blob(&run.run, bytes.as_bytes())?;
        let end = if completed {
            tw_model::RunEnd::Completed(blob)
        } else {
            tw_model::RunEnd::Failed(blob)
        };
        let _ = self
            .store
            .append(&run.run, run.epoch, tw_model::Body::Finished { end })?;
        Ok(())
    }

    /// Loads every secret the policy or the vault's sources name into the scrubber, so a
    /// tool that echoes one is scrubbed even when this process never binds it (plain
    /// text arguments, recovery). Unset secrets are skipped; any other failure refuses
    /// the call path that needed it.
    fn seed_scrubber(&mut self) -> Result<(), GatewayError> {
        if self.seeded {
            return Ok(());
        }
        let mut names = self.policy.secret_names();
        names.extend(self.vault.configured_names());
        let known =
            self.vault
                .known_values(&names)
                .map_err(|(name, source)| GatewayError::Vault {
                    name: name.to_string(),
                    source,
                })?;
        for (_, value) in &known {
            self.scrubber.add(value.expose());
        }
        self.seeded = true;
        Ok(())
    }

    fn blob_json(&self, run: &RunId, blob: BlobRef) -> Result<Value, GatewayError> {
        let (run, id) = (run.clone(), blob.get());
        match self.store.get_blob(&run, blob)? {
            Some(Blob::Data(bytes)) => Ok(serde_json::from_slice(&bytes)?),
            Some(Blob::Shredded) => Err(GatewayError::ShreddedBlob { run, blob: id }),
            None => Err(GatewayError::MissingBlob { run, blob: id }),
        }
    }
}

/// The script every `tw call` run records.
const CALL_SCRIPT: &str = "tw.call(t, a)";

/// Connect and the call are each bounded by the call timeout, so a live send never
/// outlasts its lease and is never taken over and marked `Unknown(Crash)`.
fn lease_ttl(config: &ServerConfig) -> Duration {
    config.call_timeout() * 2 + LEASE_MARGIN
}

fn now() -> tw_model::WallMs {
    let since = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    tw_model::WallMs::new(i64::try_from(since.as_millis()).unwrap_or(i64::MAX))
}

fn fill_random(buf: &mut [u8]) -> Result<(), GatewayError> {
    getrandom::fill(buf).map_err(|err| GatewayError::Random(err.to_string()))
}

fn random_hex(bytes: usize) -> Result<String, GatewayError> {
    let mut buf = vec![0u8; bytes];
    fill_random(&mut buf)?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}
