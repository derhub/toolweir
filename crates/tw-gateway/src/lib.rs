//! The single effect path of the event-sourced core. Every upstream or file call goes through
//! [`Gateway::invoke`]: classify, decide, limits, approval, binding of secret handles, one
//! write-ahead `Intended` transaction, one send, and a terminal event committed before
//! the outcome is returned. Results and error text are scrubbed of every bound
//! secret before they are persisted or returned. No other workspace crate depends on
//! `tw-upstream`.
//!
//! A `Gateway` belongs to one thread. Its methods take `&self`, so the calls of one
//! script run concurrently; no borrow of the store or scrubber is held across an await.

mod approval;
mod catalog;
mod claimed;
mod failpoint;
mod fork;
mod fs;
mod history;
mod invoke;
mod keep;
mod recover;
mod resolve;
mod review;
mod saga;
mod scheduler;
mod script;
mod undo;
mod waits;

use std::cell::{Cell, Ref, RefCell};
use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde_json::{Map, Value};
use thiserror::Error;
use tw_model::{
    BlobRef, CallId, DigestKey, EarlierSend, ForkOrigin, Held, IdentifierError, LineageId, Mode,
    ReviewHash, RuleId, RunId, ScriptName, SecretName, Seed, ServerName, SignalName, StepAssigner,
    StepLabel, Target, UnknownCause, WallMs,
};
use tw_policy::Policy;
use tw_secrets::{Scrubber, Vault, VaultError};
use tw_store::{Appended, Blob, EffectRow, Epoch, Store, StoreError};
use tw_upstream::Upstream;

pub use approval::PendingApproval;
pub use catalog::{Catalog, CatalogTool};
pub use fork::{Choice, EndedAt, ForkRequest, ForkedRun};
pub use fs::OwnPaths;
pub use invoke::{Issue, IssuedCall, NEEDS_AUTH_RULE, REDACTED_RULE, REDACTED_WHY};
pub use keep::Kept;
pub use recover::Recovered;
pub use resolve::{Unchecked, Verdict};
pub use review::{IssuedScript, Reviewed, RunningScript, ScriptRequest, StartedScript};
pub use saga::{Left, Rollback, RollbackRequest, Stuck};
pub use scheduler::Standing;
pub use script::ResumedRun;
pub use tw_store::{Purged, Queued};
pub use tw_upstream::{ConfigError, Endpoint, LoginError, ServerConfig, ServersFile};
pub use undo::GrantTerms;
pub use waits::{IssuedWait, OpenWait, WaitRequest, waiting_for};

/// Lease time past the call timeout, so a live holder never loses its run mid-call.
const LEASE_MARGIN: Duration = Duration::from_secs(30);
/// How often a process driving a script extends its lease; well inside [`LEASE_MARGIN`].
pub const HEARTBEAT: Duration = Duration::from_secs(5);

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
    #[error("cannot load the credentials of server {server} for scrubbing: {reason}")]
    Credentials { server: ServerName, reason: String },
    #[error("run {0} is held by a live toolweir process; retry after it exits")]
    RunBusy(RunId),
    #[error("run {run}: blob {blob} is missing")]
    MissingBlob { run: RunId, blob: i64 },
    #[error("retention deleted the payloads of run {run}")]
    ShreddedBlob { run: RunId, blob: i64 },
    #[error("run {run} cannot be replayed: {reason}")]
    NotReplayable { run: RunId, reason: &'static str },
    #[error("run {0} has already ended")]
    Finished(RunId),
    #[error("run {run} cannot be forked: {reason}")]
    NotForkable { run: RunId, reason: String },
    #[error("run {run} cannot be rolled back: {reason}")]
    NotReversible { run: RunId, reason: String },
    /// A forked run took over the result of a write that no longer stands.
    #[error("run {run} call {call} was rolled back, so no fork can go on with its result")]
    RolledBack { run: RunId, call: CallId },
    #[error("{name} cannot be reviewed: {reason}")]
    NotReviewable { name: ScriptName, reason: String },
    /// A run started a script under this review, and the store no longer holds it.
    #[error("review {0} or its script is not in the store")]
    MissingReview(ReviewHash),
    /// Replay issued a call the log does not hold in that position.
    #[error("run {run} diverged from its log at call {call}")]
    Diverged { run: RunId, call: CallId },
    #[error("run {run} call {call} is not waiting for approval")]
    NoApprovalPending { run: RunId, call: CallId },
    #[error("run {run} call {call} changed since it was shown; look at it again")]
    ApprovalChanged { run: RunId, call: CallId },
    #[error(
        "run {run} call {call} cannot be resolved as not done: {target} is as that write was to leave it; resolve it as done"
    )]
    AlreadyDone {
        run: RunId,
        call: CallId,
        target: Target,
    },
    #[error("run {0}: the store refused to log an event")]
    NotLogged(RunId),
    /// Settling a call on the user's behalf failed in `run`.
    #[error("run {run}: {source}")]
    Settling {
        run: RunId,
        source: Box<GatewayError>,
    },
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
    /// Of a file call: where its root leads. The answer holds only there.
    pub directory: Option<&'a Path>,
    /// Another run already sent exactly this call; approving sends it again.
    pub repeats: Option<&'a EarlierSend>,
    /// `repeats` was chosen to be sent again when a run was forked; that choice alone does
    /// not send it.
    pub carried_over: bool,
    /// A fork of an unedited script came to a write no run above it sent.
    pub not_in_parent: bool,
    /// Only the server says that the tool reads. The answer covers every call of it in this dry
    /// run, and a no holds them back as writes.
    pub claimed_read: bool,
    /// The call looks like an edit of this write; approving sends it as well.
    pub changed: Option<EarlierWrite<'a>>,
}

/// A write the parent of a forked run sent.
#[derive(Debug, Clone, Copy)]
pub struct EarlierWrite<'a> {
    pub sent: &'a EarlierSend,
    pub args: &'a Map<String, Value>,
}

/// One `tw.call(target, args, { step })`, `tw.read`, `tw.prompt`, or call of `tw.fs`.
#[derive(Debug, Clone)]
pub struct CallRequest {
    pub target: Target,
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
    /// A script run needs the user's decision before this call may be sent.
    AwaitingApproval {
        call: CallId,
    },
    /// A script run needs the user to log in to `server` before this call may be sent. Not
    /// logged: a resume issues the call again.
    NeedsAuth {
        call: CallId,
        server: ServerName,
        /// The id of the login that was refused, if there was one.
        login: Option<String>,
    },
    /// The lineage already holds this step's effect key; nothing was sent.
    DuplicateBlocked {
        holder: Option<EffectRow>,
    },
    /// The step label was already used with other arguments. A label matches history
    /// only with equal arguments, but sending would reuse its effect key, so the call
    /// is refused; nothing was sent.
    LabelArgsChanged {
        holder: EffectRow,
    },
}

/// An outcome and when the event behind it was committed. The time feeds the virtual
/// clock, so live and replayed deliveries show a script the same time.
#[derive(Debug, Clone, PartialEq)]
pub struct Settlement {
    pub at: WallMs,
    pub delivered: Delivered,
}

/// A run this process holds the lease on.
#[derive(Debug)]
pub struct RunHandle {
    pub run: RunId,
    pub lineage: LineageId,
    pub seed: Seed,
    pub started_at: WallMs,
    epoch: Epoch,
    /// A script run waits for approval by suspending, because replay can resume it. Any
    /// other run asks the [`Approver`] and waits in place.
    suspends: bool,
    /// No write of a dry run is sent.
    dry_run: bool,
    /// What a forked run may take from its parent.
    fork: Option<RefCell<fork::ForkPlan>>,
    steps: RefCell<StepAssigner>,
    /// Calls and waits issued so far; the next one is `c-<issued + 1>`. Issue order is fixed by
    /// the script, so a call keeps its id on replay.
    issued: Cell<u32>,
    history: RefCell<history::History>,
    /// What the file writes a dry run held back would have left.
    drafts: RefCell<HashMap<fs::FileId, String>>,
    /// Open waits of scripts that ended, which nothing is to end any more.
    left: RefCell<Vec<CallId>>,
}

pub struct Gateway {
    store: RefCell<Store>,
    upstream: Upstream,
    policy: Policy,
    key: DigestKey,
    vault: Vault,
    /// Every secret value known to this process; scrubbed from all it stores or returns.
    scrubber: RefCell<Scrubber>,
    /// Whether `scrubber` holds what [`Self::seed_scrubber`] loads yet; done on first need,
    /// so commands that show nothing a server or script made never touch the secrets.
    seeded: Cell<bool>,
    /// Unique per gateway (pid plus a random nonce), so two holders never share a lease
    /// and the epoch fences each of them.
    owner: String,
    approver: Box<dyn Approver>,
    own: OwnPaths,
    /// Once set, recovery and settling take up no further call.
    stopping: Arc<AtomicBool>,
}

/// How a run begins: a `toolweir call`, or a script with the guest module it runs on.
struct Start<'a> {
    source: &'a str,
    input: &'a Value,
    module: Option<&'a [u8]>,
    mode: Mode,
    fork: Option<Fork>,
    /// The unfinished run this one takes the place of, and the epoch it is held under.
    supersedes: Option<(&'a RunId, Epoch)>,
}

/// What a forked run takes over from its parent when it starts.
struct Fork {
    origin: ForkOrigin,
    seed: Seed,
    /// The signals of these names are not passed on from a parent it supersedes.
    held_back: Vec<SignalName>,
}

impl Gateway {
    pub fn new(
        store: Store,
        servers: ServersFile,
        policy: Policy,
        key: DigestKey,
        vault: Vault,
        approver: Box<dyn Approver>,
        own: OwnPaths,
    ) -> Result<Self, GatewayError> {
        Ok(Self {
            store: RefCell::new(store),
            upstream: Upstream::new(servers.servers),
            policy,
            key,
            vault,
            scrubber: RefCell::default(),
            seeded: Cell::new(false),
            owner: format!("tw:{}:{}", std::process::id(), random_hex(8)?),
            approver,
            own,
            stopping: Arc::default(),
        })
    }

    /// Once `stopping` is set, [`Self::recover`] and [`Self::settle_unknowns`] finish the call
    /// they are at and leave the others as they are.
    #[must_use]
    pub fn stopping_on(self, stopping: Arc<AtomicBool>) -> Self {
        Self { stopping, ..self }
    }

    fn is_stopping(&self) -> bool {
        self.stopping.load(Ordering::Relaxed)
    }

    pub fn store(&self) -> Ref<'_, Store> {
        self.store.borrow()
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    pub fn vault(&self) -> &Vault {
        &self.vault
    }

    /// Deletes what the retention periods no longer keep, in every run.
    pub fn purge(&self) -> Result<Purged, GatewayError> {
        Ok(self.store.borrow_mut().purge(now())?)
    }

    /// Starts a run of the one-line script `tw.call(t, a)`. It records no guest module,
    /// so it is never replayed. A new lineage is minted unless one is given.
    pub fn start_run(
        &self,
        lineage: Option<LineageId>,
        input: &Value,
    ) -> Result<RunHandle, GatewayError> {
        let start = Start {
            source: CALL_SCRIPT,
            input,
            module: None,
            mode: Mode::Live,
            fork: None,
            supersedes: None,
        };
        self.start(lineage, &start)
    }

    fn start(
        &self,
        lineage: Option<LineageId>,
        start: &Start<'_>,
    ) -> Result<RunHandle, GatewayError> {
        let run = RunId::parse(format!("r-{}", random_hex(10)?))?;
        let lineage = match lineage {
            Some(lineage) => lineage,
            None => LineageId::parse(format!("l-{}", random_hex(10)?))?,
        };
        let seed = match &start.fork {
            Some(fork) => fork.seed,
            None => {
                let mut seed = [0u8; 32];
                fill_random(&mut seed)?;
                Seed::from_bytes(seed)
            }
        };
        let mut store = self.store.borrow_mut();
        let epoch = store.acquire(&run, &self.owner, now(), LEASE_MARGIN)?;
        let input = store.put_blob(&run, &serde_json::to_vec(start.input)?)?;
        let (runtime, source) = match start.module {
            Some(module) => (
                Some(store.put_module(module)?),
                Some(store.put_blob(&run, start.source.as_bytes())?),
            ),
            None => (None, None),
        };
        let started = tw_model::Body::RunStarted {
            script: tw_model::ScriptHash::of(start.source.as_bytes()),
            input,
            mode: start.mode,
            seed,
            policy: self.policy.hash,
            runtime,
            source,
            lineage: lineage.clone(),
            origin: start.fork.as_ref().map(|fork| fork.origin.clone()),
        };
        let started_at = match start.supersedes {
            Some(parent) => {
                let fork = start.fork.as_ref();
                let passes =
                    |name: &SignalName| fork.is_some_and(|fork| !fork.held_back.contains(name));
                store
                    .append_superseding(&run, epoch, started, parent, passes)?
                    .at
            }
            None => committed_at(&run, &store.append(&run, epoch, started)?)?,
        };
        Ok(RunHandle {
            run,
            lineage,
            seed,
            started_at,
            epoch,
            suspends: runtime.is_some(),
            dry_run: start.mode == Mode::DryRun,
            fork: None,
            steps: RefCell::default(),
            issued: Cell::new(0),
            history: RefCell::default(),
            drafts: RefCell::default(),
            left: RefCell::default(),
        })
    }

    /// Appends `Finished` and gives up the lease. `Ok` completes the run with `result`;
    /// `Err` fails it with the message. Returns what was recorded, scrubbed of secrets. When
    /// they cannot be loaded, a script run stays open to be resumed. A run that nothing resumes
    /// can only fail then: whatever could complete one loads them first.
    pub fn finish(
        &self,
        run: &RunHandle,
        end: Result<&Value, &str>,
    ) -> Result<Value, GatewayError> {
        // A resumed run may have sent nothing in this process, so nothing loaded them yet.
        let seeded = self.seed_scrubber();
        let (end, completed) = match (end, seeded) {
            // Nothing resumes this run, so it ends now, without the message.
            (Err(_), Err(unloaded)) if !run.suspends => (Value::from(unloaded.to_string()), false),
            (_, Err(unloaded)) => return Err(unloaded),
            (Ok(result), Ok(())) => (result.clone(), true),
            (Err(message), Ok(())) => (Value::from(message), false),
        };
        let recorded = self.scrubber.borrow().scrub_json(&end);
        let blob = self.put_json(&run.run, &recorded)?;
        let end = if completed {
            tw_model::RunEnd::Completed(blob)
        } else {
            tw_model::RunEnd::Failed(blob)
        };
        self.append(&run.run, run.epoch, tw_model::Body::Finished { end })?;
        self.release(run)?;
        Ok(recorded)
    }

    /// Gives up the lease without an event: the run stays open for another process.
    pub fn release(&self, run: &RunHandle) -> Result<(), GatewayError> {
        let mut store = self.store.borrow_mut();
        Ok(store.release(&run.run, &self.owner, run.epoch)?)
    }

    /// Extends the lease; fails once another process has taken the run over.
    pub fn heartbeat(&self, run: &RunHandle) -> Result<(), GatewayError> {
        let mut store = self.store.borrow_mut();
        Ok(store.heartbeat(&run.run, &self.owner, run.epoch, now(), LEASE_MARGIN)?)
    }

    /// Appends one event that must be logged. An `Intended` may be refused as a duplicate,
    /// so whoever sends it matches on [`Appended`] instead.
    fn append(
        &self,
        run: &RunId,
        epoch: Epoch,
        body: tw_model::Body,
    ) -> Result<WallMs, GatewayError> {
        let appended = self.store.borrow_mut().append(run, epoch, body)?;
        committed_at(run, &appended)
    }

    /// Stores `value` with every number as it is: it is sent, shown, or given to a script later.
    fn put_json(&self, run: &RunId, value: &Value) -> Result<BlobRef, GatewayError> {
        let bytes = serde_json::to_vec(value)?;
        Ok(self.store.borrow_mut().put_blob(run, &bytes)?)
    }

    /// Every secret the policy, the servers, or the vault's sources name.
    pub fn secret_names(&self) -> BTreeSet<SecretName> {
        let mut names = self.policy.secret_names();
        names.extend(self.vault.configured_names());
        names.extend(self.upstream.secret_names());
        names
    }

    /// Loads all of [`Self::secret_names`], and the credentials and stored login of every
    /// server, into the scrubber. So each is scrubbed even when this process never binds it
    /// (plain text arguments, recovery) or connects to its server (replay, a run shown).
    /// Unset secrets are skipped; any other failure refuses the path that needed it.
    fn seed_scrubber(&self) -> Result<(), GatewayError> {
        if self.seeded.get() {
            return Ok(());
        }
        let known = self
            .vault
            .known_values(&self.secret_names())
            .map_err(|(name, source)| GatewayError::Vault {
                name: name.to_string(),
                source,
            })?;
        let credentials = self
            .upstream
            .credentials(&self.vault, &known)
            .map_err(|(server, reason)| GatewayError::Credentials { server, reason })?;
        let known = known.iter().map(|(_, value)| value.expose());
        for value in known.chain(credentials.iter().map(String::as_str)) {
            self.scrubber.borrow_mut().add(value);
        }
        self.seeded.set(true);
        Ok(())
    }

    /// `text` with every secret redacted, for showing what a script put together.
    pub fn redacted(&self, text: &str) -> Result<String, GatewayError> {
        self.seed_scrubber()?;
        Ok(self.scrubber.borrow().scrub_str(text))
    }

    /// The arguments of a write a dry run held back, with secrets redacted; `None` once
    /// retention deleted them.
    pub fn held_args(&self, run: &RunId, held: &Held) -> Result<Option<Value>, GatewayError> {
        match self.blob_json(run, held.args) {
            Ok(args) => Ok(Some(args)),
            Err(GatewayError::ShreddedBlob { .. }) => Ok(None),
            Err(err) => Err(err),
        }
    }

    fn blob_json(&self, run: &RunId, blob: BlobRef) -> Result<Value, GatewayError> {
        Ok(serde_json::from_slice(&self.blob_bytes(run, blob)?)?)
    }

    fn blob_bytes(&self, run: &RunId, blob: BlobRef) -> Result<Vec<u8>, GatewayError> {
        let (run, id) = (run.clone(), blob.get());
        match self.store.borrow().get_blob(&run, blob)? {
            Some(Blob::Data(bytes)) => Ok(bytes),
            Some(Blob::Shredded) => Err(GatewayError::ShreddedBlob { run, blob: id }),
            None => Err(GatewayError::MissingBlob { run, blob: id }),
        }
    }
}

/// Logs in to `server` and stores the login in `vault`; `announce` gets the URL the user has
/// to open. Reads and logs no run, so it needs no [`Gateway`].
pub async fn login(
    servers: ServersFile,
    server: &ServerName,
    vault: &Vault,
    announce: impl FnOnce(&str),
) -> Result<(), LoginError> {
    let upstream = Upstream::new(servers.servers);
    upstream.login(server, vault, announce).await
}

/// The script every `toolweir call` run records.
const CALL_SCRIPT: &str = "tw.call(t, a)";

/// The commit time of an appended event; an error when the store wrote nothing.
fn committed_at(run: &RunId, appended: &Appended) -> Result<WallMs, GatewayError> {
    match appended {
        Appended::Recorded(event) => Ok(event.at),
        Appended::DuplicateBlocked | Appended::Repeats(_) => {
            Err(GatewayError::NotLogged(run.clone()))
        }
    }
}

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
