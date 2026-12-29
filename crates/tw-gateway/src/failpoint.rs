//! `TW_FAILPOINT=<name>` aborts the process at the named point, so crash tests can stop
//! a spawned `toolweir` between two steps of a call. Compiled out without `failpoints`.

#[derive(Debug, Clone, Copy)]
pub(crate) enum Failpoint {
    /// `Intended` is committed; nothing was sent.
    IntentCommitted,
    /// The send returned; nothing about its outcome is recorded.
    SendReturned,
    /// The reply is in hand and its blob stored; `Completed` is not committed.
    ResponseUncommitted,
    /// `TimerFired` is committed; the script has not gone on.
    TimerFired,
}

#[cfg(feature = "failpoints")]
impl Failpoint {
    const fn name(self) -> &'static str {
        match self {
            Self::IntentCommitted => "after_intent_commit",
            Self::SendReturned => "after_send",
            Self::ResponseUncommitted => "after_response_before_commit",
            Self::TimerFired => "after_timer_fired",
        }
    }
}

#[cfg(feature = "failpoints")]
pub(crate) fn hit(point: Failpoint) {
    if std::env::var("TW_FAILPOINT").as_deref() == Ok(point.name()) {
        std::process::abort();
    }
}

#[cfg(not(feature = "failpoints"))]
pub(crate) fn hit(_point: Failpoint) {}
