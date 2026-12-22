//! Wall-clock readings relative to the Unix epoch.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// A clock set before 1970 reads as the epoch: these values only stamp records, expire
/// entries and name temporary files, so none of them justifies failing the operation.
pub(crate) fn since_epoch() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}

pub(crate) fn unix_secs() -> u64 {
    since_epoch().as_secs()
}

pub(crate) fn unix_millis() -> i64 {
    i64::try_from(since_epoch().as_millis()).unwrap_or(i64::MAX)
}

pub(crate) fn unix_nanos() -> u128 {
    since_epoch().as_nanos()
}
