//! Lets a test kill sentryd between any two steps that change something outside of it. Compiled in only
//! with the feature `failpoints`, which no released build has.

/// Aborts at the step that `SENTRY_ABORT_AT` counts to, from 1.
#[cfg(feature = "failpoints")]
pub fn pass() {
    use std::sync::LazyLock;
    use std::sync::atomic::{AtomicU64, Ordering};
    static AT: LazyLock<u64> = LazyLock::new(|| {
        let at = std::env::var("SENTRY_ABORT_AT").ok();
        at.and_then(|at| at.parse().ok()).unwrap_or(0)
    });
    static STEP: AtomicU64 = AtomicU64::new(0);
    if STEP.fetch_add(1, Ordering::SeqCst) + 1 == *AT {
        std::process::abort();
    }
}

#[cfg(not(feature = "failpoints"))]
#[inline(always)]
pub fn pass() {}
