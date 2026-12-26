//! Admission control for the `_async` methods: a cap on running operations and
//! a cap on operations waiting for their turn.
use crate::error::PreCoreError;

#[cfg(feature = "async")]
pub use bounded::Admission;
#[cfg(not(feature = "async"))]
pub use disabled::Admission;

#[cfg(feature = "async")]
mod bounded {
    use super::PreCoreError;
    use std::sync::Arc;
    use tokio::sync::{OwnedSemaphorePermit, Semaphore};

    /// Shared by every clone of an engine and by all suites of a multi-suite engine.
    #[derive(Clone, Debug)]
    pub struct Admission {
        /// One permit per running operation.
        running: Arc<Semaphore>,
        /// One permit per admitted operation, running or waiting.
        admitted: Arc<Semaphore>,
    }

    /// Held until the blocking work ends, even when its future was dropped.
    struct Permit {
        _running: OwnedSemaphorePermit,
        _admitted: OwnedSemaphorePermit,
    }

    impl Admission {
        pub(crate) fn new(max_concurrent: usize, max_queued: usize) -> Result<Self, PreCoreError> {
            let max = Semaphore::MAX_PERMITS;
            if !(1..=max).contains(&max_concurrent) {
                return Err(PreCoreError::InvalidConcurrency { requested: max_concurrent, max });
            }
            Ok(Self {
                running: Arc::new(Semaphore::new(max_concurrent)),
                admitted: Arc::new(Semaphore::new(max_concurrent.saturating_add(max_queued).min(max))),
            })
        }

        /// Fail with [`PreCoreError::Busy`] when the queue is full, otherwise wait
        /// for a running slot. Dropping the future gives its place back.
        async fn acquire(&self) -> Result<Permit, PreCoreError> {
            let admitted = self.admitted.clone().try_acquire_owned().map_err(|_| PreCoreError::Busy)?;
            let running = self
                .running
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| PreCoreError::Engine("crypto admission gate closed".into()))?;
            Ok(Permit { _running: running, _admitted: admitted })
        }

        /// Run `work` on Tokio's blocking pool once admitted. Secrets captured by
        /// `work` are dropped with it, also when the caller cancels while waiting.
        pub(crate) async fn run<T, F>(&self, work: F) -> Result<T, PreCoreError>
        where
            T: Send + 'static,
            F: FnOnce() -> Result<T, PreCoreError> + Send + 'static,
        {
            let permit = self.acquire().await?;
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                work()
            })
            .await
            .map_err(|e| PreCoreError::Engine(format!("crypto task failed: {e}")))?
        }

        #[cfg(test)]
        pub(crate) fn available(&self) -> (usize, usize) {
            (self.running.available_permits(), self.admitted.available_permits())
        }

        #[cfg(test)]
        pub(crate) fn shares_state_with(&self, other: &Self) -> bool {
            Arc::ptr_eq(&self.running, &other.running) && Arc::ptr_eq(&self.admitted, &other.admitted)
        }
    }
}

#[cfg(not(feature = "async"))]
mod disabled {
    use super::PreCoreError;

    /// Without the `async` feature nothing is queued, so the caps are unused.
    #[derive(Clone, Debug)]
    pub struct Admission;

    impl Admission {
        pub(crate) fn new(_max_concurrent: usize, _max_queued: usize) -> Result<Self, PreCoreError> {
            Ok(Self)
        }
    }
}
