use crate::PreContext;
use std::sync::Arc;
use zeroize::Zeroizing;

use crate::error::PreCoreError;
use crate::header::{self, EnvelopeFormat};
use crate::keys::{self, key_bytes, KeyKind};
use crate::suite::{Suite, SuiteRegistry};

/// Options for [`PreEngine::load_with_options`] and
/// [`crate::MultiSuiteEngine::load`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreEngineOptions {
    /// Suite registry used to resolve suite ids. Production code keeps the
    /// default, [`SuiteRegistry::builtin`].
    pub registry: SuiteRegistry,
    /// Fresh encryption defaults to [`EnvelopeFormat::V2`]. Decryption and
    /// re-encryption accept both formats regardless of this setting.
    pub envelope_format: EnvelopeFormat,
    /// Async admission-control cap (shared across all suites of a multi-suite engine).
    pub max_concurrent_requests: usize,
}

impl Default for PreEngineOptions {
    fn default() -> Self {
        PreEngineOptions {
            registry: SuiteRegistry::builtin(),
            envelope_format: EnvelopeFormat::default(),
            max_concurrent_requests: PreEngine::DEFAULT_MAX_CONCURRENT_REQUESTS,
        }
    }
}

/// Send + Sync + Clone handle to the pure-Rust BGVrns proxy re-encryption context.
///
/// `PreContext` is natively `Send + Sync + Clone` with zero `unsafe` blocks, so
/// synchronous calls execute directly without channel serialization overhead,
/// while `_async` methods run on `tokio::task::spawn_blocking` bounded by an
/// admission semaphore.
///
/// One engine serves exactly one suite. The suite id is resolved against a
/// [`SuiteRegistry`] at load time; its status is enforced on every operation.
#[derive(Clone, Debug)]
pub struct PreEngine {
    ctx: PreContext,
    suite: Suite,
    envelope_format: EnvelopeFormat,
    async_admission: Arc<tokio::sync::Semaphore>,
}

impl PreEngine {
    pub const DEFAULT_MAX_CONCURRENT_REQUESTS: usize = 32;

    /// Load the pure-Rust BGVrns context from `context_bytes` for suite
    /// `context_version` (resolved against [`SuiteRegistry::builtin`]) with the
    /// default async concurrency limit and envelope format 2.
    ///
    /// Fails with [`PreCoreError::UnknownSuite`] or [`PreCoreError::SuiteRetired`].
    pub fn load(context_bytes: impl AsRef<[u8]>, context_version: u32) -> Result<Self, PreCoreError> {
        Self::load_with_options(context_bytes, context_version, PreEngineOptions::default())
    }

    /// Load the pure-Rust BGVrns context with an explicit async concurrency cap.
    pub fn load_with_concurrency(
        context_bytes: impl AsRef<[u8]>,
        context_version: u32,
        max_concurrent_requests: usize,
    ) -> Result<Self, PreCoreError> {
        Self::load_with_options(
            context_bytes,
            context_version,
            PreEngineOptions { max_concurrent_requests, ..PreEngineOptions::default() },
        )
    }

    /// Load the context for `suite_id` with explicit options (registry,
    /// fresh-encryption envelope format, concurrency cap).
    pub fn load_with_options(
        context_bytes: impl AsRef<[u8]>,
        suite_id: u32,
        options: PreEngineOptions,
    ) -> Result<Self, PreCoreError> {
        let admission = new_admission(options.max_concurrent_requests)?;
        Self::load_shared(context_bytes.as_ref(), suite_id, &options, admission)
    }

    pub(crate) fn load_shared(
        context_bytes: &[u8],
        suite_id: u32,
        options: &PreEngineOptions,
        async_admission: Arc<tokio::sync::Semaphore>,
    ) -> Result<Self, PreCoreError> {
        let suite = options.registry.resolve(suite_id)?;
        let ctx = PreContext::load(context_bytes)?;
        Ok(PreEngine { ctx, suite, envelope_format: options.envelope_format, async_admission })
    }

    /// Return this engine with a different envelope format for fresh encryption.
    ///
    /// The default is [`EnvelopeFormat::V2`]. Select [`EnvelopeFormat::V1`]
    /// explicitly for compatibility with legacy readers.
    pub fn with_envelope_format(mut self, format: EnvelopeFormat) -> Self {
        self.envelope_format = format;
        self
    }

    /// Envelope format used for fresh encryption.
    pub fn envelope_format(&self) -> EnvelopeFormat {
        self.envelope_format
    }

    /// The suite (id and status) this engine serves.
    pub fn suite(&self) -> Suite {
        self.suite
    }

    /// The suite id stamped into every KEM blob produced by this engine.
    pub fn suite_id(&self) -> u32 {
        self.suite.id()
    }

    /// The context version stamped into every KEM blob produced by this engine.
    /// Alias of [`PreEngine::suite_id`].
    pub fn context_version(&self) -> u32 {
        self.suite.id()
    }

    pub(crate) fn admission(&self) -> &Arc<tokio::sync::Semaphore> {
        &self.async_admission
    }

    pub(crate) async fn acquire_async_admission(&self) -> Result<tokio::sync::OwnedSemaphorePermit, PreCoreError> {
        acquire_admission(&self.async_admission).await
    }

    /// Generate a fresh keypair with the secret key wrapped in [`Zeroizing`].
    pub fn keygen_zeroizing(&self) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), PreCoreError> {
        self.suite.ensure_usable()?;
        Ok(self.ctx.keygen_zeroizing()?)
    }

    /// Generate a suite-tagged (secret, public) pair. The secret is wiped on drop.
    pub fn keygen_tagged(&self) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), PreCoreError> {
        let (sk, pk) = self.keygen_zeroizing()?;
        Ok((Zeroizing::new(keys::tag(self.suite_id(), &sk)), keys::tag(self.suite_id(), &pk)))
    }

    /// Generate a fresh keypair. Returns `(secret_key_bytes, public_key_bytes)`.
    pub fn keygen(&self) -> Result<(Vec<u8>, Vec<u8>), PreCoreError> {
        self.suite.ensure_usable()?;
        Ok(self.ctx.keygen()?)
    }

    /// Async counterpart to [`PreEngine::keygen_zeroizing`].
    pub async fn keygen_zeroizing_async(&self) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), PreCoreError> {
        self.suite.ensure_usable()?;
        let permit = self.acquire_async_admission().await?;
        let ctx = self.ctx.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            ctx.keygen_zeroizing().map_err(PreCoreError::from)
        })
        .await
        .map_err(|e| PreCoreError::Engine(format!("crypto task failed: {e}")))?
    }

    /// Async counterpart to [`PreEngine::keygen`].
    pub async fn keygen_async(&self) -> Result<(Vec<u8>, Vec<u8>), PreCoreError> {
        let (mut sk, pk) = self.keygen_zeroizing_async().await?;
        Ok((std::mem::take(&mut *sk), pk))
    }

    /// Generate a re-encryption key from `sk_from` → the owner of `pk_to`.
    pub fn rekey_gen(&self, sk_from: &[u8], pk_to: &[u8]) -> Result<Vec<u8>, PreCoreError> {
        self.suite.ensure_usable()?;
        let suite = self.suite_id();
        let rk = self
            .ctx
            .rekey_gen(key_bytes(sk_from, suite, KeyKind::Secret)?, key_bytes(pk_to, suite, KeyKind::Public)?)?;
        Ok(if keys::is_tagged(sk_from) || keys::is_tagged(pk_to) { keys::tag(suite, &rk) } else { rk })
    }

    /// Async counterpart to [`PreEngine::rekey_gen`].
    pub async fn rekey_gen_async(&self, sk_from: Vec<u8>, pk_to: Vec<u8>) -> Result<Vec<u8>, PreCoreError> {
        // Wrap secret key in Zeroizing before awaiting so cancellation still wipes it.
        let sk_from = Zeroizing::new(sk_from);
        self.suite.ensure_usable()?;
        let permit = self.acquire_async_admission().await?;
        let engine = self.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            engine.rekey_gen(&sk_from, &pk_to)
        })
        .await
        .map_err(|e| PreCoreError::Engine(format!("crypto task failed: {e}")))?
    }

    /// Encrypt a 32-byte DEK under `pk`, returning a header-wrapped KEM blob (hop 0)
    /// in this engine's [`EnvelopeFormat`].
    ///
    /// Fails with [`PreCoreError::SuiteDecryptOnly`] unless the suite is active.
    pub fn kem_encrypt(&self, dek: &[u8; 32], pk: &[u8]) -> Result<Vec<u8>, PreCoreError> {
        self.suite.ensure_fresh_encryption()?;
        let ct = self.ctx.kem_encrypt(dek, key_bytes(pk, self.suite_id(), KeyKind::Public)?)?;
        Ok(header::wrap_fresh_with_format(&ct, self.envelope_format, self.suite.id()))
    }

    /// Async counterpart to [`PreEngine::kem_encrypt`] accepting a [`Zeroizing`] DEK.
    pub async fn kem_encrypt_zeroizing_async(
        &self,
        dek: Zeroizing<[u8; 32]>,
        pk: Vec<u8>,
    ) -> Result<Vec<u8>, PreCoreError> {
        self.suite.ensure_fresh_encryption()?;
        let permit = self.acquire_async_admission().await?;
        let engine = self.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            engine.kem_encrypt(&dek, &pk)
        })
        .await
        .map_err(|e| PreCoreError::Engine(format!("crypto task failed: {e}")))?
    }

    /// Async counterpart to [`PreEngine::kem_encrypt`].
    pub async fn kem_encrypt_async(&self, dek: [u8; 32], pk: Vec<u8>) -> Result<Vec<u8>, PreCoreError> {
        // Wrap DEK in Zeroizing before awaiting so cancellation still wipes it.
        let dek = Zeroizing::new(dek);
        self.kem_encrypt_zeroizing_async(dek, pk).await
    }

    /// Re-encrypt a KEM blob with `eval_key` (one hop). ModReduce is applied
    /// automatically on intermediate hops; the final hop preserves the last tower.
    /// The output keeps the input's envelope format and suite id.
    pub fn kem_re_encrypt(&self, blob: &[u8], eval_key: &[u8]) -> Result<Vec<u8>, PreCoreError> {
        self.suite.ensure_usable()?;
        let (inner, next) = header::prepare_hop(blob, self.suite.id())?;
        let mod_reduce = next.hop_count < header::MAX_HOPS;
        let out = self
            .ctx
            .kem_re_encrypt(&inner, key_bytes(eval_key, self.suite_id(), KeyKind::Rekey)?, mod_reduce)?;
        Ok(header::encode(next, &out))
    }

    /// Async counterpart to [`PreEngine::kem_re_encrypt`].
    pub async fn kem_re_encrypt_async(&self, blob: Vec<u8>, eval_key: Vec<u8>) -> Result<Vec<u8>, PreCoreError> {
        self.suite.ensure_usable()?;
        let permit = self.acquire_async_admission().await?;
        let engine = self.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            engine.kem_re_encrypt(&blob, &eval_key)
        })
        .await
        .map_err(|e| PreCoreError::Engine(format!("crypto task failed: {e}")))?
    }

    /// Decrypt a KEM blob (at any hop depth) with `sk`, recovering the 32-byte DEK.
    /// This is a raw KEM operation. Never return the DEK to an untrusted caller.
    /// Use [`crate::hybrid::hybrid_decrypt`] for authenticated document reads.
    #[cfg(test)]
    pub(crate) fn kem_decrypt(&self, blob: &[u8], sk: &[u8]) -> Result<[u8; 32], PreCoreError> {
        let dek = self.kem_decrypt_zeroizing(blob, sk)?;
        Ok(*dek)
    }

    /// Decrypt a KEM blob into a [`Zeroizing`] 32-byte DEK wrapper.
    ///
    /// Accepts envelope formats 1 and 2. The header's suite id must equal this
    /// engine's suite ([`PreCoreError::ContextVersionMismatch`] otherwise).
    pub(crate) fn kem_decrypt_zeroizing(&self, blob: &[u8], sk: &[u8]) -> Result<Zeroizing<[u8; 32]>, PreCoreError> {
        self.suite.ensure_usable()?;
        let (h, inner) = header::parse(blob)?;
        if h.context_version != self.suite.id() {
            return Err(PreCoreError::ContextVersionMismatch { expected: self.suite.id(), found: h.context_version });
        }
        Ok(self
            .ctx
            .kem_decrypt_zeroizing(inner, key_bytes(sk, self.suite_id(), KeyKind::Secret)?)?)
    }

    /// Async counterpart to [`PreEngine::kem_decrypt`].
    #[cfg(test)]
    pub(crate) async fn kem_decrypt_async(&self, blob: Vec<u8>, sk: Vec<u8>) -> Result<[u8; 32], PreCoreError> {
        let dek = self.kem_decrypt_zeroizing_async(blob, sk).await?;
        Ok(*dek)
    }

    /// Async counterpart to [`PreEngine::kem_decrypt_zeroizing`].
    #[cfg(test)]
    pub(crate) async fn kem_decrypt_zeroizing_async(
        &self,
        blob: Vec<u8>,
        sk: Vec<u8>,
    ) -> Result<Zeroizing<[u8; 32]>, PreCoreError> {
        // Wrap secret key in Zeroizing before awaiting so cancellation still wipes it.
        let sk = Zeroizing::new(sk);
        self.suite.ensure_usable()?;
        let permit = self.acquire_async_admission().await?;
        let engine = self.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            engine.kem_decrypt_zeroizing(&blob, &sk)
        })
        .await
        .map_err(|e| PreCoreError::Engine(format!("crypto task failed: {e}")))?
    }
}

pub(crate) fn new_admission(max_concurrent_requests: usize) -> Result<Arc<tokio::sync::Semaphore>, PreCoreError> {
    let max = tokio::sync::Semaphore::MAX_PERMITS;
    if !(1..=max).contains(&max_concurrent_requests) {
        return Err(PreCoreError::InvalidConcurrency { requested: max_concurrent_requests, max });
    }
    Ok(Arc::new(tokio::sync::Semaphore::new(max_concurrent_requests)))
}

pub(crate) async fn acquire_admission(
    admission: &Arc<tokio::sync::Semaphore>,
) -> Result<tokio::sync::OwnedSemaphorePermit, PreCoreError> {
    admission
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| PreCoreError::Engine("crypto admission gate closed".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::suite::SuiteStatus;
    use crate::{params::SYSTEM_PARAMS, PreContext};

    fn engine() -> PreEngine {
        PreEngine::load(PreContext::generate(&SYSTEM_PARAMS).unwrap(), 1).unwrap()
    }

    fn _assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn cancelled_async_calls_hold_admission_until_blocking_work_finishes() {
        use std::future::Future;
        use std::pin::Pin;
        use std::task::{Context, Poll, Waker};

        let eng = engine();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let permits_after_cancel = runtime.block_on(async {
            // Occupy the only blocking worker, making cancellation deterministic:
            // each real crypto call is queued but cannot finish before we drop it.
            let blocker = tokio::task::spawn_blocking(move || {
                started_tx.send(()).unwrap();
                release_rx.recv().unwrap();
            });
            started_rx.recv().unwrap();
            let mut calls: Vec<Pin<Box<dyn Future<Output = ()>>>> = vec![
                Box::pin(async {
                    let _ = eng.keygen_async().await;
                }),
                Box::pin(async {
                    let _ = eng.rekey_gen_async(vec![], vec![]).await;
                }),
                Box::pin(async {
                    let _ = eng.kem_encrypt_async([0; 32], vec![]).await;
                }),
                Box::pin(async {
                    let _ = eng.kem_re_encrypt_async(vec![], vec![]).await;
                }),
                Box::pin(async {
                    let _ = eng.kem_decrypt_async(vec![], vec![]).await;
                }),
            ];
            let mut cx = Context::from_waker(Waker::noop());
            for call in &mut calls {
                assert!(matches!(call.as_mut().poll(&mut cx), Poll::Pending));
            }
            drop(calls);
            let available = eng.async_admission.available_permits();
            release_tx.send(()).unwrap();
            blocker.await.unwrap();
            available
        });
        // Dropping the runtime joins the queued blocking jobs, including failures.
        drop(runtime);
        assert_eq!(permits_after_cancel, PreEngine::DEFAULT_MAX_CONCURRENT_REQUESTS - 5);
        assert_eq!(eng.async_admission.available_permits(), PreEngine::DEFAULT_MAX_CONCURRENT_REQUESTS);
    }

    #[test]
    fn load_checks_both_concurrency_bounds() {
        let bytes = crate::generate_context_bytes().unwrap();
        assert!(PreEngine::load(bytes.as_slice(), 1).is_ok());
        assert!(PreEngine::load_with_concurrency(&bytes, 1, 0).is_err());
        let max = tokio::sync::Semaphore::MAX_PERMITS;
        assert!(PreEngine::load_with_concurrency(&bytes, 1, 1).is_ok());
        assert!(PreEngine::load_with_concurrency(&bytes, 1, max).is_ok());
        assert!(PreEngine::load_with_concurrency(&bytes, 1, max + 1).is_err());
    }

    #[test]
    fn load_resolves_suite_against_registry() {
        let bytes = crate::generate_context_bytes().unwrap();
        assert!(matches!(PreEngine::load(&bytes, 2), Err(PreCoreError::UnknownSuite(2))));
        assert!(matches!(PreEngine::load(&bytes, 0), Err(PreCoreError::UnknownSuite(0))));
        let retired = PreEngineOptions {
            registry: SuiteRegistry::for_testing([(1, SuiteStatus::Retired)]).unwrap(),
            ..PreEngineOptions::default()
        };
        assert!(matches!(PreEngine::load_with_options(&bytes, 1, retired), Err(PreCoreError::SuiteRetired(1))));
        // Unknown suites fail before the context bytes are even parsed.
        assert!(matches!(PreEngine::load([0u8; 4], 99), Err(PreCoreError::UnknownSuite(99))));
    }

    #[test]
    fn engine_is_send_sync() {
        _assert_send_sync::<PreEngine>();
    }

    #[test]
    fn concurrent_calls_from_many_threads() {
        let eng = engine();
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let e = eng.clone();
                std::thread::spawn(move || {
                    e.keygen().unwrap();
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
    }

    #[test]
    fn third_hop_rejected_through_engine() {
        let eng = engine();
        let (sk_u, pk_u) = eng.keygen().unwrap();
        let (sk_o, pk_o) = eng.keygen().unwrap();
        let (sk_e, pk_e) = eng.keygen().unwrap();
        let rk_uo = eng.rekey_gen(&sk_u, &pk_o).unwrap();
        let rk_oe = eng.rekey_gen(&sk_o, &pk_e).unwrap();
        let blob0 = eng.kem_encrypt(&[5u8; 32], &pk_u).unwrap();
        let blob1 = eng.kem_re_encrypt(&blob0, &rk_uo).unwrap();
        let blob2 = eng.kem_re_encrypt(&blob1, &rk_oe).unwrap();

        // Verify the 2-hop path decrypts correctly before attempting the 3rd hop.
        assert_eq!(
            eng.kem_decrypt(&blob2, &sk_e).unwrap(),
            [5u8; 32],
            "2-hop re-encryption must recover the original DEK"
        );

        // A 3rd hop must be refused by the header guard.
        let extra = eng.rekey_gen(&sk_e, &pk_u).unwrap();
        assert!(
            matches!(eng.kem_re_encrypt(&blob2, &extra), Err(PreCoreError::UnsupportedHopCount(2))),
            "3rd hop must be rejected with UnsupportedHopCount(2)"
        );
    }

    #[test]
    fn kem_decrypt_rejects_context_version_mismatch() {
        let ctx_bytes = PreContext::generate(&SYSTEM_PARAMS).unwrap();
        let options = PreEngineOptions {
            registry: SuiteRegistry::for_testing([(1, SuiteStatus::Active), (2, SuiteStatus::Active)]).unwrap(),
            ..PreEngineOptions::default()
        };
        let eng_v1 = PreEngine::load(&ctx_bytes, 1).unwrap();
        let eng_v2 = PreEngine::load_with_options(&ctx_bytes, 2, options).unwrap();
        let (sk, pk) = eng_v1.keygen().unwrap();
        let blob_v1 = eng_v1.kem_encrypt(&[7u8; 32], &pk).unwrap();
        assert!(matches!(
            eng_v2.kem_decrypt(&blob_v1, &sk),
            Err(PreCoreError::ContextVersionMismatch { expected: 2, found: 1 })
        ));
    }

    #[test]
    fn generated_context_bytes_load_into_engine() {
        let bytes = crate::generate_context_bytes().expect("generate");
        assert!(!bytes.is_empty());
        let eng = PreEngine::load(&bytes, 1).expect("load");
        assert_eq!(eng.context_version(), 1);
        assert_eq!(eng.suite_id(), 1);
        assert_eq!(eng.envelope_format(), EnvelopeFormat::V2);
        // round-trips a keypair → proves the context is usable
        let (sk, pk) = eng.keygen().unwrap();
        let blob = eng.kem_encrypt(&[9u8; 32], &pk).unwrap();
        assert_eq!(blob[2], 2);
        assert_eq!(eng.kem_decrypt(&blob, &sk).unwrap(), [9u8; 32]);
    }
}
