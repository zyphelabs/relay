use crate::PreContext;
use std::fmt;
#[cfg(feature = "async")]
use std::future::Future;
use std::sync::Arc;
use zeroize::Zeroizing;

use crate::admission::Admission;
use crate::error::PreCoreError;
use crate::header::{self, EnvelopeFormat, KemHeader};
use crate::keys::{self, key_bytes, KeyKind};
use crate::scheme::EvalKey;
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
    /// `_async` operations running at once, shared across all suites of a
    /// multi-suite engine. Unused without the `async` feature.
    pub max_concurrent_requests: usize,
    /// `_async` operations allowed to wait for a running slot, on top of
    /// `max_concurrent_requests`. Further calls fail with [`PreCoreError::Busy`].
    /// Waiting calls keep their input in memory, about 3.6 MB for a
    /// re-encryption. Zero disables queueing.
    pub max_queued_requests: usize,
}

impl Default for PreEngineOptions {
    fn default() -> Self {
        PreEngineOptions {
            registry: SuiteRegistry::builtin(),
            envelope_format: EnvelopeFormat::default(),
            max_concurrent_requests: PreEngine::DEFAULT_MAX_CONCURRENT_REQUESTS,
            max_queued_requests: PreEngine::DEFAULT_MAX_QUEUED_REQUESTS,
        }
    }
}

/// A validated re-encryption key for repeated hops, from [`PreEngine::load_rekey`].
///
/// Parsing a serialized rekey takes a sizeable share of a hop. A proxy that
/// serves many envelopes for one delegation can parse it once. `Clone` is cheap.
/// The key material is wiped when the last clone is dropped.
#[derive(Clone)]
pub struct Rekey {
    suite_id: u32,
    key: Arc<EvalKey>,
}

impl Rekey {
    /// The suite this rekey was loaded for.
    pub fn suite_id(&self) -> u32 {
        self.suite_id
    }
}

impl fmt::Debug for Rekey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Rekey")
            .field("suite_id", &self.suite_id)
            .finish_non_exhaustive()
    }
}

/// Send + Sync + Clone handle to the pure-Rust BGVrns proxy re-encryption context.
///
/// `PreContext` is natively `Send + Sync + Clone` with zero `unsafe` blocks, so
/// synchronous calls execute directly without channel serialization overhead,
/// while `_async` methods (feature `async`, on by default) run on
/// `tokio::task::spawn_blocking` with bounded concurrency and a bounded queue.
///
/// One engine serves exactly one suite. The suite id is resolved against a
/// [`SuiteRegistry`] at load time; its status is enforced on every operation.
#[derive(Clone, Debug)]
pub struct PreEngine {
    ctx: PreContext,
    suite: Suite,
    envelope_format: EnvelopeFormat,
    #[cfg_attr(not(feature = "async"), allow(dead_code))]
    admission: Admission,
}

impl PreEngine {
    pub const DEFAULT_MAX_CONCURRENT_REQUESTS: usize = 32;
    /// With [`Self::DEFAULT_MAX_CONCURRENT_REQUESTS`] running, a full queue of
    /// re-encryptions holds about 580 MB of input. Lower it on small hosts.
    pub const DEFAULT_MAX_QUEUED_REQUESTS: usize = 128;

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
        let admission = Admission::new(options.max_concurrent_requests, options.max_queued_requests)?;
        Self::load_shared(context_bytes.as_ref(), suite_id, &options, admission)
    }

    pub(crate) fn load_shared(
        context_bytes: &[u8],
        suite_id: u32,
        options: &PreEngineOptions,
        admission: Admission,
    ) -> Result<Self, PreCoreError> {
        let suite = options.registry.resolve(suite_id)?;
        let ctx = PreContext::load(context_bytes)?;
        Ok(PreEngine { ctx, suite, envelope_format: options.envelope_format, admission })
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

    #[cfg(feature = "async")]
    pub(crate) fn admission(&self) -> &Admission {
        &self.admission
    }

    /// Refuse retired suites and blobs that belong to another suite.
    pub(crate) fn ensure_reads(&self, h: &KemHeader) -> Result<(), PreCoreError> {
        self.suite.ensure_usable()?;
        self.ensure_same_suite(h.context_version)
    }

    fn ensure_same_suite(&self, found: u32) -> Result<(), PreCoreError> {
        if found != self.suite.id() {
            return Err(PreCoreError::ContextVersionMismatch { expected: self.suite.id(), found });
        }
        Ok(())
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
    #[cfg(feature = "async")]
    pub async fn keygen_zeroizing_async(&self) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), PreCoreError> {
        self.suite.ensure_usable()?;
        let engine = self.clone();
        self.admission.run(move || engine.keygen_zeroizing()).await
    }

    /// Async counterpart to [`PreEngine::keygen`].
    #[cfg(feature = "async")]
    pub async fn keygen_async(&self) -> Result<(Vec<u8>, Vec<u8>), PreCoreError> {
        let (mut sk, pk) = self.keygen_zeroizing_async().await?;
        Ok((std::mem::take(&mut *sk), pk))
    }

    /// Generate a re-encryption key from `sk_from` → the owner of `pk_to`.
    /// The key is a sensitive capability, wiped on drop.
    pub fn rekey_gen(&self, sk_from: &[u8], pk_to: &[u8]) -> Result<Zeroizing<Vec<u8>>, PreCoreError> {
        self.suite.ensure_usable()?;
        let suite = self.suite_id();
        let rk = Zeroizing::new(
            self.ctx
                .rekey_gen(key_bytes(sk_from, suite, KeyKind::Secret)?, key_bytes(pk_to, suite, KeyKind::Public)?)?,
        );
        let tagged = keys::is_tagged(sk_from) || keys::is_tagged(pk_to);
        Ok(if tagged { Zeroizing::new(keys::tag(suite, &rk)) } else { rk })
    }

    /// Async counterpart to [`PreEngine::rekey_gen`]. `sk_from` is wiped on every
    /// path, including a future that is never polled.
    #[cfg(feature = "async")]
    pub fn rekey_gen_async(
        &self,
        sk_from: impl Into<Zeroizing<Vec<u8>>>,
        pk_to: Vec<u8>,
    ) -> impl Future<Output = Result<Zeroizing<Vec<u8>>, PreCoreError>> + Send + '_ {
        // Not an `async fn`: its body would only wrap the secret at the first poll.
        let sk_from = sk_from.into();
        async move {
            self.suite.ensure_usable()?;
            let engine = self.clone();
            self.admission.run(move || engine.rekey_gen(&sk_from, &pk_to)).await
        }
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
    #[cfg(feature = "async")]
    pub async fn kem_encrypt_zeroizing_async(
        &self,
        dek: Zeroizing<[u8; 32]>,
        pk: Vec<u8>,
    ) -> Result<Vec<u8>, PreCoreError> {
        self.suite.ensure_fresh_encryption()?;
        let engine = self.clone();
        self.admission.run(move || engine.kem_encrypt(&dek, &pk)).await
    }

    /// Async counterpart to [`PreEngine::kem_encrypt`].
    #[cfg(feature = "async")]
    pub fn kem_encrypt_async(
        &self,
        dek: [u8; 32],
        pk: Vec<u8>,
    ) -> impl Future<Output = Result<Vec<u8>, PreCoreError>> + Send + '_ {
        self.kem_encrypt_zeroizing_async(Zeroizing::new(dek), pk)
    }

    /// Re-encrypt a KEM blob with `eval_key` (one hop). ModReduce is applied
    /// automatically on intermediate hops; the final hop preserves the last tower.
    /// The output keeps the input's envelope format and suite id.
    pub fn kem_re_encrypt(&self, blob: &[u8], eval_key: &[u8]) -> Result<Vec<u8>, PreCoreError> {
        self.suite.ensure_usable()?;
        // Reject a bad header before parsing megabytes of key.
        header::next_hop(blob, self.suite.id())?;
        self.kem_re_encrypt_with(blob, &self.load_rekey(eval_key)?)
    }

    /// Parse and validate a serialized rekey for use with
    /// [`PreEngine::kem_re_encrypt_with`]. As with every untagged key, an untagged
    /// rekey is assumed to belong to this engine's suite.
    pub fn load_rekey(&self, eval_key: &[u8]) -> Result<Rekey, PreCoreError> {
        self.suite.ensure_usable()?;
        let suite_id = self.suite_id();
        let key = self.ctx.load_eval_key(key_bytes(eval_key, suite_id, KeyKind::Rekey)?)?;
        Ok(Rekey { suite_id, key: Arc::new(key) })
    }

    /// Async counterpart to [`PreEngine::load_rekey`]. `eval_key` is wiped on every
    /// path, including a future that is never polled.
    #[cfg(feature = "async")]
    pub fn load_rekey_async(
        &self,
        eval_key: impl Into<Zeroizing<Vec<u8>>>,
    ) -> impl Future<Output = Result<Rekey, PreCoreError>> + Send + '_ {
        let eval_key = eval_key.into();
        async move {
            self.suite.ensure_usable()?;
            let engine = self.clone();
            self.admission.run(move || engine.load_rekey(&eval_key)).await
        }
    }

    /// [`PreEngine::kem_re_encrypt`] with an already parsed [`Rekey`].
    pub fn kem_re_encrypt_with(&self, blob: &[u8], rekey: &Rekey) -> Result<Vec<u8>, PreCoreError> {
        self.suite.ensure_usable()?;
        let (inner, next) = header::next_hop(blob, self.suite.id())?;
        self.ensure_same_suite(rekey.suite_id)?;
        let mod_reduce = next.hop_count < header::MAX_HOPS;
        let out = self.ctx.kem_re_encrypt(inner, &rekey.key, mod_reduce)?;
        Ok(header::encode(next, &out))
    }

    /// Async counterpart to [`PreEngine::kem_re_encrypt_with`].
    #[cfg(feature = "async")]
    pub async fn kem_re_encrypt_with_async(&self, blob: Vec<u8>, rekey: Rekey) -> Result<Vec<u8>, PreCoreError> {
        self.suite.ensure_usable()?;
        let engine = self.clone();
        self.admission.run(move || engine.kem_re_encrypt_with(&blob, &rekey)).await
    }

    /// Async counterpart to [`PreEngine::kem_re_encrypt`]. The rekey is wiped on
    /// every path, including a future that is never polled.
    #[cfg(feature = "async")]
    pub fn kem_re_encrypt_async(
        &self,
        blob: Vec<u8>,
        eval_key: impl Into<Zeroizing<Vec<u8>>>,
    ) -> impl Future<Output = Result<Vec<u8>, PreCoreError>> + Send + '_ {
        let eval_key = eval_key.into();
        async move {
            self.suite.ensure_usable()?;
            let engine = self.clone();
            self.admission.run(move || engine.kem_re_encrypt(&blob, &eval_key)).await
        }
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
        let (h, inner) = header::parse(blob)?;
        self.ensure_reads(&h)?;
        Ok(self
            .ctx
            .kem_decrypt_zeroizing(inner, key_bytes(sk, self.suite_id(), KeyKind::Secret)?)?)
    }

    /// Async counterpart to [`PreEngine::kem_decrypt`].
    #[cfg(all(test, feature = "async"))]
    pub(crate) async fn kem_decrypt_async(&self, blob: Vec<u8>, sk: Vec<u8>) -> Result<[u8; 32], PreCoreError> {
        let dek = self.kem_decrypt_zeroizing_async(blob, sk).await?;
        Ok(*dek)
    }

    /// Async counterpart to [`PreEngine::kem_decrypt_zeroizing`].
    #[cfg(all(test, feature = "async"))]
    pub(crate) async fn kem_decrypt_zeroizing_async(
        &self,
        blob: Vec<u8>,
        sk: Vec<u8>,
    ) -> Result<Zeroizing<[u8; 32]>, PreCoreError> {
        // Wrap secret key in Zeroizing before awaiting so cancellation still wipes it.
        let sk = Zeroizing::new(sk);
        self.suite.ensure_usable()?;
        let engine = self.clone();
        self.admission.run(move || engine.kem_decrypt_zeroizing(&blob, &sk)).await
    }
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

    #[cfg(feature = "async")]
    #[test]
    fn cancelled_async_calls_hold_admission_until_blocking_work_finishes() {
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
            let available = eng.admission.available();
            release_tx.send(()).unwrap();
            blocker.await.unwrap();
            available
        });
        // Dropping the runtime joins the queued blocking jobs, including failures.
        drop(runtime);
        let running = PreEngine::DEFAULT_MAX_CONCURRENT_REQUESTS;
        let admitted = running + PreEngine::DEFAULT_MAX_QUEUED_REQUESTS;
        assert_eq!(permits_after_cancel, (running - 5, admitted - 5));
        assert_eq!(eng.admission.available(), (running, admitted));
    }

    #[cfg(feature = "async")]
    #[test]
    fn full_queue_sheds_load_and_cancelled_waiters_free_their_place() {
        use std::task::{Context, Poll, Waker};

        let bytes = crate::generate_context_bytes().unwrap();
        let options =
            PreEngineOptions { max_concurrent_requests: 1, max_queued_requests: 1, ..PreEngineOptions::default() };
        let eng = PreEngine::load_with_options(&bytes, 1, options).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        runtime.block_on(async {
            // Occupy the only blocking worker so `running` cannot finish early.
            let blocker = tokio::task::spawn_blocking(move || release_rx.recv().unwrap());
            let mut cx = Context::from_waker(Waker::noop());
            let mut running = Box::pin(eng.keygen_async());
            assert!(running.as_mut().poll(&mut cx).is_pending());
            assert_eq!(eng.admission.available(), (0, 1));
            for _ in 0..2 {
                let mut waiting = Box::pin(eng.keygen_async());
                assert!(waiting.as_mut().poll(&mut cx).is_pending());
                let refused = Box::pin(eng.kem_re_encrypt_async(vec![], vec![])).as_mut().poll(&mut cx);
                assert!(matches!(refused, Poll::Ready(Err(PreCoreError::Busy))));
                // Cancelling the waiter lets the next iteration queue again.
                drop(waiting);
                assert_eq!(eng.admission.available(), (0, 1));
            }
            let next = eng.keygen_async();
            release_tx.send(()).unwrap();
            blocker.await.unwrap();
            assert!(running.await.is_ok());
            assert!(next.await.is_ok());
        });
        assert_eq!(eng.admission.available(), (1, 2));
    }

    #[cfg(feature = "async")]
    #[test]
    fn secrets_are_wrapped_before_the_first_poll() {
        use crate::hybrid::{hybrid_decrypt_async, hybrid_encrypt_async, HybridCiphertext};
        use std::cell::Cell;

        // Records when an argument moves into its wiping buffer.
        struct Probe<'a>(&'a Cell<usize>);
        impl From<Probe<'_>> for Zeroizing<Vec<u8>> {
            fn from(probe: Probe<'_>) -> Self {
                probe.0.set(probe.0.get() + 1);
                Zeroizing::new(vec![1])
            }
        }
        let eng = engine();
        let multi =
            crate::MultiSuiteEngine::load([(1, crate::generate_context_bytes().unwrap())], 1, Default::default())
                .unwrap();
        let body = crate::dem::DemCiphertext { nonce: [0; 24], ciphertext: vec![] };
        let wrapped = Cell::new(0);
        drop(eng.rekey_gen_async(Probe(&wrapped), vec![]));
        drop(eng.load_rekey_async(Probe(&wrapped)));
        drop(multi.load_rekey_async(Probe(&wrapped)));
        drop(eng.kem_re_encrypt_async(vec![], Probe(&wrapped)));
        drop(multi.kem_re_encrypt_async(vec![], Probe(&wrapped)));
        drop(hybrid_encrypt_async(eng.clone(), vec![], Probe(&wrapped), vec![]));
        drop(hybrid_decrypt_async(eng, Probe(&wrapped), HybridCiphertext { kem: vec![], dem: body }, vec![]));
        assert_eq!(wrapped.get(), 7);
    }

    #[test]
    fn parsed_rekey_is_reusable_and_bound_to_its_suite() {
        let bytes = crate::generate_context_bytes().unwrap();
        let options = PreEngineOptions {
            registry: SuiteRegistry::for_testing([(1, SuiteStatus::Active), (2, SuiteStatus::Active)]).unwrap(),
            ..PreEngineOptions::default()
        };
        let eng = engine();
        let other = PreEngine::load_with_options(&bytes, 2, options).unwrap();
        let (sk_a, pk_a) = eng.keygen_tagged().unwrap();
        let (sk_b, pk_b) = eng.keygen_tagged().unwrap();
        let raw = eng.rekey_gen(&sk_a, &pk_b).unwrap();
        let rekey = eng.load_rekey(&raw).unwrap();
        assert_eq!(format!("{rekey:?}"), "Rekey { suite_id: 1, .. }");
        for dek in [[1u8; 32], [2; 32]] {
            let hop = eng.kem_re_encrypt_with(&eng.kem_encrypt(&dek, &pk_a).unwrap(), &rekey).unwrap();
            assert_eq!(eng.kem_decrypt(&hop, &sk_b).unwrap(), dek);
        }
        assert!(matches!(eng.load_rekey(&pk_a), Err(PreCoreError::InvalidKeyMaterial)));
        assert!(matches!(other.load_rekey(&raw), Err(PreCoreError::ContextVersionMismatch { expected: 2, found: 1 })));
        let (_, pk) = other.keygen().unwrap();
        let foreign = other.kem_encrypt(&[3; 32], &pk).unwrap();
        assert!(matches!(
            other.kem_re_encrypt_with(&foreign, &rekey),
            Err(PreCoreError::ContextVersionMismatch { expected: 2, found: 1 })
        ));
    }

    #[test]
    #[cfg(feature = "async")]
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
