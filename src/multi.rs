//! Several single-suite engines behind one handle, for reading old-suite
//! ciphertexts while writing new-suite ciphertexts during a migration.

use std::collections::BTreeMap;
#[cfg(feature = "async")]
use std::future::Future;
use std::sync::Arc;

use zeroize::Zeroizing;

use crate::admission::Admission;
use crate::engine::{PreEngine, PreEngineOptions, Rekey};
use crate::error::PreCoreError;
use crate::header::{self, EnvelopeFormat};
use crate::keys::{self, SuiteKey};

/// Holds one [`PreEngine`] per loaded suite and a designated *current* suite.
///
/// - Fresh encryption ([`MultiSuiteEngine::kem_encrypt`], `hybrid_encrypt*`) uses
///   the current suite, which must be [`crate::SuiteStatus::Active`]
///   ([`PreCoreError::SuiteDecryptOnly`] otherwise).
/// - Decryption and re-encryption dispatch on the suite id in the blob's
///   header; a suite that is not loaded fails with [`PreCoreError::SuiteNotLoaded`].
/// - All suites share one async concurrency cap and one queue.
///
/// `Clone` is cheap (the engine map is behind an `Arc`).
#[derive(Clone, Debug)]
pub struct MultiSuiteEngine {
    engines: Arc<BTreeMap<u32, PreEngine>>,
    current: u32,
    #[cfg_attr(not(feature = "async"), allow(dead_code))]
    admission: Admission,
}

impl MultiSuiteEngine {
    /// Load one context per suite and designate `current_suite_id` for fresh
    /// encryption.
    ///
    /// Every suite id is resolved against `options.registry`
    /// ([`PreCoreError::UnknownSuite`] / [`PreCoreError::SuiteRetired`]);
    /// listing an id twice fails with [`PreCoreError::DuplicateSuite`];
    /// `current_suite_id` must be among the loaded suites
    /// ([`PreCoreError::SuiteNotLoaded`]). `options.envelope_format` applies to
    /// fresh encryption. `options.max_concurrent_requests` and
    /// `options.max_queued_requests` are global across all suites.
    pub fn load<I, B>(contexts: I, current_suite_id: u32, options: PreEngineOptions) -> Result<Self, PreCoreError>
    where
        I: IntoIterator<Item = (u32, B)>,
        B: AsRef<[u8]>,
    {
        let admission = Admission::new(options.max_concurrent_requests, options.max_queued_requests)?;
        let mut engines = BTreeMap::new();
        for (suite_id, bytes) in contexts {
            if engines.contains_key(&suite_id) {
                return Err(PreCoreError::DuplicateSuite(suite_id));
            }
            let engine = PreEngine::load_shared(bytes.as_ref(), suite_id, &options, admission.clone())?;
            engines.insert(suite_id, engine);
        }
        if !engines.contains_key(&current_suite_id) {
            return Err(PreCoreError::SuiteNotLoaded(current_suite_id));
        }
        Ok(MultiSuiteEngine { engines: Arc::new(engines), current: current_suite_id, admission })
    }

    /// The suite used for fresh encryption.
    pub fn current_suite_id(&self) -> u32 {
        self.current
    }

    /// Ids of all loaded suites, ascending.
    pub fn suite_ids(&self) -> impl Iterator<Item = u32> + '_ {
        self.engines.keys().copied()
    }

    /// Envelope format used for fresh encryption.
    pub fn envelope_format(&self) -> EnvelopeFormat {
        self.current_engine().envelope_format()
    }

    /// The engine of the current suite.
    pub fn current_engine(&self) -> &PreEngine {
        &self.engines[&self.current]
    }

    /// The engine of a loaded suite, or [`PreCoreError::SuiteNotLoaded`].
    ///
    /// Use it for suite-specific key and rekey generation: untagged keys and rekeys
    /// require trusted suite assignment. Rekeys cannot cross suites.
    pub fn engine(&self, suite_id: u32) -> Result<&PreEngine, PreCoreError> {
        self.engines.get(&suite_id).ok_or(PreCoreError::SuiteNotLoaded(suite_id))
    }

    /// The engine matching the suite id in `blob`'s header.
    pub fn engine_for_blob(&self, blob: &[u8]) -> Result<&PreEngine, PreCoreError> {
        let (h, _) = header::parse(blob)?;
        self.engine(h.suite_id())
    }

    #[cfg(feature = "async")]
    pub(crate) fn admission(&self) -> &Admission {
        &self.admission
    }

    /// Generate a keypair in the current suite.
    pub fn keygen(&self) -> Result<(Vec<u8>, Vec<u8>), PreCoreError> {
        self.current_engine().keygen()
    }

    /// Generate a keypair in the current suite, secret key in [`Zeroizing`].
    pub fn keygen_zeroizing(&self) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), PreCoreError> {
        self.current_engine().keygen_zeroizing()
    }

    /// Generate a rekey in the current suite. For another suite use
    /// [`MultiSuiteEngine::engine`].
    pub fn rekey_gen(&self, sk_from: &[u8], pk_to: &[u8]) -> Result<Zeroizing<Vec<u8>>, PreCoreError> {
        self.current_engine().rekey_gen(sk_from, pk_to)
    }

    /// Encrypt a DEK under the current suite.
    pub fn kem_encrypt(&self, dek: &[u8; 32], pk: &[u8]) -> Result<Vec<u8>, PreCoreError> {
        self.current_engine().kem_encrypt(dek, pk)
    }

    /// Re-encrypt one hop with the engine named by the blob's header.
    pub fn kem_re_encrypt(&self, blob: &[u8], eval_key: &[u8]) -> Result<Vec<u8>, PreCoreError> {
        self.engine_for_blob(blob)?.kem_re_encrypt(blob, eval_key)
    }

    /// Parse a serialized rekey for [`MultiSuiteEngine::kem_re_encrypt_with`].
    ///
    /// A tagged rekey is loaded by the engine of the suite it names. An untagged one
    /// is assumed to belong to the current suite, as in [`MultiSuiteEngine::rekey_gen`].
    /// For an untagged rekey of another suite use [`MultiSuiteEngine::engine`].
    pub fn load_rekey(&self, eval_key: &[u8]) -> Result<Rekey, PreCoreError> {
        self.engine_for_rekey(eval_key)?.load_rekey(eval_key)
    }

    fn engine_for_rekey(&self, eval_key: &[u8]) -> Result<&PreEngine, PreCoreError> {
        if keys::is_tagged(eval_key) {
            self.engine(SuiteKey::parse(eval_key)?.suite_id)
        } else {
            Ok(self.current_engine())
        }
    }

    /// Re-encrypt one hop with a parsed [`Rekey`] of the blob's suite.
    /// Fails with [`PreCoreError::ContextVersionMismatch`] for another suite's rekey.
    pub fn kem_re_encrypt_with(&self, blob: &[u8], rekey: &Rekey) -> Result<Vec<u8>, PreCoreError> {
        self.engine_for_blob(blob)?.kem_re_encrypt_with(blob, rekey)
    }

    /// Decrypt with the engine named by the blob's header.
    #[cfg(test)]
    pub(crate) fn kem_decrypt(&self, blob: &[u8], sk: &[u8]) -> Result<[u8; 32], PreCoreError> {
        self.engine_for_blob(blob)?.kem_decrypt(blob, sk)
    }

    /// Async counterpart to [`MultiSuiteEngine::keygen`].
    #[cfg(feature = "async")]
    pub async fn keygen_async(&self) -> Result<(Vec<u8>, Vec<u8>), PreCoreError> {
        self.current_engine().keygen_async().await
    }

    /// Async counterpart to [`MultiSuiteEngine::kem_encrypt`].
    #[cfg(feature = "async")]
    pub fn kem_encrypt_async(
        &self,
        dek: [u8; 32],
        pk: Vec<u8>,
    ) -> impl Future<Output = Result<Vec<u8>, PreCoreError>> + Send + '_ {
        self.current_engine().kem_encrypt_async(dek, pk)
    }

    /// Async counterpart to [`MultiSuiteEngine::kem_re_encrypt`].
    #[cfg(feature = "async")]
    pub fn kem_re_encrypt_async(
        &self,
        blob: Vec<u8>,
        eval_key: impl Into<Zeroizing<Vec<u8>>>,
    ) -> impl Future<Output = Result<Vec<u8>, PreCoreError>> + Send + '_ {
        let eval_key = eval_key.into();
        async move { self.engine_for_blob(&blob)?.kem_re_encrypt_async(blob, eval_key).await }
    }

    /// Async counterpart to [`MultiSuiteEngine::load_rekey`].
    #[cfg(feature = "async")]
    pub fn load_rekey_async(
        &self,
        eval_key: impl Into<Zeroizing<Vec<u8>>>,
    ) -> impl Future<Output = Result<Rekey, PreCoreError>> + Send + '_ {
        let eval_key = eval_key.into();
        async move { self.engine_for_rekey(&eval_key)?.load_rekey_async(eval_key).await }
    }

    /// Async counterpart to [`MultiSuiteEngine::kem_re_encrypt_with`].
    #[cfg(feature = "async")]
    pub async fn kem_re_encrypt_with_async(&self, blob: Vec<u8>, rekey: Rekey) -> Result<Vec<u8>, PreCoreError> {
        self.engine_for_blob(&blob)?.kem_re_encrypt_with_async(blob, rekey).await
    }

    /// Async counterpart to [`MultiSuiteEngine::kem_decrypt`].
    #[cfg(all(test, feature = "async"))]
    pub(crate) async fn kem_decrypt_async(&self, blob: Vec<u8>, sk: Vec<u8>) -> Result<[u8; 32], PreCoreError> {
        let dek = self.kem_decrypt_zeroizing_async(blob, sk).await?;
        Ok(*dek)
    }

    /// Async counterpart to [`MultiSuiteEngine::kem_decrypt_zeroizing`].
    #[cfg(all(test, feature = "async"))]
    pub(crate) async fn kem_decrypt_zeroizing_async(
        &self,
        blob: Vec<u8>,
        sk: Vec<u8>,
    ) -> Result<Zeroizing<[u8; 32]>, PreCoreError> {
        // Wipe `sk` if dispatch fails; on success its buffer is moved (not copied)
        // into the engine call, which wraps it in `Zeroizing` again.
        let mut sk = Zeroizing::new(sk);
        let engine = self.engine_for_blob(&blob)?;
        engine.kem_decrypt_zeroizing_async(blob, std::mem::take(&mut *sk)).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::suite::{SuiteRegistry, SuiteStatus};

    fn options(entries: &[(u32, SuiteStatus)]) -> PreEngineOptions {
        PreEngineOptions {
            registry: SuiteRegistry::for_testing(entries.iter().copied()).unwrap(),
            max_concurrent_requests: 3,
            max_queued_requests: 4,
            ..PreEngineOptions::default()
        }
    }

    #[cfg(feature = "async")]
    #[test]
    fn suites_share_one_admission_cap() {
        let bytes = crate::generate_context_bytes().unwrap();
        let multi = MultiSuiteEngine::load(
            [(1, &bytes), (1001, &bytes)],
            1001,
            options(&[(1, SuiteStatus::DecryptOnly), (1001, SuiteStatus::Active)]),
        )
        .unwrap();
        assert_eq!(multi.suite_ids().collect::<Vec<_>>(), [1, 1001]);
        assert_eq!(multi.current_suite_id(), 1001);
        for id in [1, 1001] {
            assert!(multi.engine(id).unwrap().admission().shares_state_with(multi.admission()));
        }
        assert_eq!(multi.admission().available(), (3, 7));
    }

    #[test]
    fn rekeys_load_in_the_suite_they_name() {
        let bytes = crate::generate_context_bytes().unwrap();
        let multi = MultiSuiteEngine::load(
            [(1, &bytes), (1001, &bytes)],
            1001,
            options(&[(1, SuiteStatus::Active), (1001, SuiteStatus::Active)]),
        )
        .unwrap();
        let old = multi.engine(1).unwrap();
        let (sk_a, pk_a) = old.keygen_tagged().unwrap();
        let (sk_b, pk_b) = old.keygen_tagged().unwrap();
        let raw = old.rekey_gen(&sk_a, &pk_b).unwrap();
        let blob = old.kem_encrypt(&[7; 32], &pk_a).unwrap();

        let tagged = multi.load_rekey(&raw).unwrap();
        assert_eq!(tagged.suite_id(), 1);
        let hop = multi.kem_re_encrypt_with(&blob, &tagged).unwrap();
        assert_eq!(multi.kem_decrypt(&hop, &sk_b).unwrap(), [7; 32]);

        // Without its tag the rekey falls to the current suite and cannot touch the blob.
        let untagged = multi.load_rekey(&raw[8..]).unwrap();
        assert_eq!(untagged.suite_id(), 1001);
        assert!(matches!(
            multi.kem_re_encrypt_with(&blob, &untagged),
            Err(PreCoreError::ContextVersionMismatch { expected: 1, found: 1001 })
        ));
        assert!(matches!(multi.load_rekey(&keys::tag(2, &raw[8..])), Err(PreCoreError::SuiteNotLoaded(2))));
        assert!(matches!(multi.load_rekey(&pk_a), Err(PreCoreError::InvalidKeyMaterial)));

        #[cfg(feature = "async")]
        tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(async {
            assert_eq!(multi.load_rekey_async(raw.clone()).await.unwrap().suite_id(), 1);
            assert_eq!(old.load_rekey_async(raw.clone()).await.unwrap().suite_id(), 1);
        });
    }

    #[test]
    fn load_validates_suites() {
        let bytes = crate::generate_context_bytes().unwrap();
        let opts = || options(&[(1, SuiteStatus::Active), (5, SuiteStatus::Retired)]);
        assert!(matches!(
            MultiSuiteEngine::load([(1, &bytes), (1, &bytes)], 1, opts()),
            Err(PreCoreError::DuplicateSuite(1))
        ));
        assert!(matches!(MultiSuiteEngine::load([(1, &bytes)], 2, opts()), Err(PreCoreError::SuiteNotLoaded(2))));
        assert!(matches!(
            MultiSuiteEngine::load([(1, &bytes), (5, &bytes)], 1, opts()),
            Err(PreCoreError::SuiteRetired(5))
        ));
        assert!(matches!(
            MultiSuiteEngine::load([(1, &bytes), (6, &bytes)], 1, opts()),
            Err(PreCoreError::UnknownSuite(6))
        ));
        assert!(MultiSuiteEngine::load([(1, &bytes)], 1, PreEngineOptions::default()).is_ok());
        if cfg!(feature = "async") {
            let zero = PreEngineOptions { max_concurrent_requests: 0, ..PreEngineOptions::default() };
            assert!(MultiSuiteEngine::load([(1, &bytes)], 1, zero).is_err());
        }
    }
}
