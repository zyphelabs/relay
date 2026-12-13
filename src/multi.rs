//! Several single-suite engines behind one handle, for reading old-suite
//! ciphertexts while writing new-suite ciphertexts during a migration.

use std::collections::BTreeMap;
use std::sync::Arc;

use zeroize::Zeroizing;

use crate::engine::{new_admission, PreEngine, PreEngineOptions};
use crate::error::PreCoreError;
use crate::header::{self, EnvelopeFormat};

/// Holds one [`PreEngine`] per loaded suite and a designated *current* suite.
///
/// - Fresh encryption ([`MultiSuiteEngine::kem_encrypt`], `hybrid_encrypt*`) uses
///   the current suite, which must be [`crate::SuiteStatus::Active`]
///   ([`PreCoreError::SuiteDecryptOnly`] otherwise).
/// - Decryption and re-encryption dispatch on the suite id in the blob's
///   header; a suite that is not loaded fails with [`PreCoreError::SuiteNotLoaded`].
/// - All suites share one async admission-control cap.
///
/// `Clone` is cheap (the engine map is behind an `Arc`).
#[derive(Clone, Debug)]
pub struct MultiSuiteEngine {
    engines: Arc<BTreeMap<u32, PreEngine>>,
    current: u32,
    async_admission: Arc<tokio::sync::Semaphore>,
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
    /// fresh encryption and `options.max_concurrent_requests` is one global
    /// cap across all suites.
    pub fn load<I, B>(contexts: I, current_suite_id: u32, options: PreEngineOptions) -> Result<Self, PreCoreError>
    where
        I: IntoIterator<Item = (u32, B)>,
        B: AsRef<[u8]>,
    {
        let async_admission = new_admission(options.max_concurrent_requests)?;
        let mut engines = BTreeMap::new();
        for (suite_id, bytes) in contexts {
            if engines.contains_key(&suite_id) {
                return Err(PreCoreError::DuplicateSuite(suite_id));
            }
            let engine = PreEngine::load_shared(bytes.as_ref(), suite_id, &options, async_admission.clone())?;
            engines.insert(suite_id, engine);
        }
        if !engines.contains_key(&current_suite_id) {
            return Err(PreCoreError::SuiteNotLoaded(current_suite_id));
        }
        Ok(MultiSuiteEngine { engines: Arc::new(engines), current: current_suite_id, async_admission })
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

    pub(crate) fn admission(&self) -> &Arc<tokio::sync::Semaphore> {
        &self.async_admission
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
    pub fn rekey_gen(&self, sk_from: &[u8], pk_to: &[u8]) -> Result<Vec<u8>, PreCoreError> {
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

    /// Decrypt with the engine named by the blob's header.
    #[cfg(test)]
    pub(crate) fn kem_decrypt(&self, blob: &[u8], sk: &[u8]) -> Result<[u8; 32], PreCoreError> {
        self.engine_for_blob(blob)?.kem_decrypt(blob, sk)
    }

    /// Async counterpart to [`MultiSuiteEngine::keygen`].
    pub async fn keygen_async(&self) -> Result<(Vec<u8>, Vec<u8>), PreCoreError> {
        self.current_engine().keygen_async().await
    }

    /// Async counterpart to [`MultiSuiteEngine::kem_encrypt`].
    pub async fn kem_encrypt_async(&self, dek: [u8; 32], pk: Vec<u8>) -> Result<Vec<u8>, PreCoreError> {
        self.current_engine().kem_encrypt_async(dek, pk).await
    }

    /// Async counterpart to [`MultiSuiteEngine::kem_re_encrypt`].
    pub async fn kem_re_encrypt_async(&self, blob: Vec<u8>, eval_key: Vec<u8>) -> Result<Vec<u8>, PreCoreError> {
        self.engine_for_blob(&blob)?.kem_re_encrypt_async(blob, eval_key).await
    }

    /// Async counterpart to [`MultiSuiteEngine::kem_decrypt`].
    #[cfg(test)]
    pub(crate) async fn kem_decrypt_async(&self, blob: Vec<u8>, sk: Vec<u8>) -> Result<[u8; 32], PreCoreError> {
        let dek = self.kem_decrypt_zeroizing_async(blob, sk).await?;
        Ok(*dek)
    }

    /// Async counterpart to [`MultiSuiteEngine::kem_decrypt_zeroizing`].
    #[cfg(test)]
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
            ..PreEngineOptions::default()
        }
    }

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
            assert!(Arc::ptr_eq(multi.engine(id).unwrap().admission(), multi.admission()));
        }
        assert_eq!(multi.admission().available_permits(), 3);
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
        let zero = PreEngineOptions { max_concurrent_requests: 0, ..PreEngineOptions::default() };
        assert!(MultiSuiteEngine::load([(1, &bytes)], 1, zero).is_err());
    }
}
