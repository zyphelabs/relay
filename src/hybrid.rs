use std::sync::Arc;

use crate::dem::{dem_decrypt, dem_encrypt, DemCiphertext};
use crate::engine::{acquire_admission, PreEngine};
use crate::error::PreCoreError;
use crate::header;
use crate::multi::MultiSuiteEngine;
use rand::{rngs::OsRng, RngCore};
use zeroize::Zeroizing;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridCiphertext {
    pub kem: Vec<u8>,       // header-wrapped ZPRE ciphertext of the DEK
    pub dem: DemCiphertext, // XChaCha20-Poly1305 of the body
}

mod sealed {
    use super::*;

    pub trait Sealed {
        fn seal_dek(&self, dek: &[u8; 32], pk: &[u8]) -> Result<Vec<u8>, PreCoreError>;
        fn reader(&self, blob: &[u8]) -> Result<&PreEngine, PreCoreError>;
        fn admission(&self) -> &Arc<tokio::sync::Semaphore>;
    }

    impl Sealed for PreEngine {
        fn seal_dek(&self, dek: &[u8; 32], pk: &[u8]) -> Result<Vec<u8>, PreCoreError> {
            self.kem_encrypt(dek, pk)
        }
        fn reader(&self, _: &[u8]) -> Result<&PreEngine, PreCoreError> {
            Ok(self)
        }
        fn admission(&self) -> &Arc<tokio::sync::Semaphore> {
            PreEngine::admission(self)
        }
    }

    impl Sealed for MultiSuiteEngine {
        fn seal_dek(&self, dek: &[u8; 32], pk: &[u8]) -> Result<Vec<u8>, PreCoreError> {
            self.kem_encrypt(dek, pk)
        }
        fn reader(&self, blob: &[u8]) -> Result<&PreEngine, PreCoreError> {
            self.engine_for_blob(blob)
        }
        fn admission(&self) -> &Arc<tokio::sync::Semaphore> {
            MultiSuiteEngine::admission(self)
        }
    }
}

/// Engines usable with the hybrid functions: [`PreEngine`] (one suite) and
/// [`MultiSuiteEngine`] (encrypts under the current suite, decrypts by the
/// suite id in the KEM header). Sealed: cannot be implemented outside this crate.
pub trait HybridEngine: sealed::Sealed + Clone + Send + Sync + 'static {}
impl HybridEngine for PreEngine {}
impl HybridEngine for MultiSuiteEngine {}

/// Seal `plaintext` to `pk`: random DEK → KEM(DEK) + DEM(body).
///
/// The KEM header's envelope format decides the DEM AAD (see [`header::dem_aad`]):
/// format 1 uses `aad` unchanged, format 2 binds the format and suite id.
/// The DEK is held in `Zeroizing` so it is wiped on every path (success, error, panic).
pub fn hybrid_encrypt<E: HybridEngine>(
    engine: &E,
    pk: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<HybridCiphertext, PreCoreError> {
    let mut dek = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(dek.as_mut());
    let kem = engine.seal_dek(&dek, pk)?;
    let (h, _) = header::parse(&kem)?;
    let dem = dem_encrypt(&dek, plaintext, &header::dem_aad(&h, aad)?)?;
    Ok(HybridCiphertext { kem, dem })
}

/// Async counterpart to [`hybrid_encrypt`].
///
/// Runs both KEM and DEM encryption on Tokio's blocking pool under the engine's
/// admission semaphore so large payloads never stall async worker threads, while
/// keeping the ephemeral DEK inside `Zeroizing` on every exit path.
pub async fn hybrid_encrypt_async<E: HybridEngine>(
    engine: E,
    pk: Vec<u8>,
    plaintext: Vec<u8>,
    aad: Vec<u8>,
) -> Result<HybridCiphertext, PreCoreError> {
    let permit = acquire_admission(engine.admission()).await?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        hybrid_encrypt(&engine, &pk, &plaintext, &aad)
    })
    .await
    .map_err(|e| PreCoreError::Engine(format!("crypto task failed: {e}")))?
}

/// Open a (possibly re-encrypted) HybridCiphertext with `sk`.
///
/// Accepts envelope formats 1 and 2; for format 2 the header's format and suite
/// id must match what the DEM was sealed with, or AEAD verification fails.
/// The recovered DEK is held in `Zeroizing` so it is wiped on every path.
pub fn hybrid_decrypt<E: HybridEngine>(
    engine: &E,
    sk: &[u8],
    ct: &HybridCiphertext,
    aad: &[u8],
) -> Result<Vec<u8>, PreCoreError> {
    let (h, _) = header::parse(&ct.kem)?;
    let dem_aad = header::dem_aad(&h, aad)?;
    let dek = engine.reader(&ct.kem)?.kem_decrypt_zeroizing(&ct.kem, sk)?;
    dem_decrypt(&dek, &ct.dem, &dem_aad)
}

/// Async counterpart to [`hybrid_decrypt`].
///
/// Wraps `sk` in `Zeroizing` prior to awaiting admission and executes both KEM
/// and DEM decryption on Tokio's blocking pool.
pub async fn hybrid_decrypt_async<E: HybridEngine>(
    engine: E,
    sk: Vec<u8>,
    ct: HybridCiphertext,
    aad: Vec<u8>,
) -> Result<Vec<u8>, PreCoreError> {
    let sk = Zeroizing::new(sk);
    let permit = acquire_admission(engine.admission()).await?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        hybrid_decrypt(&engine, &sk, &ct, &aad)
    })
    .await
    .map_err(|e| PreCoreError::Engine(format!("crypto task failed: {e}")))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{params::SYSTEM_PARAMS, PreContext};
    fn engine() -> PreEngine {
        PreEngine::load(PreContext::generate(&SYSTEM_PARAMS).unwrap(), 1).unwrap()
    }
    #[test]
    fn hybrid_owner_roundtrip() {
        let eng = engine();
        let (sk, pk) = eng.keygen().unwrap();
        let ct = hybrid_encrypt(&eng, &pk, b"the document body", b"record:42").unwrap();
        assert_eq!(hybrid_decrypt(&eng, &sk, &ct, b"record:42").unwrap(), b"the document body");
    }
    #[test]
    fn hybrid_aad_enforced() {
        let eng = engine();
        let (sk, pk) = eng.keygen().unwrap();
        let ct = hybrid_encrypt(&eng, &pk, b"x", b"record:42").unwrap();
        assert!(hybrid_decrypt(&eng, &sk, &ct, b"WRONG").is_err());
    }
    #[test]
    fn hybrid_async_roundtrip() {
        let eng = engine();
        let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
        runtime.block_on(async {
            let (sk, pk) = eng.keygen_async().await.unwrap();
            let ct = hybrid_encrypt_async(eng.clone(), pk, b"async payload".to_vec(), b"record:async".to_vec())
                .await
                .unwrap();
            let pt = hybrid_decrypt_async(eng, sk, ct, b"record:async".to_vec()).await.unwrap();
            assert_eq!(pt, b"async payload");
        });
    }
}
