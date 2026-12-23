#[cfg(feature = "async")]
use std::future::Future;

#[cfg(feature = "async")]
use crate::admission::Admission;
use crate::dem::{dem_decrypt, dem_encrypt, DemCiphertext};
use crate::engine::PreEngine;
use crate::error::PreCoreError;
use crate::header;
use crate::multi::MultiSuiteEngine;
use crate::sampling::fill_random;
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
        #[cfg(feature = "async")]
        fn admission(&self) -> &Admission;
    }

    impl Sealed for PreEngine {
        fn seal_dek(&self, dek: &[u8; 32], pk: &[u8]) -> Result<Vec<u8>, PreCoreError> {
            self.kem_encrypt(dek, pk)
        }
        fn reader(&self, _: &[u8]) -> Result<&PreEngine, PreCoreError> {
            Ok(self)
        }
        #[cfg(feature = "async")]
        fn admission(&self) -> &Admission {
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
        #[cfg(feature = "async")]
        fn admission(&self) -> &Admission {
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
    fill_random(dek.as_mut())?;
    let kem = engine.seal_dek(&dek, pk)?;
    let (h, _) = header::parse(&kem)?;
    let dem = dem_encrypt(&dek, plaintext, &header::dem_aad(&h, aad)?)?;
    Ok(HybridCiphertext { kem, dem })
}

/// Async counterpart to [`hybrid_encrypt`].
///
/// Runs both KEM and DEM encryption on Tokio's blocking pool under the engine's
/// admission control so large payloads never stall async worker threads. The
/// ephemeral DEK and `plaintext` are wiped on every exit path, including a future
/// that is never polled.
#[cfg(feature = "async")]
pub fn hybrid_encrypt_async<E: HybridEngine>(
    engine: E,
    pk: Vec<u8>,
    plaintext: impl Into<Zeroizing<Vec<u8>>>,
    aad: Vec<u8>,
) -> impl Future<Output = Result<HybridCiphertext, PreCoreError>> + Send {
    let plaintext = plaintext.into();
    async move {
        let admission = engine.admission().clone();
        admission.run(move || hybrid_encrypt(&engine, &pk, &plaintext, &aad)).await
    }
}

/// Open a (possibly re-encrypted) HybridCiphertext with `sk`.
///
/// Accepts envelope formats 1 and 2; for format 2 the header's format and suite
/// id must match what the DEM was sealed with, or AEAD verification fails.
/// The recovered DEK is held in `Zeroizing` so it is wiped on every path.
///
/// Problems with the public header (format, hop count, suite) are reported as
/// such. Everything that depends on the key, the encapsulation, the body or `aad`
/// fails with the same [`PreCoreError::DecryptFailed`].
pub fn hybrid_decrypt<E: HybridEngine>(
    engine: &E,
    sk: &[u8],
    ct: &HybridCiphertext,
    aad: &[u8],
) -> Result<Vec<u8>, PreCoreError> {
    let (h, _) = header::parse(&ct.kem)?;
    let dem_aad = header::dem_aad(&h, aad)?;
    let reader = engine.reader(&ct.kem)?;
    reader.ensure_reads(&h)?;
    let dek = reader
        .kem_decrypt_zeroizing(&ct.kem, sk)
        .map_err(|_| PreCoreError::DecryptFailed)?;
    dem_decrypt(&dek, &ct.dem, &dem_aad)
}

/// Async counterpart to [`hybrid_decrypt`].
///
/// Executes both KEM and DEM decryption on Tokio's blocking pool. `sk` is wiped on
/// every path, and so is the recovered plaintext when the caller cancels.
#[cfg(feature = "async")]
pub fn hybrid_decrypt_async<E: HybridEngine>(
    engine: E,
    sk: impl Into<Zeroizing<Vec<u8>>>,
    ct: HybridCiphertext,
    aad: Vec<u8>,
) -> impl Future<Output = Result<Vec<u8>, PreCoreError>> + Send {
    let sk = sk.into();
    async move {
        let admission = engine.admission().clone();
        // A cancelled call leaves its result to Tokio, which only drops it.
        let mut body = admission
            .run(move || hybrid_decrypt(&engine, &sk, &ct, &aad).map(Zeroizing::new))
            .await?;
        Ok(std::mem::take(&mut *body))
    }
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
    fn decryption_failures_are_indistinguishable() {
        let eng = engine();
        let (sk, pk) = eng.keygen_tagged().unwrap();
        let (other_sk, _) = eng.keygen_tagged().unwrap();
        let ct = hybrid_encrypt(&eng, &pk, b"body", b"aad").unwrap();
        let edit = |f: &dyn Fn(&mut HybridCiphertext)| {
            let mut bad = ct.clone();
            f(&mut bad);
            bad
        };
        for (name, sk, ct, aad) in [
            ("aad", sk.as_slice(), ct.clone(), b"bad"),
            ("wrong key", &other_sk, ct.clone(), b"aad"),
            ("public key as secret", &pk, ct.clone(), b"aad"),
            ("empty key", &[], ct.clone(), b"aad"),
            ("truncated kem", &sk, edit(&|c| c.kem.truncate(100)), b"aad"),
            ("non-canonical kem", &sk, edit(&|c| c.kem[16..19].fill(0xff)), b"aad"),
            ("body", &sk, edit(&|c| c.dem.ciphertext[0] ^= 1), b"aad"),
            ("empty body", &sk, edit(&|c| c.dem.ciphertext.clear()), b"aad"),
        ] {
            let error = hybrid_decrypt(&eng, sk, &ct, aad).unwrap_err();
            assert!(matches!(error, PreCoreError::DecryptFailed), "{name}: {error:?}");
        }
    }
    #[cfg(feature = "async")]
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
