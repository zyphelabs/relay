//! Internal context for the pinned BGVrns parameters.
use std::sync::Arc;
use zeroize::{Zeroize, Zeroizing};

use crate::error::PreError;
use crate::pack;
use crate::params::{ContextParams, SYSTEM_PARAMS};
use crate::scheme::{BgvCryptoParameters, EvalKey};
use crate::serial;

/// Pure-Rust BGVrns / FIXEDMANUAL / NOISE_FLOODING_HRA / BV-keyswitch context.
///
/// `PreContext` is natively `Send + Sync + Clone` with zero `unsafe` code.
#[derive(Debug, Clone)]
pub struct PreContext {
    pub(crate) crypto: Arc<BgvCryptoParameters>,
}

impl PreContext {
    /// Build a BGVrns / FIXEDMANUAL / NOISE_FLOODING_HRA / BV-keyswitch context from
    /// `params` and return the canonical `ZPRE` serialized bytes.
    pub fn generate(params: &ContextParams) -> Result<Vec<u8>, PreError> {
        if params != &SYSTEM_PARAMS {
            return Err(PreError::ContextGen("Only the pinned Relay SYSTEM_PARAMS are supported".into()));
        }
        let crypto = BgvCryptoParameters::system_params_cached()?;
        serial::serialize_context(&crypto)
    }

    /// Rehydrate a context from bytes produced by [`PreContext::generate`].
    ///
    /// Validates every parameter byte against the pinned Relay parameters and
    /// shares the precomputed NTT/CRT tables across instances.
    pub fn load(bytes: &[u8]) -> Result<Self, PreError> {
        let crypto = serial::deserialize_context_cached(bytes)?;
        Ok(Self { crypto })
    }

    /// Ring dimension reported by the loaded context.
    #[cfg(test)]
    pub fn ring_dim(&self) -> u32 {
        self.crypto.ring_dim as u32
    }

    /// Generate a fresh keypair with the secret key wrapped in [`Zeroizing`].
    ///
    /// Returns `(secret_key_bytes, public_key_bytes)` serialized in `ZPRE` binary format.
    pub fn keygen_zeroizing(&self) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), PreError> {
        let (sk, pk) = self.crypto.keygen()?;
        let sk_bytes = Zeroizing::new(
            serial::serialize_secret_key(&sk, &self.crypto).map_err(|e| PreError::KeyGen(e.to_string()))?,
        );
        let pk_bytes = serial::serialize_public_key(&pk, &self.crypto).map_err(|e| PreError::KeyGen(e.to_string()))?;
        Ok((sk_bytes, pk_bytes))
    }

    /// Generate a fresh keypair.
    ///
    /// Returns `(secret_key_bytes, public_key_bytes)` serialized in `ZPRE` binary format.
    pub fn keygen(&self) -> Result<(Vec<u8>, Vec<u8>), PreError> {
        let (mut sk_bytes, pk_bytes) = self.keygen_zeroizing()?;
        Ok((std::mem::take(&mut *sk_bytes), pk_bytes))
    }

    /// Generate a re-encryption key from the delegator's secret key to the delegatee's public key.
    pub fn rekey_gen(&self, sk_from: &[u8], pk_to: &[u8]) -> Result<Vec<u8>, PreError> {
        let sk = serial::deserialize_secret_key(sk_from, &self.crypto)
            .map_err(|e| PreError::ReKeyGen(format!("deserialize sk_from: {e}")))?;
        let pk = serial::deserialize_public_key(pk_to, &self.crypto)
            .map_err(|e| PreError::ReKeyGen(format!("deserialize pk_to: {e}")))?;
        let rk = self.crypto.rekey_gen(&sk, &pk)?;
        serial::serialize_eval_key(&rk, &self.crypto)
            .map_err(|e| PreError::ReKeyGen(format!("serialize eval key: {e}")))
    }

    /// Encrypt a coefficient-packed plaintext slice directly under `pk`.
    pub fn encrypt_coef_packed(&self, pk: &[u8], coeffs: &[i64]) -> Result<Vec<u8>, PreError> {
        let pk_obj = serial::deserialize_public_key(pk, &self.crypto)
            .map_err(|e| PreError::Encrypt(format!("deserialize pk: {e}")))?;
        let ct = self.crypto.encrypt(&pk_obj, coeffs)?;
        serial::serialize_ciphertext(&ct, &self.crypto)
            .map_err(|e| PreError::Encrypt(format!("serialize ciphertext: {e}")))
    }

    /// Decrypt a ciphertext under `sk` and return the first `len` unpacked coefficients
    /// (without allocating or retaining unzeroized coefficients past `len`).
    ///
    /// This primitive does not authenticate input. Never publish its output
    /// for untrusted requests. Use Relay hybrid decryption for documents.
    pub fn decrypt_coef_packed(&self, sk: &[u8], ct: &[u8], len: usize) -> Result<Vec<i64>, PreError> {
        let sk_obj = serial::deserialize_secret_key(sk, &self.crypto)
            .map_err(|e| PreError::Decrypt(format!("deserialize sk: {e}")))?;
        let ct_obj = serial::deserialize_ciphertext(ct, &self.crypto)
            .map_err(|e| PreError::Decrypt(format!("deserialize ct: {e}")))?;
        self.crypto.decrypt_prefix(&sk_obj, &ct_obj, len)
    }

    /// Encrypt a 32-byte DEK under a public key using coefficient-packed plaintext ($p = 2$).
    pub fn kem_encrypt(&self, dek: &[u8; 32], pk: &[u8]) -> Result<Vec<u8>, PreError> {
        let mut bits = pack::pack_dek(dek);
        let res = self.encrypt_coef_packed(pk, &bits);
        bits.zeroize();
        res
    }

    /// Parse and validate a serialized re-encryption key.
    pub fn load_eval_key(&self, eval_key: &[u8]) -> Result<EvalKey, PreError> {
        serial::deserialize_eval_key(eval_key, &self.crypto)
            .map_err(|e| PreError::ReEncrypt(format!("deserialize eval_key: {e}")))
    }

    /// Perform one proxy re-encryption hop, applying `ModReduce` when `mod_reduce` is `true`.
    pub fn kem_re_encrypt(&self, ct: &[u8], eval_key: &EvalKey, mod_reduce: bool) -> Result<Vec<u8>, PreError> {
        let ct_obj = serial::deserialize_ciphertext(ct, &self.crypto)
            .map_err(|e| PreError::ReEncrypt(format!("deserialize ct: {e}")))?;
        let ct_out = self.crypto.re_encrypt(&ct_obj, eval_key, mod_reduce)?;
        serial::serialize_ciphertext(&ct_out, &self.crypto)
            .map_err(|e| PreError::ReEncrypt(format!("serialize re-encrypted ciphertext: {e}")))
    }

    /// Decrypt a ciphertext using a secret key into a [`Zeroizing`] 32-byte DEK.
    pub fn kem_decrypt_zeroizing(&self, ct: &[u8], sk: &[u8]) -> Result<Zeroizing<[u8; 32]>, PreError> {
        let mut coeffs = self.decrypt_coef_packed(sk, ct, 256)?;
        let res = pack::unpack_dek(&coeffs)
            .map(Zeroizing::new)
            .map_err(|e| PreError::Decrypt(format!("unpack DEK: {e}")));
        coeffs.zeroize();
        res
    }

    /// Decrypt a ciphertext using a secret key, recovering the original 32-byte DEK.
    #[cfg(test)]
    pub fn kem_decrypt(&self, ct: &[u8], sk: &[u8]) -> Result<[u8; 32], PreError> {
        let dek = self.kem_decrypt_zeroizing(ct, sk)?;
        Ok(*dek)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::SYSTEM_PARAMS;

    #[test]
    fn rejects_mutated_context_parameters_before_crypto_operations() {
        let canonical = PreContext::generate(&SYSTEM_PARAMS).unwrap();
        // Every parameter byte is bound to the supported context, including
        // floating-point samplers, dimensions, tower count and explicit primes.
        for offset in 6..canonical.len() {
            let mut invalid = canonical.clone();
            invalid[offset] ^= 1;
            assert!(PreContext::load(&invalid).is_err(), "accepted mutation at {offset}");
        }
        for offset in [14, 38] {
            // digit size and ring dimension
            for value in [0_u32, u32::MAX] {
                let mut invalid = canonical.clone();
                invalid[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
                assert!(PreContext::load(&invalid).is_err());
            }
        }
        for offset in [42, 50] {
            // base and flooding sigma
            for value in [0.0_f64, -1.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
                let mut invalid = canonical.clone();
                invalid[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
                assert!(PreContext::load(&invalid).is_err());
            }
        }
        assert!(PreContext::load(&canonical).is_ok());
        let mut unsupported = SYSTEM_PARAMS.clone();
        unsupported.pre_num_hops = 3;
        assert!(PreContext::generate(&unsupported).is_err());
    }

    #[test]
    fn generate_and_load_yields_ring_dim_8192() {
        let bytes = PreContext::generate(&SYSTEM_PARAMS).expect("generate");
        assert!(!bytes.is_empty());
        let ctx = PreContext::load(&bytes).expect("load");
        assert_eq!(ctx.ring_dim(), 8192);
    }

    #[test]
    fn generate_uses_bv_keyswitch_with_digit_size() {
        assert_eq!(SYSTEM_PARAMS.digit_size, 10, "SYSTEM_PARAMS.digit_size must be 10 for BV");
        let bytes = PreContext::generate(&SYSTEM_PARAMS).expect("generate (BV) must succeed");
        let ctx = PreContext::load(&bytes).expect("load");
        assert_eq!(ctx.ring_dim(), 8192);
    }

    #[test]
    fn keygen_and_rekey() {
        let ctx = PreContext::load(&PreContext::generate(&SYSTEM_PARAMS).unwrap()).unwrap();
        let (sk_u, pk_u) = ctx.keygen().unwrap();
        let (_sk_o, pk_o) = ctx.keygen().unwrap();
        assert!(!sk_u.is_empty() && !pk_u.is_empty());
        let rk = ctx.rekey_gen(&sk_u, &pk_o).unwrap();
        assert!(rk.len() > 1_000_000, "BV eval key should be multi-MB, got {}", rk.len());
    }

    #[test]
    fn kem_encrypt_decrypt_roundtrip() {
        let ctx = PreContext::load(&PreContext::generate(&SYSTEM_PARAMS).unwrap()).unwrap();
        let (sk, pk) = ctx.keygen().unwrap();
        let dek: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(3));
        let ct = ctx.kem_encrypt(&dek, &pk).unwrap();
        assert_eq!(ctx.kem_decrypt(&ct, &sk).unwrap(), dek);
    }

    #[test]
    fn kem_single_hop_roundtrip() {
        let ctx = PreContext::load(&PreContext::generate(&SYSTEM_PARAMS).unwrap()).unwrap();
        let (sk_u, pk_u) = ctx.keygen().unwrap();
        let (sk_o, pk_o) = ctx.keygen().unwrap();
        let dek: [u8; 32] = core::array::from_fn(|i| i as u8);
        let ct_u = ctx.kem_encrypt(&dek, &pk_u).unwrap();
        let rk = ctx.rekey_gen(&sk_u, &pk_o).unwrap();
        let ct_o = ctx.kem_re_encrypt(&ct_u, &ctx.load_eval_key(&rk).unwrap(), true).unwrap();
        assert_eq!(ctx.kem_decrypt(&ct_o, &sk_o).unwrap(), dek);
    }

    #[test]
    fn kem_two_hop_roundtrip() {
        let ctx = PreContext::load(&PreContext::generate(&SYSTEM_PARAMS).unwrap()).unwrap();
        let (sk_u, pk_u) = ctx.keygen().unwrap();
        let (sk_o, pk_o) = ctx.keygen().unwrap();
        let (sk_e, pk_e) = ctx.keygen().unwrap();
        let dek: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(11).wrapping_add(1));
        let ct_u = ctx.kem_encrypt(&dek, &pk_u).unwrap();
        let rk_uo = ctx.rekey_gen(&sk_u, &pk_o).unwrap();
        let rk_oe = ctx.rekey_gen(&sk_o, &pk_e).unwrap();
        let ct_o = ctx.kem_re_encrypt(&ct_u, &ctx.load_eval_key(&rk_uo).unwrap(), true).unwrap();
        let ct_e = ctx.kem_re_encrypt(&ct_o, &ctx.load_eval_key(&rk_oe).unwrap(), false).unwrap();
        assert_eq!(ctx.kem_decrypt(&ct_e, &sk_e).unwrap(), dek, "2-hop U->O->E must recover exact DEK");
    }

    #[test]
    fn rejects_empty_null_and_corrupted_archives() {
        let ctx = PreContext::load(&PreContext::generate(&SYSTEM_PARAMS).unwrap()).unwrap();
        assert!(PreContext::load(&[]).is_err());
        assert!(PreContext::load(&[0, 0, 0, 0]).is_err());
        assert!(PreContext::load(&[0xAB; 64]).is_err());

        let (sk, pk) = ctx.keygen().unwrap();
        let dek = [0x42u8; 32];
        assert!(ctx.kem_encrypt(&dek, &[]).is_err());
        assert!(ctx.kem_encrypt(&dek, &[0, 0, 0, 0]).is_err());
        assert!(ctx.rekey_gen(&[0, 0, 0, 0], &pk).is_err());
        assert!(ctx.rekey_gen(&sk, &[0, 0, 0, 0]).is_err());
        assert!(ctx.kem_decrypt(&[0, 0, 0, 0], &sk).is_err());

        // Non-canonical coefficient check (flip all bits of last byte in pk)
        let mut bad_pk = pk.clone();
        *bad_pk.last_mut().unwrap() = 0xFF;
        assert!(ctx.kem_encrypt(&dek, &bad_pk).is_err());
    }
}
