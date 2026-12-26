#![forbid(unsafe_code)]
#![doc = include_str!("../README.md")]

mod admission;
mod context;
mod math;
mod pack;
mod params;
mod poly;
#[cfg(test)]
mod primitive_tests;
mod sampling;
mod scheme;
mod serial;
#[cfg(test)]
mod suite_tests;
#[cfg(feature = "wasm")]
mod wasm;

pub mod dem;
pub mod engine;
pub mod error;
pub mod header;
pub mod hybrid;
pub mod keys;
pub mod multi;
pub mod suite;

use context::PreContext;
use params::SYSTEM_PARAMS;

pub use engine::{PreEngine, PreEngineOptions, Rekey};
pub use error::PreCoreError;
pub use header::EnvelopeFormat;
pub use hybrid::{HybridCiphertext, HybridEngine};
pub use multi::MultiSuiteEngine;
pub use suite::{Suite, SuiteRegistry, SuiteStatus, DEFAULT_SUITE_ID};

/// Canonical, public parameters of the built-in suite. Contains no key material.
pub fn generate_context_bytes() -> Result<Vec<u8>, PreCoreError> {
    PreContext::generate(&SYSTEM_PARAMS).map_err(Into::into)
}

/// Authenticated encryption and delegation under a single suite.
pub type Relay = PreEngine;

impl Relay {
    /// Load the built-in suite and write V2 envelopes.
    pub fn new() -> Result<Self, PreCoreError> {
        Self::load(generate_context_bytes()?, DEFAULT_SUITE_ID)
    }

    /// Encrypt a payload with application-defined associated data.
    pub fn encrypt(&self, public_key: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<HybridCiphertext, PreCoreError> {
        hybrid::hybrid_encrypt(self, public_key, plaintext, aad)
    }

    /// Authenticate and open an envelope with the expected associated data.
    pub fn decrypt(&self, secret_key: &[u8], envelope: &HybridCiphertext, aad: &[u8]) -> Result<Vec<u8>, PreCoreError> {
        hybrid::hybrid_decrypt(self, secret_key, envelope, aad)
    }

    /// Transform the encapsulation and move the unchanged body without copying it.
    /// A proxy cannot verify the authentication tag. Authorize the hop before calling.
    pub fn re_encrypt(&self, mut envelope: HybridCiphertext, rekey: &[u8]) -> Result<HybridCiphertext, PreCoreError> {
        envelope.kem = self.kem_re_encrypt(&envelope.kem, rekey)?;
        Ok(envelope)
    }

    /// [`Relay::re_encrypt`] with a rekey already parsed by [`PreEngine::load_rekey`].
    pub fn re_encrypt_with(
        &self,
        mut envelope: HybridCiphertext,
        rekey: &Rekey,
    ) -> Result<HybridCiphertext, PreCoreError> {
        envelope.kem = self.kem_re_encrypt_with(&envelope.kem, rekey)?;
        Ok(envelope)
    }
}

/// Exercise the private canonical codecs with arbitrary public test bytes.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub fn fuzz_codecs(data: &[u8]) {
    let params = scheme::BgvCryptoParameters::system_params_cached().unwrap();
    if let Ok(ctx) = serial::deserialize_context_cached(data) {
        assert_eq!(serial::serialize_context(&ctx).unwrap(), data);
    }
    if let Ok(pk) = serial::deserialize_public_key(data, &params) {
        assert_eq!(serial::serialize_public_key(&pk, &params).unwrap(), data);
    }
    if let Ok(sk) = serial::deserialize_secret_key(data, &params) {
        assert_eq!(serial::serialize_secret_key(&sk, &params).unwrap(), data);
    }
    if let Ok(ct) = serial::deserialize_ciphertext(data, &params) {
        assert_eq!(serial::serialize_ciphertext(&ct, &params).unwrap(), data);
    }
    if let Ok(rk) = serial::deserialize_eval_key(data, &params) {
        assert_eq!(serial::serialize_eval_key(&rk, &params).unwrap(), data);
    }
}
