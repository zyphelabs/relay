use crate::error::PreCoreError;
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand::{rngs::OsRng, RngCore};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DemCiphertext {
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
}

pub(crate) fn dem_encrypt(dek: &[u8; 32], plaintext: &[u8], aad: &[u8]) -> Result<DemCiphertext, PreCoreError> {
    let cipher = XChaCha20Poly1305::new(dek.into());
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);
    let ciphertext = cipher
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: plaintext, aad })
        .map_err(|e| PreCoreError::Dem(e.to_string()))?;
    Ok(DemCiphertext { nonce, ciphertext })
}

pub(crate) fn dem_decrypt(dek: &[u8; 32], dem: &DemCiphertext, aad: &[u8]) -> Result<Vec<u8>, PreCoreError> {
    let cipher = XChaCha20Poly1305::new(dek.into());
    cipher
        .decrypt(XNonce::from_slice(&dem.nonce), Payload { msg: &dem.ciphertext, aad })
        .map_err(|e| PreCoreError::Dem(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn dek() -> [u8; 32] {
        [7u8; 32]
    }

    #[test]
    fn roundtrip() {
        let ct = dem_encrypt(&dek(), b"hello relay", b"record:42").unwrap();
        assert_eq!(dem_decrypt(&dek(), &ct, b"record:42").unwrap(), b"hello relay");
    }
    #[test]
    fn aad_mismatch_fails() {
        let ct = dem_encrypt(&dek(), b"x", b"record:42").unwrap();
        assert!(dem_decrypt(&dek(), &ct, b"record:43").is_err());
    }
    #[test]
    fn tamper_detected() {
        let mut ct = dem_encrypt(&dek(), b"x", b"a").unwrap();
        ct.ciphertext[0] ^= 0xFF;
        assert!(dem_decrypt(&dek(), &ct, b"a").is_err());
    }
}
