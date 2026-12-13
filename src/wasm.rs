//! Binary SDK bindings. Keep the recovered DEK and unpacked coefficients in Rust.
use crate::{dem::DemCiphertext, EnvelopeFormat, HybridCiphertext, Relay, DEFAULT_SUITE_ID};
use js_sys::{Array, Error, Uint8Array};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

#[wasm_bindgen]
pub struct ContextHandle {
    engine: Relay,
}

fn error(e: impl std::fmt::Display) -> Error {
    Error::new(&e.to_string())
}

#[wasm_bindgen]
impl ContextHandle {
    #[wasm_bindgen(constructor)]
    pub fn new(context: Option<Vec<u8>>, format: u8) -> Result<Self, Error> {
        let format = EnvelopeFormat::try_from(format).map_err(error)?;
        let engine = match context {
            Some(bytes) => Relay::load(bytes, DEFAULT_SUITE_ID),
            None => Relay::new(),
        }
        .map_err(error)?;
        Ok(Self { engine: engine.with_envelope_format(format) })
    }

    pub fn keygen(&self, tagged: bool) -> Result<Array, Error> {
        let (sk, pk) =
            if tagged { self.engine.keygen_tagged() } else { self.engine.keygen_zeroizing() }.map_err(error)?;
        Ok(Array::of2(&Uint8Array::from(sk.as_slice()), &Uint8Array::from(pk.as_slice())))
    }

    pub fn rekey(&self, sk: Vec<u8>, pk: &[u8]) -> Result<Uint8Array, Error> {
        let rk = Zeroizing::new(self.engine.rekey_gen(&Zeroizing::new(sk), pk).map_err(error)?);
        Ok(Uint8Array::from(rk.as_slice()))
    }

    pub fn encrypt(&self, pk: &[u8], plaintext: Vec<u8>, aad: &[u8]) -> Result<Array, Error> {
        let encrypted = self.engine.encrypt(pk, &Zeroizing::new(plaintext), aad).map_err(error)?;
        Ok(Array::of3(
            &Uint8Array::from(encrypted.kem.as_slice()),
            &Uint8Array::from(encrypted.dem.nonce.as_slice()),
            &Uint8Array::from(encrypted.dem.ciphertext.as_slice()),
        ))
    }

    #[wasm_bindgen(js_name = reEncryptKem)]
    pub fn re_encrypt_kem(&self, kem: &[u8], rk: Vec<u8>) -> Result<Vec<u8>, Error> {
        self.engine.kem_re_encrypt(kem, &Zeroizing::new(rk)).map_err(error)
    }

    pub fn decrypt(
        &self,
        sk: Vec<u8>,
        kem: Vec<u8>,
        nonce: &[u8],
        ciphertext: Vec<u8>,
        aad: &[u8],
    ) -> Result<Uint8Array, Error> {
        let sk = Zeroizing::new(sk);
        let failed = || Error::new("decryption failed");
        let nonce = nonce.try_into().map_err(|_| failed())?;
        let envelope = HybridCiphertext { kem, dem: DemCiphertext { nonce, ciphertext } };
        let body = Zeroizing::new(self.engine.decrypt(&sk, &envelope, aad).map_err(|_| failed())?);
        Ok(Uint8Array::from(body.as_slice()))
    }
}
