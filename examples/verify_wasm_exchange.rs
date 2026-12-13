//! Verifies fresh WASM-generated ciphertexts (envelope formats 1 and 2) and seals
//! responses to the WASM public key in both formats.
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use std::{fs, path::PathBuf};
use zyphe_relay::{
    dem::DemCiphertext,
    header,
    hybrid::{hybrid_decrypt, hybrid_encrypt, HybridCiphertext},
    EnvelopeFormat, PreEngine,
};
fn decode(v: &Value) -> Vec<u8> {
    STANDARD.decode(v.as_str().unwrap()).unwrap()
}
fn envelope(v: &Value) -> HybridCiphertext {
    HybridCiphertext {
        kem: decode(&v["kemCiphertext"]),
        dem: DemCiphertext {
            nonce: decode(&v["dem"]["nonce"]).try_into().unwrap(),
            ciphertext: decode(&v["dem"]["ciphertext"]),
        },
    }
}
fn envelope_json(ct: &HybridCiphertext) -> Value {
    json!({"kemCiphertext": STANDARD.encode(&ct.kem), "dem": {"nonce": STANDARD.encode(ct.dem.nonce), "ciphertext": STANDARD.encode(&ct.dem.ciphertext)}})
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = PathBuf::from(std::env::args_os().nth(1).expect("usage: verify_wasm_exchange <directory>"));
    let engine = PreEngine::load(fs::read(dir.join("context.bin"))?, 1)?;
    let engine_v1 = engine.clone().with_envelope_format(EnvelopeFormat::V1);
    let f: Value = serde_json::from_slice(&fs::read(dir.join("exchange.json"))?)?;
    let aad = decode(&f["aad"]);
    let body = decode(&f["plaintext"]);
    let sk = decode(&f["sk"]);
    for (key, format) in [("envelope", 1u8), ("envelopeV2", 2)] {
        let ct = envelope(&f[key]);
        assert_eq!(header::parse(&ct.kem)?.0.format_version, format, "{key}");
        assert_eq!(hybrid_decrypt(&engine, &sk, &ct, &aad)?, body);
        assert!(hybrid_decrypt(&engine, &sk, &ct, b"wrong aad").is_err());
    }
    let wasm_hop = envelope(&f["delegated"]);
    let delegate_sk = fs::read(dir.join("delegate.sk"))?;
    assert_eq!(header::parse(&wasm_hop.kem)?.0.hop_count, 1);
    assert_eq!(hybrid_decrypt(&engine, &delegate_sk, &wasm_hop, &aad)?, body);
    let next = engine.re_encrypt(wasm_hop, &fs::read(dir.join("second.rk"))?)?;
    assert_eq!(hybrid_decrypt(&engine, &sk, &next, &aad)?, body);
    fs::write(dir.join("two_hops.json"), serde_json::to_vec(&envelope_json(&next))?)?;
    let reply = hybrid_encrypt(&engine_v1, &decode(&f["pk"]), &body, &aad)?;
    fs::write(dir.join("reply.json"), serde_json::to_vec(&envelope_json(&reply))?)?;
    let reply_v2 = hybrid_encrypt(&engine, &decode(&f["pk"]), &body, &aad)?;
    fs::write(dir.join("reply_v2.json"), serde_json::to_vec(&envelope_json(&reply_v2))?)?;
    let mut delegated = reply_v2;
    delegated.kem = engine.kem_re_encrypt(&delegated.kem, &fs::read(dir.join("grant.rk"))?)?;
    fs::write(dir.join("delegated.json"), serde_json::to_vec(&envelope_json(&delegated))?)?;
    let (secret, public) = engine.keygen_tagged()?;
    let native = hybrid_encrypt(&engine, &public, &body, &aad)?;
    fs::write(dir.join("rust.sk"), &*secret)?;
    fs::write(dir.join("rust.json"), serde_json::to_vec(&envelope_json(&native))?)?;
    println!("PASS: Rust accepted WASM v1 and v2 serialization and rejected wrong AAD");
    Ok(())
}
