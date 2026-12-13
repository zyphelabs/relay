use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::Value;
use zyphe_relay::{
    dem::DemCiphertext,
    hybrid::{hybrid_decrypt, hybrid_encrypt, HybridCiphertext},
    PreEngine,
};

fn decode(value: &Value) -> Vec<u8> {
    STANDARD.decode(value.as_str().expect("base64 string")).expect("valid base64")
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Fixtures were regenerated for the pure-Rust engine.
    // They are compatibility fixtures, not an independent oracle.
    let engine = PreEngine::load(include_bytes!("../../../packages/relay/test/fixtures/context.bin").to_vec(), 1)?;
    for fixture in [
        include_str!("../../../packages/relay/test/fixtures/owner.json"),
        include_str!("../../../packages/relay/test/fixtures/employee.json"),
    ] {
        let v: Value = serde_json::from_str(fixture)?;
        let envelope = &v["envelope"];
        let ciphertext = HybridCiphertext {
            kem: decode(&envelope["kemCiphertext"]),
            dem: DemCiphertext {
                nonce: decode(&envelope["dem"]["nonce"]).try_into().expect("24-byte nonce"),
                ciphertext: decode(&envelope["dem"]["ciphertext"]),
            },
        };
        let aad = format!("{}:{}", v["aad"]["vaultId"].as_str().unwrap(), v["aad"]["documentId"].as_str().unwrap());
        assert_eq!(hybrid_decrypt(&engine, &decode(&v["sk"]), &ciphertext, aad.as_bytes())?, decode(&v["plaintext"]));
        assert!(hybrid_decrypt(&engine, &decode(&v["sk"]), &ciphertext, b"wrong aad").is_err());
    }
    let (owner_sk, owner_pk) = engine.keygen()?;
    let (org_sk, org_pk) = engine.keygen()?;
    let (employee_sk, employee_pk) = engine.keygen()?;
    let body = b"standalone Rust PRE: owner -> organization -> employee";
    let aad = b"vault:document:front";
    let mut ciphertext = hybrid_encrypt(&engine, &owner_pk, body, aad)?;
    assert_eq!(hybrid_decrypt(&engine, &owner_sk, &ciphertext, aad)?, body);
    let first = engine.rekey_gen(&owner_sk, &org_pk)?;
    let second = engine.rekey_gen(&org_sk, &employee_pk)?;
    ciphertext.kem = engine.kem_re_encrypt(&ciphertext.kem, &first)?;
    ciphertext.kem = engine.kem_re_encrypt(&ciphertext.kem, &second)?;
    assert_eq!(hybrid_decrypt(&engine, &employee_sk, &ciphertext, aad)?, body);
    assert!(engine.kem_re_encrypt(&ciphertext.kem, &second).is_err());
    println!("PASS: Rust owner/employee fixtures, AAD rejection, native two-hop round trip, hop limit");
    Ok(())
}
