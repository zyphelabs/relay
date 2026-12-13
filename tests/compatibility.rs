//! Check the public API against archived pure-Rust fixtures.
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::Value;
use std::path::PathBuf;
use zyphe_relay::{
    dem::DemCiphertext, header, hybrid::hybrid_decrypt, EnvelopeFormat, HybridCiphertext, MultiSuiteEngine, PreEngine,
    PreEngineOptions, DEFAULT_SUITE_ID,
};

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("packages/relay/test/fixtures")
}

fn decode(v: &Value) -> Vec<u8> {
    STANDARD.decode(v.as_str().expect("base64 string")).expect("valid base64")
}

struct Fixture {
    sk: Vec<u8>,
    ct: HybridCiphertext,
    aad: Vec<u8>,
    plaintext: Vec<u8>,
}

fn fixture(name: &str) -> Fixture {
    let v: Value = serde_json::from_slice(&std::fs::read(fixtures().join(name)).unwrap()).unwrap();
    let sk =
        if v["sk"].is_string() { decode(&v["sk"]) } else { std::fs::read(fixtures().join("client_sk.bin")).unwrap() };
    let env = &v["envelope"];
    Fixture {
        sk,
        ct: HybridCiphertext {
            kem: decode(&env["kemCiphertext"]),
            dem: DemCiphertext {
                nonce: decode(&env["dem"]["nonce"]).try_into().unwrap(),
                ciphertext: decode(&env["dem"]["ciphertext"]),
            },
        },
        aad: format!("{}:{}", v["aad"]["vaultId"].as_str().unwrap(), v["aad"]["documentId"].as_str().unwrap())
            .into_bytes(),
        plaintext: decode(&v["plaintext"]),
    }
}

fn header_of(kem: &[u8]) -> header::KemHeader {
    header::parse(kem).unwrap().0
}

#[test]
fn committed_v1_and_v2_fixtures_decrypt_with_every_reader() {
    let ctx = std::fs::read(fixtures().join("context.bin")).unwrap();
    let v2_writer = PreEngine::load(&ctx, DEFAULT_SUITE_ID).unwrap();
    let v1_writer = v2_writer.clone().with_envelope_format(EnvelopeFormat::V1);
    let multi =
        MultiSuiteEngine::load([(DEFAULT_SUITE_ID, &ctx)], DEFAULT_SUITE_ID, PreEngineOptions::default()).unwrap();
    assert_eq!(multi.envelope_format(), EnvelopeFormat::V2);
    let cases = [
        ("owner.json", 1, 0),
        ("employee.json", 1, 2),
        ("client_sealed.json", 1, 0),
        ("owner_v2.json", 2, 0),
        ("delegate_v2.json", 2, 1),
        ("employee_v2.json", 2, 2),
        ("client_sealed_v2.json", 2, 0),
    ];
    for (name, format, hops) in cases {
        let f = fixture(name);
        let h = header_of(&f.ct.kem);
        assert_eq!((h.format_version, h.hop_count, h.suite_id()), (format, hops, 1), "{name}");
        assert_eq!(hybrid_decrypt(&v1_writer, &f.sk, &f.ct, &f.aad).unwrap(), f.plaintext, "{name}");
        assert_eq!(hybrid_decrypt(&v2_writer, &f.sk, &f.ct, &f.aad).unwrap(), f.plaintext, "{name}");
        assert_eq!(hybrid_decrypt(&multi, &f.sk, &f.ct, &f.aad).unwrap(), f.plaintext, "{name}");
        assert!(hybrid_decrypt(&multi, &f.sk, &f.ct, b"vault-1:other").is_err(), "{name}");
    }
}

#[test]
fn committed_v2_header_vector_matches() {
    let v: Value = serde_json::from_slice(&std::fs::read(fixtures().join("header_vectors_v2.json")).unwrap()).unwrap();
    let suite = v["ctxVer"].as_u64().unwrap() as u32;
    let blob = header::wrap_fresh(&decode(&v["ct"]), suite);
    assert_eq!(blob, decode(&v["blob"]));
    let h = header_of(&blob);
    assert_eq!(*header::dem_aad(&h, &decode(&v["aad"])).unwrap(), decode(&v["demAad"]));
}
