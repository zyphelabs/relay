//! Emits deterministic-shape interop fixtures for the @zyphelabs/relay SDK.
//!
//! Run:
//!   cargo run -p zyphe-relay --example gen_wasm_fixtures -- /path/to/fixtures
//!
//! Writes into the explicitly supplied directory. The owner and employee
//! fixtures are keyed to Rust-native keypairs; `client_sealed.json` is only
//! emitted when `client_pk.bin` (from WASM key generation)
//! is present, closing the server-seals-to-client-key direction.
//!
//! Envelope-format-2 vectors are written alongside under `*_v2.json` names
//! (`owner_v2`, `delegate_v2` (1 hop), `employee_v2` (2 hops), `client_sealed_v2`,
//! `header_vectors_v2`); the format-1 files keep their names and shape.

use std::fs;
use std::path::PathBuf;

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::json;
use zyphe_relay::header::{self, EnvelopeFormat, KemHeader};
use zyphe_relay::hybrid::{hybrid_encrypt, HybridCiphertext};
use zyphe_relay::{generate_context_bytes, PreEngine};

const CTX_VER: u32 = 1;

fn b64(b: &[u8]) -> String {
    STANDARD.encode(b)
}

fn envelope_json(ct: &HybridCiphertext) -> serde_json::Value {
    json!({
        "kemCiphertext": b64(&ct.kem),
        "dem": { "nonce": b64(&ct.dem.nonce), "ciphertext": b64(&ct.dem.ciphertext) },
    })
}

fn aad(vault: &str, doc: &str) -> String {
    format!("{vault}:{doc}")
}

fn v2_fixture(sk: Option<&[u8]>, ct: &HybridCiphertext, doc: &str, plaintext: &[u8]) -> serde_json::Value {
    let (h, _) = header::parse(&ct.kem).unwrap();
    assert_eq!(h.format_version, 2);
    let mut v = json!({
        "envelope": envelope_json(ct),
        "aad": { "vaultId": "vault-1", "documentId": doc },
        "plaintext": b64(plaintext),
        "formatVersion": h.format_version,
        "hopCount": h.hop_count,
        "suiteId": h.suite_id(),
    });
    if let Some(sk) = sk {
        v["sk"] = json!(b64(sk));
    }
    v
}

fn write_json(path: PathBuf, v: &serde_json::Value) {
    fs::write(path, serde_json::to_vec_pretty(v).unwrap()).unwrap();
}

fn main() {
    let out = PathBuf::from(std::env::args_os().nth(1).expect("usage: gen_wasm_fixtures <output-directory>"));
    fs::create_dir_all(&out).unwrap();

    // Shared context (also the bytes the SDK loads). Idempotent: reuse an
    // existing context.bin so that a client_pk.bin generated against it
    // stays valid when this generator is re-run to emit client_sealed.json.
    let ctx_path = out.join("context.bin");
    let ctx_bytes = if ctx_path.exists() {
        fs::read(&ctx_path).unwrap()
    } else {
        let bytes = generate_context_bytes().unwrap();
        fs::write(&ctx_path, &bytes).unwrap();
        bytes
    };
    let engine_v2 = PreEngine::load(ctx_bytes, CTX_VER).unwrap();
    let engine = engine_v2.clone().with_envelope_format(EnvelopeFormat::V1);

    // --- Owner fixture (Rust-native keypair, hop 0). ---
    let (owner_sk, owner_pk) = engine.keygen().unwrap();
    let owner_pt = b"the owner document body";
    let owner_ct = hybrid_encrypt(&engine, &owner_pk, owner_pt, aad("vault-1", "doc-1").as_bytes()).unwrap();
    fs::write(
        out.join("owner.json"),
        serde_json::to_vec_pretty(&json!({
            "sk": b64(&owner_sk),
            "envelope": envelope_json(&owner_ct),
            "aad": { "vaultId": "vault-1", "documentId": "doc-1" },
            "plaintext": b64(owner_pt),
        }))
        .unwrap(),
    )
    .unwrap();

    // --- Employee fixture (U -> O -> E, two public hops). ---
    let (sk_u, pk_u) = engine.keygen().unwrap();
    let (sk_o, pk_o) = engine.keygen().unwrap();
    let (sk_e, pk_e) = engine.keygen().unwrap();
    let emp_pt = b"the employee document body";
    let sealed = hybrid_encrypt(&engine, &pk_u, emp_pt, aad("vault-1", "doc-2").as_bytes()).unwrap();
    let rk_uo = engine.rekey_gen(&sk_u, &pk_o).unwrap();
    let rk_oe = engine.rekey_gen(&sk_o, &pk_e).unwrap();
    let kem1 = engine.kem_re_encrypt(&sealed.kem, &rk_uo).unwrap();
    let kem2 = engine.kem_re_encrypt(&kem1, &rk_oe).unwrap();
    let emp_ct = HybridCiphertext { kem: kem2, dem: sealed.dem.clone() };
    fs::write(
        out.join("employee.json"),
        serde_json::to_vec_pretty(&json!({
            "sk": b64(&sk_e),
            "envelope": envelope_json(&emp_ct),
            "aad": { "vaultId": "vault-1", "documentId": "doc-2" },
            "plaintext": b64(emp_pt),
        }))
        .unwrap(),
    )
    .unwrap();

    // --- Client-pk fixture: seal to the WASM-generated pk if present. ---
    let client_pk_path = out.join("client_pk.bin");
    if client_pk_path.exists() {
        let client_pk = fs::read(&client_pk_path).unwrap();
        let client_pt = b"sealed to the wasm client key";
        let client_ct = hybrid_encrypt(&engine, &client_pk, client_pt, aad("vault-1", "doc-3").as_bytes()).unwrap();
        fs::write(
            out.join("client_sealed.json"),
            serde_json::to_vec_pretty(&json!({
                "envelope": envelope_json(&client_ct),
                "aad": { "vaultId": "vault-1", "documentId": "doc-3" },
                "plaintext": b64(client_pt),
            }))
            .unwrap(),
        )
        .unwrap();
        println!("  + client_sealed.json (sealed to client_pk.bin)");
    } else {
        println!("  - client_sealed.json SKIPPED (client_pk.bin absent)");
    }

    // --- Envelope format 2 (suite id bound into the DEM AAD). ---
    let owner_v2_pt = b"the owner document body (envelope v2)";
    let owner_v2 = hybrid_encrypt(&engine_v2, &owner_pk, owner_v2_pt, aad("vault-1", "doc-1").as_bytes()).unwrap();
    write_json(out.join("owner_v2.json"), &v2_fixture(Some(&owner_sk), &owner_v2, "doc-1", owner_v2_pt));

    let chain_v2_pt = b"the delegated document body (envelope v2)";
    let sealed_v2 = hybrid_encrypt(&engine_v2, &pk_u, chain_v2_pt, aad("vault-1", "doc-4").as_bytes()).unwrap();
    let hop1 =
        HybridCiphertext { kem: engine.kem_re_encrypt(&sealed_v2.kem, &rk_uo).unwrap(), dem: sealed_v2.dem.clone() };
    let hop2 = HybridCiphertext { kem: engine.kem_re_encrypt(&hop1.kem, &rk_oe).unwrap(), dem: sealed_v2.dem.clone() };
    write_json(out.join("delegate_v2.json"), &v2_fixture(Some(&sk_o), &hop1, "doc-4", chain_v2_pt));
    write_json(out.join("employee_v2.json"), &v2_fixture(Some(&sk_e), &hop2, "doc-4", chain_v2_pt));

    if client_pk_path.exists() {
        let client_pk = fs::read(&client_pk_path).unwrap();
        let client_pt = b"sealed to the wasm client key (envelope v2)";
        let client_ct = hybrid_encrypt(&engine_v2, &client_pk, client_pt, aad("vault-1", "doc-5").as_bytes()).unwrap();
        write_json(out.join("client_sealed_v2.json"), &v2_fixture(None, &client_ct, "doc-5", client_pt));
        println!("  + client_sealed_v2.json (sealed to client_pk.bin)");
    }

    // --- Golden header vector (wrap a known ciphertext at ctx version 258). ---
    let hv = header::wrap_fresh_with_format(&[0xAA, 0xBB], EnvelopeFormat::V1, 258);
    fs::write(
        out.join("header_vectors.json"),
        serde_json::to_vec_pretty(&json!({ "ct": b64(&[0xAAu8, 0xBB]), "ctxVer": 258, "blob": b64(&hv) })).unwrap(),
    )
    .unwrap();

    // --- Golden format-2 header + DEM AAD vector. ---
    let hv2 = header::wrap_fresh_with_format(&[0xAA, 0xBB], EnvelopeFormat::V2, 258);
    let caller_aad = b"vault-1:doc-1";
    let h2 = KemHeader { format_version: 2, hop_count: 0, context_version: 258 };
    write_json(
        out.join("header_vectors_v2.json"),
        &json!({
            "ct": b64(&[0xAAu8, 0xBB]),
            "ctxVer": 258,
            "formatVersion": 2,
            "blob": b64(&hv2),
            "aad": b64(caller_aad),
            "demAad": b64(&header::dem_aad(&h2, caller_aad).unwrap()),
        }),
    );

    println!("wrote fixtures to {}", out.display());
}
