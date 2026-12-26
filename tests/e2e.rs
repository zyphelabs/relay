use zyphe_relay::generate_context_bytes;
use zyphe_relay::hybrid::{hybrid_decrypt, hybrid_encrypt};
use zyphe_relay::PreEngine;

fn engine() -> PreEngine {
    PreEngine::load(generate_context_bytes().unwrap(), 1).unwrap()
}

#[test]
fn two_hop_user_org_employee_recovers_plaintext() {
    let eng = engine();
    let (sk_u, pk_u) = eng.keygen().unwrap();
    let (sk_o, pk_o) = eng.keygen().unwrap();
    let (sk_e, pk_e) = eng.keygen().unwrap();
    let rk_uo = eng.rekey_gen(&sk_u, &pk_o).unwrap();
    let rk_oe = eng.rekey_gen(&sk_o, &pk_e).unwrap();
    let body = b"KYC verification result payload";
    let aad = b"vault-uuid:document-uuid";
    let ct = hybrid_encrypt(&eng, &pk_u, body, aad).unwrap();
    assert_eq!(hybrid_decrypt(&eng, &sk_u, &ct, aad).unwrap(), body); // owner reads
    let kem_o = eng.kem_re_encrypt(&ct.kem, &rk_uo).unwrap();
    let kem_e = eng.kem_re_encrypt(&kem_o, &rk_oe).unwrap();
    let ct_for_e = zyphe_relay::hybrid::HybridCiphertext { kem: kem_e, dem: ct.dem.clone() };
    assert_eq!(hybrid_decrypt(&eng, &sk_e, &ct_for_e, aad).unwrap(), body); // employee reads

    // The same path on whole envelopes, with rekeys parsed once.
    let (rk_uo, rk_oe) = (eng.load_rekey(&rk_uo).unwrap(), eng.load_rekey(&rk_oe).unwrap());
    let ct_for_e = eng.re_encrypt_with(eng.re_encrypt_with(ct, &rk_uo).unwrap(), &rk_oe).unwrap();
    assert_eq!(eng.decrypt(&sk_e, &ct_for_e, aad).unwrap(), body);
}

#[test]
fn unrelated_key_cannot_read_delegated_payload() {
    let eng = engine();
    let (sk_u, pk_u) = eng.keygen().unwrap();
    let (sk_o, pk_o) = eng.keygen().unwrap();
    let (_sk_e, pk_e) = eng.keygen().unwrap();
    let (sk_x, _pk_x) = eng.keygen().unwrap(); // outsider
    let rk_uo = eng.rekey_gen(&sk_u, &pk_o).unwrap();
    let rk_oe = eng.rekey_gen(&sk_o, &pk_e).unwrap();
    let ct = hybrid_encrypt(&eng, &pk_u, b"secret", b"a").unwrap();
    let kem_e = eng
        .kem_re_encrypt(&eng.kem_re_encrypt(&ct.kem, &rk_uo).unwrap(), &rk_oe)
        .unwrap();
    let ct_for_e = zyphe_relay::hybrid::HybridCiphertext { kem: kem_e, dem: ct.dem.clone() };
    assert!(hybrid_decrypt(&eng, &sk_x, &ct_for_e, b"a").is_err()); // outsider fails (kem_decrypt err OR dem AEAD reject)
}
