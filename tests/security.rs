use zyphe_relay::{
    generate_context_bytes, header,
    hybrid::{hybrid_decrypt, hybrid_encrypt},
    EnvelopeFormat, PreEngine,
};

#[test]
fn hybrid_rejects_substitution_and_tampering_before_returning_plaintext() {
    let eng = PreEngine::load(generate_context_bytes().unwrap(), 1).unwrap();
    let (sk, pk) = eng.keygen().unwrap();
    let (other_sk, other_pk) = eng.keygen().unwrap();
    let aad = b"vault:document";
    let ct = hybrid_encrypt(&eng, &pk, b"secret document", aad).unwrap();
    let other = hybrid_encrypt(&eng, &pk, b"another document", aad).unwrap();
    assert_ne!(ct.kem, other.kem);
    assert!(hybrid_decrypt(&eng, &other_sk, &ct, aad).is_err());
    assert!(hybrid_decrypt(&eng, &sk, &ct, b"vault:other").is_err());
    let mut bad = ct.clone();
    bad.kem = other.kem;
    assert!(hybrid_decrypt(&eng, &sk, &bad, aad).is_err());
    for pos in 0..ct.dem.ciphertext.len() {
        let mut bad = ct.clone();
        bad.dem.ciphertext[pos] ^= 1;
        assert!(hybrid_decrypt(&eng, &sk, &bad, aad).is_err());
    }
    for pos in 0..24 {
        let mut bad = ct.clone();
        bad.dem.nonce[pos] ^= 1;
        assert!(hybrid_decrypt(&eng, &sk, &bad, aad).is_err());
    }
    for len in 0..ct.dem.ciphertext.len() {
        let mut bad = ct.clone();
        bad.dem.ciphertext.truncate(len);
        assert!(hybrid_decrypt(&eng, &sk, &bad, aad).is_err());
    }
    // Delegation changes the KEM while retaining authentication of the body.
    let rk = eng.rekey_gen(&sk, &other_pk).unwrap();
    let mut delegated = ct.clone();
    delegated.kem = eng.kem_re_encrypt(&ct.kem, &rk).unwrap();
    assert_eq!(hybrid_decrypt(&eng, &other_sk, &delegated, aad).unwrap(), b"secret document");
    delegated.dem.ciphertext[0] ^= 1;
    assert!(hybrid_decrypt(&eng, &other_sk, &delegated, aad).is_err());
    // Failures do not poison subsequent legitimate decryptions.
    assert_eq!(hybrid_decrypt(&eng, &sk, &ct, aad).unwrap(), b"secret document");
}

#[test]
fn hop_header_is_not_an_authenticated_authorization_boundary() {
    // The proxy (`prepare_hop`) verifies nothing in either envelope format.
    for format in [EnvelopeFormat::V1, EnvelopeFormat::V2] {
        let blob = header::wrap_fresh_with_format(b"opaque ciphertext", format, 1);
        let (inner, h) = header::prepare_hop(&blob, 1).unwrap();
        let (inner, h) = header::prepare_hop(&header::encode(h, &inner), 1).unwrap();
        let mut exhausted = header::encode(h, &inner);
        assert_eq!(exhausted[2], format as u8);
        assert!(header::prepare_hop(&exhausted, 1).is_err());
        // Characterization of an explicit limitation, not a guarantee of security.
        exhausted[3] = 1;
        assert!(header::prepare_hop(&exhausted, 1).is_ok());
        assert!(header::prepare_hop(&exhausted, 2).is_err());
        exhausted[4..8].copy_from_slice(&2u32.to_le_bytes());
        assert!(header::prepare_hop(&exhausted, 2).is_ok());
    }
}

#[test]
fn v2_authenticates_suite_id_at_decryption_but_never_hop_count() {
    let eng = PreEngine::load(generate_context_bytes().unwrap(), 1)
        .unwrap()
        .with_envelope_format(EnvelopeFormat::V2);
    let (sk, pk) = eng.keygen().unwrap();
    let aad = b"vault:document";
    let ct = hybrid_encrypt(&eng, &pk, b"secret document", aad).unwrap();
    // hop_count is not bound: rewriting it does not affect decryption.
    for hops in [1u8, 2] {
        let mut bad = ct.clone();
        bad.kem[3] = hops;
        assert_eq!(hybrid_decrypt(&eng, &sk, &bad, aad).unwrap(), b"secret document");
    }
    // The format byte and the suite id are bound into the v2 DEM AAD (see
    // src/suite_tests.rs for the case where the forged suite id is loaded).
    let mut bad = ct.clone();
    bad.kem[2] = 1;
    assert!(hybrid_decrypt(&eng, &sk, &bad, aad).is_err());
}
