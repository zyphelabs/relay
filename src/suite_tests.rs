//! Suite registry, envelope format 2 and multi-suite engine behaviour.

#[cfg(feature = "async")]
use crate::hybrid::{hybrid_decrypt_async, hybrid_encrypt_async};
use crate::{
    generate_context_bytes, header,
    hybrid::{hybrid_decrypt, hybrid_encrypt, HybridCiphertext},
    EnvelopeFormat, MultiSuiteEngine, PreCoreError, PreEngine, PreEngineOptions, SuiteRegistry, SuiteStatus,
};

const TEST_SUITE: u32 = 1001;

fn options(entries: &[(u32, SuiteStatus)], format: EnvelopeFormat) -> PreEngineOptions {
    PreEngineOptions {
        registry: SuiteRegistry::for_testing(entries.iter().copied()).unwrap(),
        envelope_format: format,
        ..PreEngineOptions::default()
    }
}

fn header_of(kem: &[u8]) -> header::KemHeader {
    header::parse(kem).unwrap().0
}

#[test]
fn default_v2_round_trip_at_zero_one_and_two_hops() {
    let eng = PreEngine::load(generate_context_bytes().unwrap(), 1).unwrap();
    let (sk_u, pk_u) = eng.keygen().unwrap();
    let (sk_o, pk_o) = eng.keygen().unwrap();
    let (sk_e, pk_e) = eng.keygen().unwrap();
    let rk_uo = eng.rekey_gen(&sk_u, &pk_o).unwrap();
    let rk_oe = eng.rekey_gen(&sk_o, &pk_e).unwrap();
    let body = b"v2 body";
    let aad = b"record:42";
    let ct0 = hybrid_encrypt(&eng, &pk_u, body, aad).unwrap();
    let ct1 = HybridCiphertext { kem: eng.kem_re_encrypt(&ct0.kem, &rk_uo).unwrap(), dem: ct0.dem.clone() };
    let ct2 = HybridCiphertext { kem: eng.kem_re_encrypt(&ct1.kem, &rk_oe).unwrap(), dem: ct0.dem.clone() };
    for (hops, ct, sk) in [(0, &ct0, &sk_u), (1, &ct1, &sk_o), (2, &ct2, &sk_e)] {
        assert_eq!(&ct.kem[..4], &[b'Z', b'P', 2, hops]);
        assert_eq!(header_of(&ct.kem).suite_id(), 1);
        assert_eq!(hybrid_decrypt(&eng, sk, ct, aad).unwrap(), body, "hop {hops}");
        assert!(hybrid_decrypt(&eng, sk, ct, b"record:43").is_err(), "hop {hops}");
    }
    // The DEM was sealed with the format-2 AAD, so the raw caller AAD does not open it.
    let dek = eng.kem_decrypt_zeroizing(&ct0.kem, &sk_u).unwrap();
    assert!(crate::dem::dem_decrypt(&dek, &ct0.dem, aad).is_err());

    #[cfg(feature = "async")]
    tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(async {
        let ct = hybrid_encrypt_async(eng.clone(), pk_u.clone(), body.to_vec(), aad.to_vec())
            .await
            .unwrap();
        assert_eq!(ct.kem[2], 2);
        let kem = eng.kem_re_encrypt_async(ct.kem.clone(), rk_uo.clone()).await.unwrap();
        assert_eq!(&kem[2..4], &[2, 1]);
        let ct = HybridCiphertext { kem, dem: ct.dem };
        assert_eq!(hybrid_decrypt_async(eng.clone(), sk_o.clone(), ct, aad.to_vec()).await.unwrap(), body);
    });
}

#[test]
fn v2_header_tampering_fails_decryption() {
    // Two suites over the same context bytes: a forged suite id still reaches a
    // KEM that can decrypt, so any rejection below comes from the DEM AAD.
    let bytes = generate_context_bytes().unwrap();
    let entries = [(1, SuiteStatus::Active), (TEST_SUITE, SuiteStatus::Active)];
    let multi =
        MultiSuiteEngine::load([(1, &bytes), (TEST_SUITE, &bytes)], 1, options(&entries, EnvelopeFormat::V2)).unwrap();
    let single = multi.engine(1).unwrap().clone();
    let (sk, pk) = multi.keygen().unwrap();
    let (sk_o, pk_o) = multi.keygen().unwrap();
    let aad = b"record:42";
    let v2 = hybrid_encrypt(&multi, &pk, b"body", aad).unwrap();
    assert_eq!(hybrid_decrypt(&multi, &sk, &v2, aad).unwrap(), b"body");

    let tamper = |ct: &HybridCiphertext, f: &dyn Fn(&mut Vec<u8>)| {
        let mut bad = ct.clone();
        f(&mut bad.kem);
        bad
    };
    let set_suite = |id: u32| move |kem: &mut Vec<u8>| kem[4..8].copy_from_slice(&id.to_le_bytes());

    // Suite id changed: the DEM rejects it, even though the KEM opened.
    let forged = tamper(&v2, &set_suite(TEST_SUITE));
    assert!(multi.kem_decrypt(&forged.kem, &sk).is_ok());
    assert!(matches!(hybrid_decrypt(&multi, &sk, &forged, aad), Err(PreCoreError::DecryptFailed)));
    // A single-suite engine refuses the foreign suite id outright.
    assert!(matches!(
        hybrid_decrypt(&single, &sk, &forged, aad),
        Err(PreCoreError::ContextVersionMismatch { expected: 1, found: TEST_SUITE })
    ));
    // Format downgrade 2 -> 1.
    let downgraded = tamper(&v2, &|kem| kem[2] = 1);
    assert!(matches!(hybrid_decrypt(&multi, &sk, &downgraded, aad), Err(PreCoreError::DecryptFailed)));
    // Still detected after a hop.
    let rk = multi.rekey_gen(&sk, &pk_o).unwrap();
    let hop = HybridCiphertext { kem: multi.kem_re_encrypt(&v2.kem, &rk).unwrap(), dem: v2.dem.clone() };
    assert_eq!(hybrid_decrypt(&multi, &sk_o, &hop, aad).unwrap(), b"body");
    assert!(matches!(
        hybrid_decrypt(&multi, &sk_o, &tamper(&hop, &set_suite(TEST_SUITE)), aad),
        Err(PreCoreError::DecryptFailed)
    ));
    assert!(matches!(
        hybrid_decrypt(&multi, &sk_o, &tamper(&hop, &|kem| kem[2] = 1), aad),
        Err(PreCoreError::DecryptFailed)
    ));

    // Format upgrade 1 -> 2 on a v1 envelope.
    let v1_writer = single.clone().with_envelope_format(EnvelopeFormat::V1);
    let v1 = hybrid_encrypt(&v1_writer, &pk, b"body", aad).unwrap();
    assert_eq!(v1.kem[2], 1);
    assert!(matches!(
        hybrid_decrypt(&multi, &sk, &tamper(&v1, &|kem| kem[2] = 2), aad),
        Err(PreCoreError::DecryptFailed)
    ));
    // Characterization: a v1 envelope does not bind its suite id.
    assert_eq!(hybrid_decrypt(&multi, &sk, &tamper(&v1, &set_suite(TEST_SUITE)), aad).unwrap(), b"body");
    // Unsupported formats are rejected by the parser.
    for fmt in [0u8, 3] {
        assert!(matches!(
            hybrid_decrypt(&multi, &sk, &tamper(&v2, &|kem| kem[2] = fmt), aad),
            Err(PreCoreError::MalformedBlob(_))
        ));
    }
}

#[test]
fn suite_status_is_enforced() {
    let bytes = generate_context_bytes().unwrap();
    // Unknown suite id.
    assert!(matches!(PreEngine::load(&bytes, 2), Err(PreCoreError::UnknownSuite(2))));
    // Retired: the engine cannot be built, so every operation is refused.
    let retired = options(&[(1, SuiteStatus::Retired)], EnvelopeFormat::V1);
    assert!(matches!(PreEngine::load_with_options(&bytes, 1, retired.clone()), Err(PreCoreError::SuiteRetired(1))));
    assert!(matches!(MultiSuiteEngine::load([(1, &bytes)], 1, retired), Err(PreCoreError::SuiteRetired(1))));

    // Data written while the suite was active...
    let active = PreEngine::load(&bytes, 1).unwrap().with_envelope_format(EnvelopeFormat::V2);
    let (sk_u, pk_u) = active.keygen().unwrap();
    let (sk_o, pk_o) = active.keygen().unwrap();
    let ct = hybrid_encrypt(&active, &pk_u, b"existing", b"v:d").unwrap();

    // ...stays usable once the suite is decrypt-only.
    let ro =
        PreEngine::load_with_options(&bytes, 1, options(&[(1, SuiteStatus::DecryptOnly)], EnvelopeFormat::V2)).unwrap();
    assert_eq!(ro.suite().status(), SuiteStatus::DecryptOnly);
    assert!(matches!(ro.kem_encrypt(&[1; 32], &pk_u), Err(PreCoreError::SuiteDecryptOnly(1))));
    assert!(matches!(hybrid_encrypt(&ro, &pk_u, b"new", b"v:d"), Err(PreCoreError::SuiteDecryptOnly(1))));
    assert_eq!(hybrid_decrypt(&ro, &sk_u, &ct, b"v:d").unwrap(), b"existing");
    let (sk_e, pk_e) = ro.keygen().unwrap();
    let rk = ro.rekey_gen(&sk_u, &pk_o).unwrap();
    let rk2 = ro.rekey_gen(&sk_o, &pk_e).unwrap();
    let hop = HybridCiphertext { kem: ro.kem_re_encrypt(&ct.kem, &rk).unwrap(), dem: ct.dem.clone() };
    assert_eq!(hybrid_decrypt(&ro, &sk_o, &hop, b"v:d").unwrap(), b"existing");
    let hop2 = HybridCiphertext { kem: ro.kem_re_encrypt(&hop.kem, &rk2).unwrap(), dem: ct.dem.clone() };
    assert_eq!(hybrid_decrypt(&ro, &sk_e, &hop2, b"v:d").unwrap(), b"existing");

    #[cfg(feature = "async")]
    tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(async {
        assert!(matches!(ro.kem_encrypt_async([1; 32], pk_u.clone()).await, Err(PreCoreError::SuiteDecryptOnly(1))));
        assert!(matches!(
            hybrid_encrypt_async(ro.clone(), pk_u.clone(), b"new".to_vec(), b"v:d".to_vec()).await,
            Err(PreCoreError::SuiteDecryptOnly(1))
        ));
        assert!(ro.keygen_async().await.is_ok());
        assert!(ro.rekey_gen_async(sk_u.clone(), pk_o.clone()).await.is_ok());
        let kem2 = ro.kem_re_encrypt_async(hop.kem.clone(), rk2).await.unwrap();
        let hop2 = HybridCiphertext { kem: kem2, dem: ct.dem.clone() };
        assert_eq!(hybrid_decrypt_async(ro.clone(), sk_e, hop2, b"v:d".to_vec()).await.unwrap(), b"existing");
    });

    // A multi-suite engine whose current suite is decrypt-only reads but never writes.
    let multi = MultiSuiteEngine::load([(1, &bytes)], 1, options(&[(1, SuiteStatus::DecryptOnly)], EnvelopeFormat::V2))
        .unwrap();
    assert!(matches!(hybrid_encrypt(&multi, &pk_u, b"new", b"v:d"), Err(PreCoreError::SuiteDecryptOnly(1))));
    assert_eq!(hybrid_decrypt(&multi, &sk_u, &ct, b"v:d").unwrap(), b"existing");
}

#[test]
fn migration_rehearsal_between_two_suites() {
    let bytes = generate_context_bytes().unwrap();
    let both = [(1, &bytes), (TEST_SUITE, &bytes)];
    let aad = b"record:42";

    // Legacy data sealed under suite 1 with a V1 writer.
    let legacy = PreEngine::load(&bytes, 1).unwrap().with_envelope_format(EnvelopeFormat::V1);
    let (sk_u, pk_u) = legacy.keygen().unwrap();
    let (sk_o, pk_o) = legacy.keygen().unwrap();
    let old = hybrid_encrypt(&legacy, &pk_u, b"legacy body", aad).unwrap();
    assert_eq!(&old.kem[..8], &[b'Z', b'P', 1, 0, 1, 0, 0, 0]);

    // Stage 1: both suites active, writers switched to the new suite and to v2.
    let staged = options(&[(1, SuiteStatus::Active), (TEST_SUITE, SuiteStatus::Active)], EnvelopeFormat::V2);
    let multi = MultiSuiteEngine::load(both, TEST_SUITE, staged).unwrap();
    // Open under suite 1 and re-seal (fresh DEK) under the new suite, with the owner online.
    let body = hybrid_decrypt(&multi, &sk_u, &old, aad).unwrap();
    let (new_sk, new_pk) = multi.current_engine().keygen_tagged().unwrap();
    let (new_delegate_sk, new_delegate_pk) = multi.current_engine().keygen_tagged().unwrap();
    let new = hybrid_encrypt(&multi, &new_pk, &body, aad).unwrap();
    assert!(hybrid_decrypt(&multi, &sk_u, &new, aad).is_err());
    assert!(hybrid_decrypt(&multi, &new_sk, &old, aad).is_err());
    let h = header_of(&new.kem);
    assert_eq!((h.format_version, h.suite_id()), (2, TEST_SUITE));
    // Both copies remain readable while both suites are loaded, including after a hop.
    assert_eq!(hybrid_decrypt(&multi, &sk_u, &old, aad).unwrap(), b"legacy body");
    assert_eq!(hybrid_decrypt(&multi, &new_sk, &new, aad).unwrap(), b"legacy body");
    let rk_old = multi.engine(1).unwrap().rekey_gen(&sk_u, &pk_o).unwrap();
    let rk_new = multi.engine(TEST_SUITE).unwrap().rekey_gen(&new_sk, &new_delegate_pk).unwrap();
    for (ct, rk, suite, delegate_sk) in
        [(&old, &rk_old, 1, sk_o.as_slice()), (&new, &rk_new, TEST_SUITE, new_delegate_sk.as_slice())]
    {
        let kem = multi.kem_re_encrypt(&ct.kem, rk).unwrap();
        assert_eq!(header_of(&kem).suite_id(), suite);
        let hop = HybridCiphertext { kem, dem: ct.dem.clone() };
        assert_eq!(hybrid_decrypt(&multi, delegate_sk, &hop, aad).unwrap(), b"legacy body");
    }

    // Stage 2: suite 1 marked decrypt-only.
    let draining = options(&[(1, SuiteStatus::DecryptOnly), (TEST_SUITE, SuiteStatus::Active)], EnvelopeFormat::V2);
    let multi = MultiSuiteEngine::load(both, TEST_SUITE, draining).unwrap();
    let fresh = hybrid_encrypt(&multi, &new_pk, b"fresh", aad).unwrap();
    assert_eq!(header_of(&fresh.kem).suite_id(), TEST_SUITE);
    assert!(matches!(multi.engine(1).unwrap().kem_encrypt(&[0; 32], &pk_u), Err(PreCoreError::SuiteDecryptOnly(1))));
    assert_eq!(hybrid_decrypt(&multi, &sk_u, &old, aad).unwrap(), b"legacy body");
    assert_eq!(hybrid_decrypt(&multi, &new_sk, &new, aad).unwrap(), b"legacy body");
    assert!(multi.kem_re_encrypt(&old.kem, &rk_old).is_ok());
    #[cfg(feature = "async")]
    tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(async {
        let ct = hybrid_encrypt_async(multi.clone(), new_pk.clone(), b"async".to_vec(), aad.to_vec())
            .await
            .unwrap();
        assert_eq!(header_of(&ct.kem).suite_id(), TEST_SUITE);
        for (ct, sk) in [(old.clone(), sk_u.clone()), (ct, new_sk.to_vec())] {
            assert!(hybrid_decrypt_async(multi.clone(), sk, ct, aad.to_vec()).await.is_ok());
        }
        let dek = multi.kem_decrypt_async(old.kem.clone(), sk_u.clone()).await.unwrap();
        assert_eq!(dek, legacy.kem_decrypt(&old.kem, &sk_u).unwrap());
    });

    // Stage 3: suite 1 unloaded; leftovers are reported distinctly.
    let only_new = options(&[(1, SuiteStatus::DecryptOnly), (TEST_SUITE, SuiteStatus::Active)], EnvelopeFormat::V2);
    let multi = MultiSuiteEngine::load([(TEST_SUITE, &bytes)], TEST_SUITE, only_new).unwrap();
    assert!(matches!(hybrid_decrypt(&multi, &sk_u, &old, aad), Err(PreCoreError::SuiteNotLoaded(1))));
    assert!(matches!(multi.kem_re_encrypt(&old.kem, &rk_old), Err(PreCoreError::SuiteNotLoaded(1))));
    assert_eq!(hybrid_decrypt(&multi, &new_sk, &new, aad).unwrap(), b"legacy body");
    assert!(matches!(multi.engine(1), Err(PreCoreError::SuiteNotLoaded(1))));
}

#[test]
fn tagged_keys_are_checked_by_every_engine_path() {
    use crate::keys::{KeyKind, SuiteKey};
    let bytes = generate_context_bytes().unwrap();
    let opts = options(&[(1, SuiteStatus::Active), (TEST_SUITE, SuiteStatus::Active)], EnvelopeFormat::V2);
    let multi = MultiSuiteEngine::load([(1, &bytes), (TEST_SUITE, &bytes)], TEST_SUITE, opts).unwrap();
    let current = multi.current_engine();
    let old = multi.engine(1).unwrap();
    let (sk, pk) = current.keygen_tagged().unwrap();
    assert_eq!(&pk[..8], b"ZPK\x01\xe9\x03\0\0");
    assert_eq!(SuiteKey::parse(&sk).unwrap().kind, KeyKind::Secret);
    assert_eq!(SuiteKey::parse(&pk).unwrap().kind, KeyKind::Public);
    assert!(SuiteKey::parse(&pk[..8]).is_err());
    let mut invalid = pk.clone();
    invalid[3] = 2;
    assert!(current.kem_encrypt(&[0; 32], &invalid).is_err());
    assert!(old.kem_encrypt(&[0; 32], &pk).is_err());
    assert!(current.kem_encrypt(&[0; 32], &sk).is_err());
    let (other_sk, other_pk) = old.keygen_tagged().unwrap();
    let ct = current.kem_encrypt(&[1; 32], &pk).unwrap();
    assert!(multi.kem_decrypt(&ct, &other_sk).is_err());
    assert!(current.rekey_gen(&sk, &other_pk).is_err());
    let rk = old.rekey_gen(&other_sk, &other_pk).unwrap();
    assert_eq!(SuiteKey::parse(&rk).unwrap().kind, KeyKind::Rekey);
    assert!(multi.kem_re_encrypt(&ct, &rk).is_err());
    #[cfg(feature = "async")]
    tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(async {
        assert!(current.rekey_gen_async(sk.to_vec(), other_pk).await.is_err());
        let rk = current.rekey_gen_async(sk.to_vec(), pk).await.unwrap();
        let hop = multi.kem_re_encrypt_async(ct, rk).await.unwrap();
        assert_eq!(multi.kem_decrypt_async(hop, sk.to_vec()).await.unwrap(), [1; 32]);
    });
}
