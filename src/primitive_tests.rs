//! Bounded adversarial corpus, not exhaustive fuzzing or a cryptographic proof.
use crate::{params::SYSTEM_PARAMS, scheme::BgvCryptoParameters, serial};
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;

#[test]
fn hostile_archives_reject_structural_corruption_and_preserve_canonical_encoding() {
    let p = BgvCryptoParameters::from_context_params(&SYSTEM_PARAMS).unwrap();
    let (sk, pk) = p.keygen().unwrap();
    let ek = p.rekey_gen(&sk, &pk).unwrap();
    let ct = p.encrypt(&pk, &[1, 0, 1]).unwrap();
    let archives = [
        serial::serialize_context(&p).unwrap(),
        serial::serialize_secret_key(&sk, &p).unwrap(),
        serial::serialize_public_key(&pk, &p).unwrap(),
        serial::serialize_eval_key(&ek, &p).unwrap(),
        serial::serialize_ciphertext(&ct, &p).unwrap(),
    ];
    let roundtrip = |tag: usize, b: &[u8]| match tag {
        0 => serial::deserialize_context(b).and_then(|v| serial::serialize_context(&v)),
        1 => serial::deserialize_secret_key(b, &p).and_then(|v| serial::serialize_secret_key(&v, &p)),
        2 => serial::deserialize_public_key(b, &p).and_then(|v| serial::serialize_public_key(&v, &p)),
        3 => serial::deserialize_eval_key(b, &p).and_then(|v| serial::serialize_eval_key(&v, &p)),
        4 => serial::deserialize_ciphertext(b, &p).and_then(|v| serial::serialize_ciphertext(&v, &p)),
        _ => unreachable!(),
    };
    let mut rng = ChaCha20Rng::seed_from_u64(0x7365637572697479);
    for (tag, original) in archives.iter().enumerate() {
        assert_eq!(roundtrip(tag, original).unwrap(), *original);
        let mut cuts: Vec<_> = (0..original.len().min(100)).collect();
        cuts.extend([original.len() / 2, original.len() - 1]);
        cuts.extend((0..32).map(|_| rng.gen_range(0..original.len())));
        for end in cuts {
            assert!(roundtrip(tag, &original[..end]).is_err(), "tag {tag}, truncation {end}");
        }
        for pos in 0..6 {
            let mut bad = original.clone();
            bad[pos] ^= 0xff;
            assert!(roundtrip(tag, &bad).is_err());
        }
        let mut trailing = original.clone();
        trailing.push(0);
        assert!(roundtrip(tag, &trailing).is_err());
        for other in 0..archives.len() {
            if tag != other {
                assert!(roundtrip(other, original).is_err(), "type confusion {tag} -> {other}");
            }
        }
        // Valid coefficient changes need not be rejected: PRE is unauthenticated.
        // Every accepted mutation must still have one canonical byte encoding.
        for _ in 0..64 {
            let mut mutated = original.clone();
            let pos = rng.gen_range(0..mutated.len());
            mutated[pos] ^= 1 << rng.gen_range(0..8);
            if let Ok(encoded) = roundtrip(tag, &mutated) {
                assert_eq!(encoded, mutated);
            }
        }
        if tag == 0 {
            continue;
        }
        let first_poly = if tag == 3 { 8 } else { 6 };
        let poly_size = 2 + 8192 * (3 + 7 + 7);
        let poly_count = if tag == 1 {
            1
        } else if tag == 3 {
            24
        } else {
            2
        };
        for poly in 0..poly_count {
            let start = first_poly + poly * poly_size;
            for (offset, values) in [(start, &[0, 4, 255][..]), (start + 1, &[0, 2, 255][..])] {
                for value in values {
                    let mut bad = original.clone();
                    bad[offset] = *value;
                    assert!(roundtrip(tag, &bad).is_err(), "tag {tag} poly {poly} header");
                }
            }
            let mut start = start + 2;
            for (tower, width) in [3, 7, 7].into_iter().enumerate() {
                let q = p.ntt_towers[tower].modulus;
                for coefficient in [0, 8191] {
                    for value in [q, (1u64 << (width * 8)) - 1] {
                        let mut bad = original.clone();
                        let at = start + coefficient * width;
                        bad[at..at + width].copy_from_slice(&value.to_le_bytes()[..width]);
                        assert!(roundtrip(tag, &bad).is_err(), "tag {tag} poly {poly} tower {tower}");
                    }
                }
                start += 8192 * width;
            }
        }
        if tag == 3 {
            for count in [0u16, 11, 13, u16::MAX] {
                let mut bad = original.clone();
                bad[6..8].copy_from_slice(&count.to_le_bytes());
                assert!(roundtrip(tag, &bad).is_err());
            }
        }
    }
}

#[test]
fn raw_decryption_oracle_exposes_secret_support() {
    use crate::{
        poly::{DcrtPoly, PolyFormat},
        scheme::Ciphertext,
        PreContext,
    };
    let p = BgvCryptoParameters::from_context_params(&SYSTEM_PARAMS).unwrap();
    let ctx = PreContext::load(&serial::serialize_context(&p).unwrap()).unwrap();
    let (sk, _) = p.keygen().unwrap();
    // c0=0, c1=1 yields s mod 2. Both -1 and +1 map to 1:
    // this reveals the zero/nonzero support, not the sign or the whole key.
    let c0 = DcrtPoly::zero(3, p.ring_dim, PolyFormat::Evaluation);
    let mut c1 = DcrtPoly::from_signed_coeffs(&[1], &p.ntt_towers);
    c1.switch_to_evaluation(&p.ntt_towers);
    let crafted = serial::serialize_ciphertext(&Ciphertext { c0, c1 }, &p).unwrap();
    let sk_bytes = serial::serialize_secret_key(&sk, &p).unwrap();
    let leaked = ctx.decrypt_coef_packed(&sk_bytes, &crafted, p.ring_dim).unwrap();
    let mut secret = sk.s.clone();
    secret.switch_to_coefficient(&p.ntt_towers);
    let support: Vec<i64> = secret.towers[0].iter().map(|&x| i64::from(x != 0)).collect();
    assert!(support.contains(&0) && support.contains(&1));
    assert_eq!(leaked, support);
    // This guards the documented threat-model boundary. Raw decrypt must never
    // be an attacker-accessible oracle; successful parsing is not authenticity.
}

#[test]
fn repeated_encryptions_use_fresh_randomness() {
    use crate::PreContext;
    use std::collections::HashSet;
    let ctx = PreContext::load(&PreContext::generate(&SYSTEM_PARAMS).unwrap()).unwrap();
    let (sk, pk) = ctx.keygen().unwrap();
    let dek = [0x42; 32];
    let mut ciphertexts = HashSet::new();
    for _ in 0..32 {
        let ct = ctx.kem_encrypt(&dek, &pk).unwrap();
        assert_eq!(ctx.kem_decrypt(&ct, &sk).unwrap(), dek);
        assert!(ciphertexts.insert(ct), "repeated ciphertext for identical plaintext");
    }
    // Detects catastrophic deterministic/reused randomness, not entropy quality.
}
