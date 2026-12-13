//! Canonical binary wire format (`ZPRE`) for BGVrns Context, SecretKey, PublicKey,
//! EvalKey, and Ciphertext with strict bounds and length checks.
//!
//! Coefficients modulo `q_i` are bit-packed to the exact byte width of `q_i`:
//! - For `q_0 = 1_032_193` (20 bits): 3 bytes per coefficient (`24 KB` per tower)
//! - For `q_1, q_2 < 2^49` (49 bits): 7 bytes per coefficient (`56 KB` per tower)
//!
//! Every deserialized coefficient `c` is strictly verified to satisfy `c < q_i`,
//! preventing non-canonical malleability and out-of-bounds integer attacks.

use std::sync::Arc;
use zeroize::Zeroize;

use crate::error::PreError;
use crate::math::get_msb;
use crate::params::ContextParams;
use crate::poly::{DcrtPoly, PolyFormat};
use crate::scheme::{BgvCryptoParameters, Ciphertext, EvalKey, PublicKey, SecretKey};

const MAGIC: [u8; 4] = *b"ZPRE";
const WIRE_VERSION: u8 = 1;
const HEADER_LEN: usize = 6;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ObjectTag {
    Context = 0x01,
    SecretKey = 0x02,
    PublicKey = 0x03,
    EvalKey = 0x04,
    Ciphertext = 0x05,
}

/// Number of bytes required to store a coefficient modulo `q` (`ceil(msb(q) / 8)`).
#[inline]
fn bytes_per_coeff(q: u64) -> usize {
    let bits = get_msb(q - 1) as usize;
    bits.div_ceil(8).max(1)
}

/// Exact serialized byte length of a polynomial with `num_towers` active towers.
fn encoded_poly_size(num_towers: usize, crypto: &BgvCryptoParameters) -> usize {
    let coeffs_bytes: usize = crypto.ntt_towers[..num_towers]
        .iter()
        .map(|t| crypto.ring_dim * bytes_per_coeff(t.modulus))
        .sum();
    2 + coeffs_bytes
}

fn write_header(out: &mut Vec<u8>, tag: ObjectTag) {
    out.extend_from_slice(&MAGIC);
    out.push(WIRE_VERSION);
    out.push(tag as u8);
}

fn verify_header(bytes: &[u8], expected_tag: ObjectTag) -> Result<usize, PreError> {
    if bytes.len() < HEADER_LEN {
        return Err(PreError::Deserialize("Buffer too short for ZPRE header".into()));
    }
    if bytes[0..4] != MAGIC {
        return Err(PreError::Deserialize("Invalid ZPRE magic".into()));
    }
    if bytes[4] != WIRE_VERSION {
        return Err(PreError::Deserialize(format!("Unsupported ZPRE wire version {}", bytes[4])));
    }
    if bytes[5] != expected_tag as u8 {
        return Err(PreError::Deserialize(format!(
            "Unexpected ZPRE object tag 0x{:02x}, expected 0x{:02x}",
            bytes[5], expected_tag as u8
        )));
    }
    Ok(HEADER_LEN)
}

fn serialize_poly(poly: &DcrtPoly, crypto: &BgvCryptoParameters, out: &mut Vec<u8>) {
    let num_towers = poly.num_towers();
    out.push(num_towers as u8);
    out.push(match poly.format {
        PolyFormat::Coefficient => 0,
        PolyFormat::Evaluation => 1,
    });
    for i in 0..num_towers {
        let q = crypto.ntt_towers[i].modulus;
        let bpc = bytes_per_coeff(q);
        for &coeff in &poly.towers[i] {
            let le = coeff.to_le_bytes();
            out.extend_from_slice(&le[..bpc]);
        }
    }
}

fn zeroize_towers(towers: &mut [Vec<u64>]) {
    for t in towers.iter_mut() {
        t.zeroize();
    }
}

fn deserialize_poly(
    bytes: &[u8],
    offset: &mut usize,
    crypto: &BgvCryptoParameters,
    expected_towers: Option<usize>,
) -> Result<DcrtPoly, PreError> {
    if *offset + 2 > bytes.len() {
        return Err(PreError::Deserialize("Unexpected EOF reading polynomial header".into()));
    }
    let num_towers = bytes[*offset] as usize;
    let fmt_byte = bytes[*offset + 1];
    *offset += 2;

    if num_towers == 0 || num_towers > crypto.ntt_towers.len() {
        return Err(PreError::Deserialize(format!("Invalid polynomial tower count {num_towers}")));
    }
    if let Some(exp) = expected_towers {
        if num_towers != exp {
            return Err(PreError::Deserialize(format!("Expected {exp} towers, found {num_towers}")));
        }
    }
    let format = match fmt_byte {
        0 => PolyFormat::Coefficient,
        1 => PolyFormat::Evaluation,
        _ => return Err(PreError::Deserialize(format!("Invalid polynomial format byte {fmt_byte}"))),
    };

    let ring_dim = crypto.ring_dim;
    let mut towers: Vec<Vec<u64>> = Vec::with_capacity(num_towers);
    for i in 0..num_towers {
        let q = crypto.ntt_towers[i].modulus;
        let bpc = bytes_per_coeff(q);
        let needed = match ring_dim.checked_mul(bpc) {
            Some(n) => n,
            None => {
                zeroize_towers(&mut towers);
                return Err(PreError::Deserialize("Tower byte size overflow".into()));
            }
        };
        if *offset + needed > bytes.len() {
            zeroize_towers(&mut towers);
            return Err(PreError::Deserialize("Unexpected EOF reading polynomial coefficients".into()));
        }

        let mut vec = Vec::with_capacity(ring_dim);
        for _ in 0..ring_dim {
            let mut buf = [0u8; 8];
            buf[..bpc].copy_from_slice(&bytes[*offset..*offset + bpc]);
            *offset += bpc;
            let coeff = u64::from_le_bytes(buf);
            if coeff >= q {
                vec.zeroize();
                zeroize_towers(&mut towers);
                return Err(PreError::Deserialize(format!("Non-canonical coefficient {coeff} >= modulus {q}")));
            }
            vec.push(coeff);
        }
        towers.push(vec);
    }

    Ok(DcrtPoly { towers, format })
}

/// Serialize `BgvCryptoParameters` into compact `ZPRE` Context bytes.
pub fn serialize_context(crypto: &BgvCryptoParameters) -> Result<Vec<u8>, PreError> {
    let mut out = Vec::with_capacity(HEADER_LEN + 53 + crypto.ntt_towers.len() * 8);
    write_header(&mut out, ObjectTag::Context);
    out.extend_from_slice(&crypto.params.plaintext_modulus.to_le_bytes());
    out.extend_from_slice(&crypto.params.digit_size.to_le_bytes());
    out.extend_from_slice(&crypto.params.statistical_security.to_le_bytes());
    out.extend_from_slice(&crypto.params.num_adversarial_queries.to_le_bytes());
    out.extend_from_slice(&crypto.params.pre_num_hops.to_le_bytes());
    out.extend_from_slice(&crypto.params.multiplicative_depth.to_le_bytes());
    out.extend_from_slice(&crypto.params.ring_dim.to_le_bytes());
    out.extend_from_slice(&crypto.sigma.to_bits().to_le_bytes());
    out.extend_from_slice(&crypto.flooding_sigma.to_bits().to_le_bytes());
    out.push(crypto.ntt_towers.len() as u8);
    for t in &crypto.ntt_towers {
        out.extend_from_slice(&t.modulus.to_le_bytes());
    }
    Ok(out)
}

fn parse_context_fields(bytes: &[u8]) -> Result<(ContextParams, Vec<u64>, f64, f64), PreError> {
    let mut offset = verify_header(bytes, ObjectTag::Context).map_err(|e| PreError::ContextLoad(e.to_string()))?;
    // Fixed parameter block: 8 + 4 + 4 + 8 + 4 + 4 + 4 + 8 + 8 + 1 = 53 bytes
    if offset + 53 > bytes.len() {
        return Err(PreError::ContextLoad("Buffer too short for context parameters".into()));
    }
    let read_u64 = |off: &mut usize| -> u64 {
        let v = u64::from_le_bytes(bytes[*off..*off + 8].try_into().unwrap());
        *off += 8;
        v
    };
    let read_u32 = |off: &mut usize| -> u32 {
        let v = u32::from_le_bytes(bytes[*off..*off + 4].try_into().unwrap());
        *off += 4;
        v
    };

    let plaintext_modulus = read_u64(&mut offset);
    let digit_size = read_u32(&mut offset);
    let statistical_security = read_u32(&mut offset);
    let num_adversarial_queries = read_u64(&mut offset);
    let pre_num_hops = read_u32(&mut offset);
    let multiplicative_depth = read_u32(&mut offset);
    let ring_dim = read_u32(&mut offset);
    let sigma = f64::from_bits(read_u64(&mut offset));
    let flooding_sigma = f64::from_bits(read_u64(&mut offset));
    let num_towers = bytes[offset] as usize;
    offset += 1;

    if num_towers == 0 || num_towers > 16 {
        return Err(PreError::ContextLoad(format!("Invalid context tower count {num_towers}")));
    }
    if offset + num_towers * 8 != bytes.len() {
        return Err(PreError::ContextLoad("Context byte length mismatch".into()));
    }

    let mut moduli_q = Vec::with_capacity(num_towers);
    for _ in 0..num_towers {
        moduli_q.push(read_u64(&mut offset));
    }

    let params = ContextParams {
        plaintext_modulus,
        digit_size,
        statistical_security,
        num_adversarial_queries,
        pre_num_hops,
        multiplicative_depth,
        ring_dim,
    };

    Ok((params, moduli_q, sigma, flooding_sigma))
}

/// Deserialize `BgvCryptoParameters` from `ZPRE` Context bytes, returning a shared cached `Arc`.
pub fn deserialize_context_cached(bytes: &[u8]) -> Result<Arc<BgvCryptoParameters>, PreError> {
    let (params, moduli_q, sigma, flooding_sigma) = parse_context_fields(bytes)?;
    BgvCryptoParameters::from_params_and_moduli_cached(params, moduli_q, sigma, flooding_sigma)
        .map_err(|e| PreError::ContextLoad(e.to_string()))
}

/// Deserialize `BgvCryptoParameters` from `ZPRE` Context bytes.
#[cfg(test)]
pub fn deserialize_context(bytes: &[u8]) -> Result<BgvCryptoParameters, PreError> {
    let cached = deserialize_context_cached(bytes)?;
    Ok((*cached).clone())
}

/// Serialize `SecretKey` with exact upfront capacity (avoiding intermediate reallocations).
pub fn serialize_secret_key(sk: &SecretKey, crypto: &BgvCryptoParameters) -> Result<Vec<u8>, PreError> {
    let cap = HEADER_LEN + encoded_poly_size(sk.s.num_towers(), crypto);
    let mut out = Vec::with_capacity(cap);
    write_header(&mut out, ObjectTag::SecretKey);
    serialize_poly(&sk.s, crypto, &mut out);
    debug_assert_eq!(out.len(), cap);
    Ok(out)
}

/// Deserialize `SecretKey` with strict canonical bounds checking.
pub fn deserialize_secret_key(bytes: &[u8], crypto: &BgvCryptoParameters) -> Result<SecretKey, PreError> {
    let mut offset = verify_header(bytes, ObjectTag::SecretKey)?;
    let s = deserialize_poly(bytes, &mut offset, crypto, Some(crypto.ntt_towers.len()))?;
    if offset != bytes.len() {
        return Err(PreError::Deserialize("Trailing bytes in SecretKey archive".into()));
    }
    if s.format != PolyFormat::Evaluation {
        return Err(PreError::Deserialize("SecretKey must be in EVALUATION format".into()));
    }
    Ok(SecretKey { s })
}

/// Serialize `PublicKey` with exact upfront capacity.
pub fn serialize_public_key(pk: &PublicKey, crypto: &BgvCryptoParameters) -> Result<Vec<u8>, PreError> {
    let cap = HEADER_LEN + encoded_poly_size(pk.b.num_towers(), crypto) + encoded_poly_size(pk.a.num_towers(), crypto);
    let mut out = Vec::with_capacity(cap);
    write_header(&mut out, ObjectTag::PublicKey);
    serialize_poly(&pk.b, crypto, &mut out);
    serialize_poly(&pk.a, crypto, &mut out);
    debug_assert_eq!(out.len(), cap);
    Ok(out)
}

/// Deserialize `PublicKey` with strict canonical bounds checking.
pub fn deserialize_public_key(bytes: &[u8], crypto: &BgvCryptoParameters) -> Result<PublicKey, PreError> {
    let mut offset = verify_header(bytes, ObjectTag::PublicKey)?;
    let num_towers = crypto.ntt_towers.len();
    let b = deserialize_poly(bytes, &mut offset, crypto, Some(num_towers))?;
    let a = deserialize_poly(bytes, &mut offset, crypto, Some(num_towers))?;
    if offset != bytes.len() {
        return Err(PreError::Deserialize("Trailing bytes in PublicKey archive".into()));
    }
    if b.format != PolyFormat::Evaluation || a.format != PolyFormat::Evaluation {
        return Err(PreError::Deserialize("PublicKey polynomials must be in EVALUATION format".into()));
    }
    Ok(PublicKey { b, a })
}

/// Serialize `EvalKey` with exact upfront capacity.
pub fn serialize_eval_key(ek: &EvalKey, crypto: &BgvCryptoParameters) -> Result<Vec<u8>, PreError> {
    let body_size: usize = ek
        .b_parts
        .iter()
        .zip(ek.a_parts.iter())
        .map(|(b, a)| encoded_poly_size(b.num_towers(), crypto) + encoded_poly_size(a.num_towers(), crypto))
        .sum();
    let cap = HEADER_LEN + 2 + body_size;
    let mut out = Vec::with_capacity(cap);
    write_header(&mut out, ObjectTag::EvalKey);
    let count = ek.b_parts.len() as u16;
    out.extend_from_slice(&count.to_le_bytes());
    for (b, a) in ek.b_parts.iter().zip(ek.a_parts.iter()) {
        serialize_poly(b, crypto, &mut out);
        serialize_poly(a, crypto, &mut out);
    }
    debug_assert_eq!(out.len(), cap);
    Ok(out)
}

/// Deserialize `EvalKey` with strict canonical bounds checking.
pub fn deserialize_eval_key(bytes: &[u8], crypto: &BgvCryptoParameters) -> Result<EvalKey, PreError> {
    let mut offset = verify_header(bytes, ObjectTag::EvalKey)?;
    if offset + 2 > bytes.len() {
        return Err(PreError::Deserialize("Buffer too short for EvalKey window count".into()));
    }
    let count = u16::from_le_bytes(bytes[offset..offset + 2].try_into().unwrap()) as usize;
    offset += 2;
    let expected_windows = crypto.total_bv_windows();
    if count != expected_windows {
        return Err(PreError::Deserialize(format!(
            "EvalKey window count {count} does not match expected {expected_windows}"
        )));
    }
    let num_towers = crypto.ntt_towers.len();
    let mut b_parts = Vec::with_capacity(count);
    let mut a_parts = Vec::with_capacity(count);
    for _ in 0..count {
        let b = deserialize_poly(bytes, &mut offset, crypto, Some(num_towers))?;
        let a = deserialize_poly(bytes, &mut offset, crypto, Some(num_towers))?;
        if b.format != PolyFormat::Evaluation || a.format != PolyFormat::Evaluation {
            return Err(PreError::Deserialize("EvalKey polynomials must be in EVALUATION format".into()));
        }
        b_parts.push(b);
        a_parts.push(a);
    }
    if offset != bytes.len() {
        return Err(PreError::Deserialize("Trailing bytes in EvalKey archive".into()));
    }
    Ok(EvalKey { b_parts, a_parts })
}

/// Serialize `Ciphertext` with exact upfront capacity.
pub fn serialize_ciphertext(ct: &Ciphertext, crypto: &BgvCryptoParameters) -> Result<Vec<u8>, PreError> {
    let cap =
        HEADER_LEN + encoded_poly_size(ct.c0.num_towers(), crypto) + encoded_poly_size(ct.c1.num_towers(), crypto);
    let mut out = Vec::with_capacity(cap);
    write_header(&mut out, ObjectTag::Ciphertext);
    serialize_poly(&ct.c0, crypto, &mut out);
    serialize_poly(&ct.c1, crypto, &mut out);
    debug_assert_eq!(out.len(), cap);
    Ok(out)
}

/// Deserialize `Ciphertext` with strict canonical bounds checking.
pub fn deserialize_ciphertext(bytes: &[u8], crypto: &BgvCryptoParameters) -> Result<Ciphertext, PreError> {
    let mut offset = verify_header(bytes, ObjectTag::Ciphertext)?;
    let c0 = deserialize_poly(bytes, &mut offset, crypto, None)?;
    let c1 = deserialize_poly(bytes, &mut offset, crypto, Some(c0.num_towers()))?;
    if offset != bytes.len() {
        return Err(PreError::Deserialize("Trailing bytes in Ciphertext archive".into()));
    }
    if c0.format != PolyFormat::Evaluation || c1.format != PolyFormat::Evaluation {
        return Err(PreError::Deserialize("Ciphertext polynomials must be in EVALUATION format".into()));
    }
    Ok(Ciphertext { c0, c1 })
}
