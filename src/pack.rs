//! 32-byte DEK ↔ 256 plaintext coefficients (one bit per coefficient, LSB-first).
use crate::error::PreError;

/// 32 bytes → 256 coefficients (one bit per coefficient, LSB-first within each byte).
pub fn pack_dek(dek: &[u8; 32]) -> Vec<i64> {
    let mut out = Vec::with_capacity(256);
    for &b in dek.iter() {
        for i in 0..8 {
            out.push(((b >> i) & 1) as i64);
        }
    }
    out
}

/// 256 coefficients (values reduced mod 2, may arrive in [-1,1]) → 32 bytes.
pub fn unpack_dek(slots: &[i64]) -> Result<[u8; 32], PreError> {
    if slots.len() < 256 {
        return Err(PreError::InvalidInput(format!("expected >=256 coefficients, got {}", slots.len())));
    }
    let mut dek = [0u8; 32];
    for (byte_idx, chunk) in slots[..256].chunks(8).enumerate() {
        let mut b = 0u8;
        for (i, &c) in chunk.iter().enumerate() {
            if c.rem_euclid(2) == 1 {
                b |= 1 << i;
            }
        }
        dek[byte_idx] = b;
    }
    Ok(dek)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pack_unpack_roundtrip() {
        let dek: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(3));
        assert_eq!(unpack_dek(&pack_dek(&dek)).unwrap(), dek);
    }

    #[test]
    fn unpack_handles_negative_coeffs() {
        let mut slots: Vec<i64> = pack_dek(&[0xFF; 32]).into_iter().map(|v| if v == 1 { -1 } else { 0 }).collect();
        slots.truncate(256);
        assert_eq!(unpack_dek(&slots).unwrap(), [0xFF; 32]);
    }
}
