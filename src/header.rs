//! `ZP` KEM header framing and the format-dependent DEM AAD.
//!
//! Layout (8 bytes): `"ZP"`, `format_version` (u8), `hop_count` (u8),
//! `context_version` (u32 LE). The `context_version` field holds the suite id
//! (see [`crate::suite`]).
//!
//! The header itself is never authenticated by the KEM. For
//! [`EnvelopeFormat::V2`] the format version and suite id are bound into the
//! DEM AAD (see [`dem_aad`]) and therefore checked when the body is decrypted.
//! `hop_count` is never bound: it changes on every re-encryption hop while the
//! DEM ciphertext is copied unchanged.

use std::borrow::Cow;

use crate::error::PreCoreError;

const MAGIC: [u8; 2] = *b"ZP"; // Zyphe PRE
const HEADER_LEN: usize = 8; // magic(2) + fmt(1) + hop(1) + ctx_ver(4)
pub const MAX_HOPS: u8 = 2;

/// Prefix of the format-2 DEM AAD: `"ZPAAD" || 0x02 || suite_id (u32 LE)`.
pub const DEM_AAD_V2_MAGIC: [u8; 5] = *b"ZPAAD";
/// Length of the fixed format-2 DEM AAD prefix.
pub const DEM_AAD_V2_PREFIX_LEN: usize = DEM_AAD_V2_MAGIC.len() + 1 + 4;

/// Envelope format version stored in byte 2 of the KEM header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[repr(u8)]
pub enum EnvelopeFormat {
    /// DEM AAD = caller AAD. Neither the format nor the suite id is authenticated.
    V1 = 1,
    /// DEM AAD = `"ZPAAD" || 0x02 || suite_id (u32 LE) || caller AAD`.
    #[default]
    V2 = 2,
}

impl EnvelopeFormat {
    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

impl TryFrom<u8> for EnvelopeFormat {
    type Error = PreCoreError;

    fn try_from(v: u8) -> Result<Self, PreCoreError> {
        match v {
            1 => Ok(EnvelopeFormat::V1),
            2 => Ok(EnvelopeFormat::V2),
            other => Err(PreCoreError::MalformedBlob(format!("format {other} unsupported"))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KemHeader {
    pub format_version: u8,
    pub hop_count: u8,
    /// Suite id (historically called the context version).
    pub context_version: u32,
}

impl KemHeader {
    /// The suite id carried in the `context_version` field.
    pub fn suite_id(&self) -> u32 {
        self.context_version
    }

    /// The envelope format, failing on unsupported values.
    pub fn format(&self) -> Result<EnvelopeFormat, PreCoreError> {
        EnvelopeFormat::try_from(self.format_version)
    }
}

/// Wrap fresh ciphertext bytes at hop 0 using the default envelope format (V2).
pub fn wrap_fresh(ct: &[u8], context_version: u32) -> Vec<u8> {
    wrap_fresh_with_format(ct, EnvelopeFormat::default(), context_version)
}

/// Wrap fresh ciphertext bytes at hop 0 with an explicit envelope format.
pub fn wrap_fresh_with_format(ct: &[u8], format: EnvelopeFormat, context_version: u32) -> Vec<u8> {
    encode(KemHeader { format_version: format.as_u8(), hop_count: 0, context_version }, ct)
}

pub fn encode(h: KemHeader, ct: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + ct.len());
    out.extend_from_slice(&MAGIC);
    out.push(h.format_version);
    out.push(h.hop_count);
    out.extend_from_slice(&h.context_version.to_le_bytes());
    out.extend_from_slice(ct);
    out
}

/// Split a blob into (header, ZPRE ciphertext bytes). Accepts formats 1 and 2.
pub fn parse(blob: &[u8]) -> Result<(KemHeader, &[u8]), PreCoreError> {
    if blob.len() < HEADER_LEN || blob[0..2] != MAGIC {
        return Err(PreCoreError::MalformedBlob("bad magic or too short".into()));
    }
    let h = KemHeader {
        format_version: blob[2],
        hop_count: blob[3],
        context_version: u32::from_le_bytes([blob[4], blob[5], blob[6], blob[7]]),
    };
    h.format()?;
    if h.hop_count > MAX_HOPS {
        return Err(PreCoreError::UnsupportedHopCount(h.hop_count));
    }
    Ok((h, &blob[HEADER_LEN..]))
}

/// [`next_hop`] with an owned copy of the inner ciphertext.
pub fn prepare_hop(blob: &[u8], expected_ctx_ver: u32) -> Result<(Vec<u8>, KemHeader), PreCoreError> {
    next_hop(blob, expected_ctx_ver).map(|(ct, h)| (ct.to_vec(), h))
}

/// Verify version, reject if already at MAX_HOPS, return (inner_ct, next_header) for a hop.
///
/// The next header keeps the format version and suite id of `blob`. Nothing in
/// the header is authenticated here: the proxy cannot verify any of it.
pub fn next_hop(blob: &[u8], expected_ctx_ver: u32) -> Result<(&[u8], KemHeader), PreCoreError> {
    let (h, ct) = parse(blob)?;
    if h.context_version != expected_ctx_ver {
        return Err(PreCoreError::ContextVersionMismatch { expected: expected_ctx_ver, found: h.context_version });
    }
    if h.hop_count >= MAX_HOPS {
        return Err(PreCoreError::UnsupportedHopCount(h.hop_count));
    }
    Ok((ct, KemHeader { hop_count: h.hop_count + 1, ..h }))
}

/// DEM AAD for an envelope with header `h` and caller AAD `aad`.
///
/// - Format 1: `aad` unchanged.
/// - Format 2: `"ZPAAD" || 0x02 || suite_id (u32 LE) || aad` (fixed 10-byte prefix).
///
/// `hop_count` is deliberately not included.
pub fn dem_aad<'a>(h: &KemHeader, aad: &'a [u8]) -> Result<Cow<'a, [u8]>, PreCoreError> {
    match h.format()? {
        EnvelopeFormat::V1 => Ok(Cow::Borrowed(aad)),
        EnvelopeFormat::V2 => {
            let mut out = Vec::with_capacity(DEM_AAD_V2_PREFIX_LEN + aad.len());
            out.extend_from_slice(&DEM_AAD_V2_MAGIC);
            out.push(EnvelopeFormat::V2.as_u8());
            out.extend_from_slice(&h.context_version.to_le_bytes());
            out.extend_from_slice(aad);
            Ok(Cow::Owned(out))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fresh_then_two_hops_then_reject() {
        let blob0 = wrap_fresh(b"CT", 5);
        let (ct, h1) = prepare_hop(&blob0, 5).unwrap();
        assert_eq!(h1.hop_count, 1);
        let blob1 = encode(h1, &ct);
        let (ct2, h2) = prepare_hop(&blob1, 5).unwrap();
        assert_eq!(h2.hop_count, 2);
        let blob2 = encode(h2, &ct2);
        assert!(matches!(prepare_hop(&blob2, 5), Err(PreCoreError::UnsupportedHopCount(2))));
    }
    #[test]
    fn ctx_version_mismatch_rejected() {
        let blob = wrap_fresh(b"CT", 5);
        assert!(matches!(prepare_hop(&blob, 6), Err(PreCoreError::ContextVersionMismatch { .. })));
    }
    #[test]
    fn bad_magic_rejected() {
        assert!(parse(b"XXshort").is_err());
    }
    #[test]
    fn hop_count_above_max_rejected_on_parse() {
        let bad = encode(KemHeader { format_version: 1, hop_count: 3, context_version: 1 }, b"CT");
        assert!(matches!(parse(&bad), Err(PreCoreError::UnsupportedHopCount(3))));
    }
    #[test]
    fn v2_layout_parses_and_hops_preserve_format_and_suite() {
        let blob0 = wrap_fresh_with_format(&[0xAA, 0xBB], EnvelopeFormat::V2, 258);
        assert_eq!(blob0, [0x5A, 0x50, 2, 0, 2, 1, 0, 0, 0xAA, 0xBB]);
        let (h0, ct) = parse(&blob0).unwrap();
        assert_eq!(h0, KemHeader { format_version: 2, hop_count: 0, context_version: 258 });
        assert_eq!(ct, [0xAA, 0xBB]);
        let (ct1, h1) = prepare_hop(&blob0, 258).unwrap();
        assert_eq!(h1, KemHeader { format_version: 2, hop_count: 1, context_version: 258 });
        let (_, h2) = prepare_hop(&encode(h1, &ct1), 258).unwrap();
        assert_eq!(h2, KemHeader { format_version: 2, hop_count: 2, context_version: 258 });
    }
    #[test]
    fn unsupported_formats_rejected() {
        for fmt in [0u8, 3, 0xFF] {
            let blob = encode(KemHeader { format_version: fmt, hop_count: 0, context_version: 1 }, b"CT");
            assert!(matches!(parse(&blob), Err(PreCoreError::MalformedBlob(_))), "format {fmt}");
            assert!(prepare_hop(&blob, 1).is_err());
            let h = KemHeader { format_version: fmt, hop_count: 0, context_version: 1 };
            assert!(dem_aad(&h, b"x").is_err());
        }
    }
    #[test]
    fn dem_aad_layout() {
        let v1 = KemHeader { format_version: 1, hop_count: 2, context_version: 258 };
        assert_eq!(&*dem_aad(&v1, b"v:d").unwrap(), b"v:d");
        assert!(matches!(dem_aad(&v1, b"v:d").unwrap(), Cow::Borrowed(_)));
        let v2 = KemHeader { format_version: 2, hop_count: 0, context_version: 0x0403_0201 };
        assert_eq!(&*dem_aad(&v2, b"v:d").unwrap(), b"ZPAAD\x02\x01\x02\x03\x04v:d");
        // hop_count is not bound.
        let v2_hop = KemHeader { hop_count: 2, ..v2 };
        assert_eq!(dem_aad(&v2, b"v:d").unwrap(), dem_aad(&v2_hop, b"v:d").unwrap());
        assert_eq!(dem_aad(&v2, b"").unwrap().len(), DEM_AAD_V2_PREFIX_LEN);
    }
}
