//! Optional key framing: "ZPK", version 1, suite id (u32 LE), unmodified ZPRE archive.
//! Metadata prevents accidental mixing. Authenticate stored keys and their provenance separately.
use crate::PreCoreError;

const PREFIX: &[u8; 4] = b"ZPK\x01";
const HEADER: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyKind {
    Secret,
    Public,
    Rekey,
}

/// Routing metadata only. The underlying ZPRE parser validates the key at use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SuiteKey {
    pub suite_id: u32,
    pub kind: KeyKind,
}

impl SuiteKey {
    /// Inspect a tagged key header. Legacy keys have no trustworthy suite id.
    pub fn parse(bytes: &[u8]) -> Result<Self, PreCoreError> {
        if !bytes.starts_with(PREFIX) || bytes.len() <= HEADER + 6 || !bytes[HEADER..].starts_with(b"ZPRE\x01") {
            return Err(PreCoreError::InvalidKeyMaterial);
        }
        let kind = match bytes[HEADER + 5] {
            2 => KeyKind::Secret,
            3 => KeyKind::Public,
            4 => KeyKind::Rekey,
            _ => return Err(PreCoreError::InvalidKeyMaterial),
        };
        let suite_id = u32::from_le_bytes(bytes[4..HEADER].try_into().unwrap());
        Ok(Self { suite_id, kind })
    }
}

pub(crate) fn tag(suite: u32, raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER + raw.len());
    out.extend_from_slice(PREFIX);
    out.extend_from_slice(&suite.to_le_bytes());
    out.extend_from_slice(raw);
    out
}

pub(crate) fn is_tagged(key: &[u8]) -> bool {
    key.starts_with(b"ZPK")
}

pub(crate) fn key_bytes(key: &[u8], expected: u32, kind: KeyKind) -> Result<&[u8], PreCoreError> {
    if !is_tagged(key) {
        return Ok(key); // legacy ZPRE, validated by the primitive
    }
    let metadata = SuiteKey::parse(key)?;
    if metadata.kind != kind {
        return Err(PreCoreError::InvalidKeyMaterial);
    }
    if metadata.suite_id != expected {
        return Err(PreCoreError::ContextVersionMismatch { expected, found: metadata.suite_id });
    }
    Ok(&key[HEADER..])
}
