#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PreCoreError {
    #[error(transparent)]
    Crypto(#[from] PreError),
    #[error("DEM failure: {0}")]
    Dem(String),
    #[error("invalid key material")]
    InvalidKeyMaterial,
    /// The key, the encapsulation, the body or the associated data did not match.
    /// Deliberately carries no detail about which one.
    #[error("decryption failed")]
    DecryptFailed,
    #[error("context version mismatch: expected {expected}, found {found}")]
    ContextVersionMismatch { expected: u32, found: u32 },
    #[error("unsupported hop count: blob already at {0} hops (max 2)")]
    UnsupportedHopCount(u8),
    #[error("malformed KEM blob: {0}")]
    MalformedBlob(String),
    #[error("max_concurrent_requests must be in 1..={max}, got {requested}")]
    InvalidConcurrency { requested: usize, max: usize },
    /// Too many `_async` operations are already waiting. Shed load or retry later.
    #[error("crypto queue is full")]
    Busy,
    #[error("crypto engine unavailable: {0}")]
    Engine(String),
    #[error("unknown crypto suite {0}")]
    UnknownSuite(u32),
    #[error("crypto suite {0} is retired")]
    SuiteRetired(u32),
    #[error("crypto suite {0} is decrypt-only; fresh encryption is refused")]
    SuiteDecryptOnly(u32),
    #[error("crypto suite {0} is not loaded")]
    SuiteNotLoaded(u32),
    #[error("crypto suite {0} listed more than once")]
    DuplicateSuite(u32),
}
/// Errors surfaced by the BGVrns PRE cryptographic layer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PreError {
    #[error("OS entropy source failed: {0}")]
    Entropy(String),
    #[error("context generation failed: {0}")]
    ContextGen(String),
    #[error("context load failed: {0}")]
    ContextLoad(String),
    #[error("keygen failed: {0}")]
    KeyGen(String),
    #[error("rekey_gen failed: {0}")]
    ReKeyGen(String),
    #[error("encrypt failed: {0}")]
    Encrypt(String),
    #[error("re_encrypt failed: {0}")]
    ReEncrypt(String),
    #[error("decrypt failed: {0}")]
    Decrypt(String),
    #[error("serialize failed: {0}")]
    Serialize(String),
    #[error("deserialize failed: {0}")]
    Deserialize(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
}
