/// Fixed suite parameters shared by native Rust and WASM.
///
/// Scheme (BGVrns), scaling technique (FIXEDMANUAL), PRE mode (NOISE_FLOODING_HRA), and
/// key-switch technique (BV, digitSize=10) are fixed in the builder and not represented here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextParams {
    pub plaintext_modulus: u64,
    pub digit_size: u32,
    pub statistical_security: u32,
    /// Query count used to size flooding noise.
    pub num_adversarial_queries: u64,
    pub pre_num_hops: u32,
    pub multiplicative_depth: u32,
    pub ring_dim: u32,
}

/// Parameters for suite 1.
///
/// BGVrns / FIXEDMANUAL / NOISE_FLOODING_HRA / BV keyswitch (digitSize=10).
pub const SYSTEM_PARAMS: ContextParams = ContextParams {
    plaintext_modulus: 2,
    digit_size: 10,
    statistical_security: 40,
    num_adversarial_queries: 1_048_576,
    pre_num_hops: 2,
    multiplicative_depth: 0,
    ring_dim: 8192,
};
