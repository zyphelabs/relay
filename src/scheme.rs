//! BGVrns + `NOISE_FLOODING_HRA` + `BV` Key-Switching cryptographic operations,
//! covering parameter generation, key generation, encryption, re-encryption
//! key generation, proxy re-encryption with optional modulus reduction, and
//! decryption.

use std::fmt;
use std::sync::{Arc, OnceLock};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::PreError;
use crate::math::{
    get_msb, last_prime, mod_add, mod_inv, mod_mul_fast_const, prep_mod_mul_const, previous_prime, NttTower,
    MAX_MODULUS_SIZE,
};
use crate::params::{ContextParams, SYSTEM_PARAMS};
use crate::poly::{CrtLevelTable, DcrtPoly, PolyFormat};
use crate::sampling::{csprng, sample_karney_vec, sample_ternary, sample_uniform_mod, BaseDiscreteGaussian};

/// Secret key $s \in \mathcal{R}_Q$ stored in `EVALUATION` format.
/// Automatically zeroized on drop and redacted from `Debug` output.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey {
    pub s: DcrtPoly,
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey([REDACTED])")
    }
}

/// Public key $(p_0, p_1) = (b, a) \in \mathcal{R}_Q^2$ stored in `EVALUATION` format,
/// where $b = t \cdot e - a \cdot s \pmod Q$.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    pub b: DcrtPoly,
    pub a: DcrtPoly,
}

/// BV Re-Encryption Key (`EvalKeyRelinImpl`) containing the $B$ and $A$ polynomial vectors
/// across all RNS towers and base-$2^r$ digit windows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvalKey {
    pub b_parts: Vec<DcrtPoly>,
    pub a_parts: Vec<DcrtPoly>,
}

/// BGVrns Ciphertext $(c_0, c_1) \in \mathcal{R}_{Q_l}^2$ stored in `EVALUATION` format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ciphertext {
    pub c0: DcrtPoly,
    pub c1: DcrtPoly,
}

/// Precomputed BGVrns + `NOISE_FLOODING_HRA` + `BV` cryptographic parameters and NTT tables.
#[derive(Debug, Clone)]
pub struct BgvCryptoParameters {
    pub params: ContextParams,
    pub ring_dim: usize,
    pub noise_scale: u64,
    pub sigma: f64,
    pub flooding_sigma: f64,
    pub ntt_towers: Vec<Arc<NttTower>>,
    pub base_dgg: BaseDiscreteGaussian,
    /// Number of base-$2^r$ windows for each tower $i$: `windows_per_tower[i] = ceil(msb(q_i) / digit_size)`.
    pub windows_per_tower: Vec<usize>,
    /// `negt_inv_mod_q[l] = q_l - (t^-1 mod q_l)` for `ModReduce`.
    pub negt_inv_mod_q: Vec<u64>,
    /// `ql_inv_mod_q[l][i] = q_l^-1 mod q_i` for `i < l`.
    pub ql_inv_mod_q: Vec<Vec<u64>>,
    /// Precomputed CRT interpolation tables indexed by `active_towers - 1`.
    pub(crate) crt_tables: Vec<CrtLevelTable>,
}

static CACHED_SYSTEM_PARAMS: OnceLock<Arc<BgvCryptoParameters>> = OnceLock::new();

impl BgvCryptoParameters {
    /// Return a process-wide cached instance of the pinned `SYSTEM_PARAMS` tables,
    /// avoiding repeated prime search and ~786 KB NTT table construction on every `load`.
    pub fn system_params_cached() -> Result<Arc<Self>, PreError> {
        if let Some(cached) = CACHED_SYSTEM_PARAMS.get() {
            return Ok(Arc::clone(cached));
        }
        let built = Arc::new(Self::from_context_params(&SYSTEM_PARAMS)?);
        let _ = CACHED_SYSTEM_PARAMS.set(Arc::clone(&built));
        Ok(CACHED_SYSTEM_PARAMS.get().map(Arc::clone).unwrap_or(built))
    }

    /// Generate the exact BGVrns + `FIXEDMANUAL` + `NOISE_FLOODING_HRA` + `BV` parameters
    /// from the given context parameters.
    pub fn from_context_params(params: &ContextParams) -> Result<Self, PreError> {
        // This engine implements the supported Relay subset, not arbitrary BGV
        // parameter sets (in particular CRT reconstruction is bounded by u128).
        if params != &SYSTEM_PARAMS {
            return Err(PreError::ContextGen("Only the pinned Relay SYSTEM_PARAMS are supported".into()));
        }
        let n = params.ring_dim as usize;
        let m = (n as u64) * 2;
        let t = params.plaintext_modulus;

        // Default assurance measure = 36.0, distribution parameter = 3.19
        let sigma = 3.19f64;
        let alpha = 36.0f64;
        let b_err = sigma * alpha.sqrt(); // 3.19 * 6.0 = 19.14
        let eval_add_count = 0.0f64;
        let key_switch_count = 0.0f64;

        // Expansion factor delta = 2 * sqrt(N)
        let delta = 2.0 * (n as f64).sqrt();
        // Bkey = 1.0 for UNIFORM_TERNARY with thresholdParties = 1
        let b_key = 1.0f64;

        // Fresh encryption noise: Vnorm = Berr * (1 + 2 * delta * Bkey)
        let fresh_encryption_noise = b_err * (1.0 + 2.0 * delta * b_key);

        // BV keyswitching noise parameters:
        let relin_window = params.digit_size as f64;
        let dcrt_bits_max = MAX_MODULUS_SIZE as f64;
        let k = (dcrt_bits_max / relin_window).floor() + 1.0;
        let num_hops = params.pre_num_hops as f64;

        let stat_sec_half = params.statistical_security / 2;
        let num_queries = params.num_adversarial_queries as f64;
        let flooding_sigma = (12.0 * num_queries).sqrt()
            * 2.0f64.powi((stat_sec_half as i32) - 1)
            * ((eval_add_count + 2.0) * fresh_encryption_noise
                + (key_switch_count + num_hops) * k * delta * (2.0f64.powf(relin_window) - 1.0) * b_err);

        if flooding_sigma.log2() > 59.0 {
            return Err(PreError::ContextGen(format!(
                "Flooding sigma log2 ({:.2}) exceeds 59 bits",
                flooding_sigma.log2()
            )));
        }

        // Tower sizing:
        let flooding_bound = alpha * flooding_sigma;
        let first_mod_lower_bound = 2.0 * (t as f64) * flooding_bound - (t as f64);
        let mut first_mod_size = first_mod_lower_bound.log2().ceil() as u32;
        let mut num_primes = params.pre_num_hops.max(1);
        if first_mod_size > MAX_MODULUS_SIZE {
            first_mod_size = 20;
            num_primes += 1;
        }
        let dcrt_bits_noise = flooding_bound / fresh_encryption_noise;
        let dcrt_bits = dcrt_bits_noise.log2().ceil() as u32;

        // Prime selection for FIXEDMANUAL:
        let mut moduli_q = Vec::with_capacity(num_primes as usize);
        let q0 = last_prime(first_mod_size, m)?;
        moduli_q.push(q0);
        if num_primes > 1 {
            let mut q = last_prime(dcrt_bits, m)?;
            for i in 1..(num_primes as usize) {
                q = previous_prime(q, m)?;
                // Avoid duplicate if firstModSize == dcrtBits
                if i == 1 && q == q0 {
                    q = previous_prime(q, m)?;
                }
                moduli_q.push(q);
            }
        }

        Self::build_tables(params.clone(), moduli_q, sigma, flooding_sigma)
    }

    /// Validate serialized parameters against the pinned Relay parameters and return the cached tables.
    pub fn from_params_and_moduli_cached(
        params: ContextParams,
        moduli_q: Vec<u64>,
        sigma: f64,
        flooding_sigma: f64,
    ) -> Result<Arc<Self>, PreError> {
        if params != SYSTEM_PARAMS {
            return Err(PreError::ContextLoad(
                "Context does not match the pinned Relay cryptographic parameters".into(),
            ));
        }
        let expected = Self::system_params_cached()?;
        if !sigma.is_finite()
            || !flooding_sigma.is_finite()
            || sigma.to_bits() != expected.sigma.to_bits()
            || flooding_sigma.to_bits() != expected.flooding_sigma.to_bits()
            || moduli_q.len() != expected.ntt_towers.len()
            || moduli_q.iter().zip(expected.ntt_towers.iter()).any(|(&q, t)| q != t.modulus)
        {
            return Err(PreError::ContextLoad(
                "Context does not match the pinned Relay cryptographic parameters".into(),
            ));
        }
        Ok(expected)
    }

    fn build_tables(
        params: ContextParams,
        moduli_q: Vec<u64>,
        sigma: f64,
        flooding_sigma: f64,
    ) -> Result<Self, PreError> {
        let ring_dim = params.ring_dim as usize;
        let t = params.plaintext_modulus;
        let digit_size = params.digit_size;

        if moduli_q.is_empty() {
            return Err(PreError::ContextLoad("Empty RNS moduli list".into()));
        }

        let mut ntt_towers = Vec::with_capacity(moduli_q.len());
        let mut windows_per_tower = Vec::with_capacity(moduli_q.len());
        let mut negt_inv_mod_q = Vec::with_capacity(moduli_q.len());

        for &q_i in &moduli_q {
            let tower = Arc::new(NttTower::new(ring_dim, q_i)?);
            ntt_towers.push(tower);
            let sc_num = (get_msb(q_i - 1) as f64 / (digit_size as f64)).ceil() as usize;
            windows_per_tower.push(sc_num);

            let t_inv = mod_inv(t % q_i, q_i)
                .ok_or_else(|| PreError::ContextGen(format!("Plaintext modulus {t} not invertible mod {q_i}")))?;
            negt_inv_mod_q.push(q_i - t_inv);
        }

        let mut ql_inv_mod_q = Vec::with_capacity(moduli_q.len());
        for l in 0..moduli_q.len() {
            let q_l = moduli_q[l];
            let mut row = Vec::with_capacity(l);
            for &q_i in moduli_q.iter().take(l) {
                let inv = mod_inv(q_l % q_i, q_i)
                    .ok_or_else(|| PreError::ContextGen(format!("RNS primes {q_l} and {q_i} not coprime")))?;
                row.push(inv);
            }
            ql_inv_mod_q.push(row);
        }

        let mut crt_tables = Vec::with_capacity(ntt_towers.len());
        for l in 1..=ntt_towers.len() {
            crt_tables.push(CrtLevelTable::from_towers(&ntt_towers[..l]));
        }

        let base_dgg = BaseDiscreteGaussian::new(sigma);

        Ok(Self {
            params,
            ring_dim,
            noise_scale: t,
            sigma,
            flooding_sigma,
            ntt_towers,
            base_dgg,
            windows_per_tower,
            negt_inv_mod_q,
            ql_inv_mod_q,
            crt_tables,
        })
    }

    /// Total number of BV digit windows across all RNS towers.
    pub fn total_bv_windows(&self) -> usize {
        self.windows_per_tower.iter().sum()
    }

    fn validate_eval_poly(
        &self,
        poly: &DcrtPoly,
        min_towers: usize,
        exact_towers: Option<usize>,
        label: &str,
        err: fn(String) -> PreError,
    ) -> Result<(), PreError> {
        let count = poly.num_towers();
        if count < min_towers || count > self.ntt_towers.len() {
            return Err(err(format!("{label} tower count {count} out of bounds")));
        }
        if let Some(exp) = exact_towers {
            if count != exp {
                return Err(err(format!("{label} tower count mismatch: expected {exp}, got {count}")));
            }
        }
        if poly.format != PolyFormat::Evaluation {
            return Err(err(format!("{label} must be in EVALUATION format")));
        }
        if !poly.has_ring_dim(self.ring_dim) {
            return Err(err(format!("{label} ring dimension mismatch: expected {}", self.ring_dim)));
        }
        Ok(())
    }

    /// Generate a fresh `(SecretKey, PublicKey)` pair.
    ///
    /// - $s \leftarrow \{-1, 0, 1\}^N$ (`UNIFORM_TERNARY`), transformed to `EVALUATION`.
    /// - $a \leftarrow \mathcal{U}(\mathcal{R}_Q)$ in `EVALUATION`.
    /// - $e \leftarrow D_{\mathbb{Z}^N, \sigma}$, transformed to `EVALUATION`.
    /// - $b = \text{ns} \cdot e - a \cdot s \pmod Q$.
    pub fn keygen(&self) -> Result<(SecretKey, PublicKey), PreError> {
        let mut rng = csprng()?;
        let num_towers = self.ntt_towers.len();

        let mut s_ternary = sample_ternary(&mut rng, self.ring_dim);
        let mut s = DcrtPoly::from_ternary_coeffs(&s_ternary, &self.ntt_towers);
        s_ternary.zeroize();
        s.switch_to_evaluation(&self.ntt_towers);

        let mut a_towers = Vec::with_capacity(num_towers);
        for t in &self.ntt_towers {
            a_towers.push(sample_uniform_mod(&mut rng, self.ring_dim, t.modulus));
        }
        let a = DcrtPoly { towers: a_towers, format: PolyFormat::Evaluation };

        let mut e_coeffs = self.base_dgg.sample_vec(&mut rng, self.ring_dim);
        let mut e = DcrtPoly::from_signed_coeffs(&e_coeffs, &self.ntt_towers);
        e_coeffs.zeroize();
        e.switch_to_evaluation(&self.ntt_towers);

        // b = ns * e - a * s
        let ns_e = e.scalar_mul(self.noise_scale, &self.ntt_towers);
        let a_s = a.mul(&s, &self.ntt_towers);
        let b = ns_e.sub(&a_s, &self.ntt_towers);

        Ok((SecretKey { s }, PublicKey { b, a }))
    }

    /// Encrypt a coefficient-packed plaintext `coeffs` (values in `{0, 1}`) under `pk`
    /// into a fresh ciphertext.
    ///
    /// - Encode `coeffs` into `m` in `COEFFICIENT` format, then transform `m` to `EVALUATION`.
    /// - Sample $v \leftarrow \{-1, 0, 1\}^N$ (`EVALUATION`), $e_0, e_1 \leftarrow D_{\mathbb{Z}^N, \sigma}$ (`EVALUATION`).
    /// - $c_0 = p_0 \cdot v + \text{ns} \cdot e_0 + m \pmod Q$.
    /// - $c_1 = p_1 \cdot v + \text{ns} \cdot e_1 \pmod Q$.
    pub fn encrypt(&self, pk: &PublicKey, coeffs: &[i64]) -> Result<Ciphertext, PreError> {
        let num_towers = self.ntt_towers.len();
        self.validate_eval_poly(&pk.b, num_towers, Some(num_towers), "PublicKey.b", PreError::Encrypt)?;
        self.validate_eval_poly(&pk.a, num_towers, Some(num_towers), "PublicKey.a", PreError::Encrypt)?;
        if coeffs.len() > self.ring_dim {
            return Err(PreError::Encrypt(format!(
                "Plaintext length {} exceeds ring dimension {}",
                coeffs.len(),
                self.ring_dim
            )));
        }

        let mut rng = csprng()?;

        // Encode plaintext coefficients (padded with zeros to ring_dim) and transform to EVALUATION
        let mut pt_coeffs = vec![0i64; self.ring_dim];
        for (dst, &src) in pt_coeffs.iter_mut().zip(coeffs.iter()) {
            *dst = src.rem_euclid(self.params.plaintext_modulus as i64);
        }
        let mut m = DcrtPoly::from_signed_coeffs(&pt_coeffs, &self.ntt_towers);
        pt_coeffs.zeroize();
        m.switch_to_evaluation(&self.ntt_towers);

        // Sample ephemeral secret v <- {-1, 0, 1}^N
        let mut v_ternary = sample_ternary(&mut rng, self.ring_dim);
        let mut v = DcrtPoly::from_ternary_coeffs(&v_ternary, &self.ntt_towers);
        v_ternary.zeroize();
        v.switch_to_evaluation(&self.ntt_towers);

        // Sample e0, e1 <- D_{Z^N, sigma}
        let mut e0_coeffs = self.base_dgg.sample_vec(&mut rng, self.ring_dim);
        let mut e0 = DcrtPoly::from_signed_coeffs(&e0_coeffs, &self.ntt_towers);
        e0_coeffs.zeroize();
        e0.switch_to_evaluation(&self.ntt_towers);

        let mut e1_coeffs = self.base_dgg.sample_vec(&mut rng, self.ring_dim);
        let mut e1 = DcrtPoly::from_signed_coeffs(&e1_coeffs, &self.ntt_towers);
        e1_coeffs.zeroize();
        e1.switch_to_evaluation(&self.ntt_towers);

        // c0 = b * v + ns * e0 + m
        let mut c0 = pk.b.mul(&v, &self.ntt_towers);
        e0.scalar_mul_assign(self.noise_scale, &self.ntt_towers);
        c0.add_assign(&e0, &self.ntt_towers);
        c0.add_assign(&m, &self.ntt_towers);

        // c1 = a * v + ns * e1
        let mut c1 = pk.a.mul(&v, &self.ntt_towers);
        e1.scalar_mul_assign(self.noise_scale, &self.ntt_towers);
        c1.add_assign(&e1, &self.ntt_towers);

        Ok(Ciphertext { c0, c1 })
    }

    /// Generate a BV proxy re-encryption key from `sk_from` to `pk_to`
    /// using base-$2^r$ digit decomposition.
    ///
    /// For each RNS tower $i \in \{0, \dots, L-1\}$ and each base-$2^r$ digit window $k \in \{0, \dots, W_i - 1\}$:
    /// - Sample $u \leftarrow \{-1, 0, 1\}^N$ (`EVALUATION`), $e_0, e_1 \leftarrow D_{\mathbb{Z}^N, \sigma}$ (`EVALUATION`).
    /// - $b_{i,k} = p_0 \cdot u + \text{ns} \cdot e_0 + (2^{r k} \bmod q_i) \cdot s_{\text{from}}^{(i)} \cdot \mathbf{e}_i$.
    /// - $a_{i,k} = p_1 \cdot u + \text{ns} \cdot e_1$.
    pub fn rekey_gen(&self, sk_from: &SecretKey, pk_to: &PublicKey) -> Result<EvalKey, PreError> {
        let num_towers = self.ntt_towers.len();
        self.validate_eval_poly(&sk_from.s, num_towers, Some(num_towers), "SecretKey.s", PreError::ReKeyGen)?;
        self.validate_eval_poly(&pk_to.b, num_towers, Some(num_towers), "PublicKey.b", PreError::ReKeyGen)?;
        self.validate_eval_poly(&pk_to.a, num_towers, Some(num_towers), "PublicKey.a", PreError::ReKeyGen)?;

        let mut rng = csprng()?;
        let total_windows = self.total_bv_windows();
        let mut b_parts = Vec::with_capacity(total_windows);
        let mut a_parts = Vec::with_capacity(total_windows);
        let r = self.params.digit_size;

        for i in 0..num_towers {
            let q_i = self.ntt_towers[i].modulus;
            let s_tower_i = &sk_from.s.towers[i];
            let w_i = self.windows_per_tower[i];

            for k in 0..w_i {
                let shift = (k as u32) * r;
                let power_of_base = if shift < 64 { (1u64 << shift) % q_i } else { 0 };
                let precon_pob = prep_mod_mul_const(power_of_base, q_i);

                // Sample u <- {-1, 0, 1}^N
                let mut u_ternary = sample_ternary(&mut rng, self.ring_dim);
                let mut u = DcrtPoly::from_ternary_coeffs(&u_ternary, &self.ntt_towers);
                u_ternary.zeroize();
                u.switch_to_evaluation(&self.ntt_towers);

                // Sample e0, e1 <- D_{Z^N, sigma}
                let mut e0_coeffs = self.base_dgg.sample_vec(&mut rng, self.ring_dim);
                let mut e0 = DcrtPoly::from_signed_coeffs(&e0_coeffs, &self.ntt_towers);
                e0_coeffs.zeroize();
                e0.switch_to_evaluation(&self.ntt_towers);

                let mut e1_coeffs = self.base_dgg.sample_vec(&mut rng, self.ring_dim);
                let mut e1 = DcrtPoly::from_signed_coeffs(&e1_coeffs, &self.ntt_towers);
                e1_coeffs.zeroize();
                e1.switch_to_evaluation(&self.ntt_towers);

                // b_part = p0 * u + ns * e0 + (2^{r*k} * s_from^{(i)} in tower i only)
                let mut b_part = pk_to.b.mul(&u, &self.ntt_towers);
                e0.scalar_mul_assign(self.noise_scale, &self.ntt_towers);
                b_part.add_assign(&e0, &self.ntt_towers);

                for (dst, &s_val) in b_part.towers[i].iter_mut().zip(s_tower_i.iter()) {
                    let term = mod_mul_fast_const(s_val, power_of_base, q_i, precon_pob);
                    *dst = mod_add(*dst, term, q_i);
                }

                // a_part = p1 * u + ns * e1
                let mut a_part = pk_to.a.mul(&u, &self.ntt_towers);
                e1.scalar_mul_assign(self.noise_scale, &self.ntt_towers);
                a_part.add_assign(&e1, &self.ntt_towers);

                b_parts.push(b_part);
                a_parts.push(a_part);
            }
        }

        Ok(EvalKey { b_parts, a_parts })
    }

    /// Proxy Re-Encryption (BV key switching)
    /// with optional in-place `ModReduce`.
    pub fn re_encrypt(&self, ct: &Ciphertext, eval_key: &EvalKey, mod_reduce: bool) -> Result<Ciphertext, PreError> {
        let active_towers = ct.c0.num_towers();
        self.validate_eval_poly(&ct.c0, 1, Some(active_towers), "Ciphertext.c0", PreError::ReEncrypt)?;
        self.validate_eval_poly(&ct.c1, 1, Some(active_towers), "Ciphertext.c1", PreError::ReEncrypt)?;
        let expected_windows = self.total_bv_windows();
        if eval_key.b_parts.len() != expected_windows || eval_key.a_parts.len() != expected_windows {
            return Err(PreError::ReEncrypt("EvalKey window count mismatch".into()));
        }
        let active_windows: usize = self.windows_per_tower[..active_towers].iter().sum();
        for (b_key, a_key) in eval_key.b_parts.iter().zip(eval_key.a_parts.iter()).take(active_windows) {
            self.validate_eval_poly(b_key, active_towers, None, "EvalKey.b", PreError::ReEncrypt)?;
            self.validate_eval_poly(a_key, active_towers, None, "EvalKey.a", PreError::ReEncrypt)?;
        }
        if mod_reduce && active_towers < 2 {
            return Err(PreError::ReEncrypt("Cannot ModReduce ciphertext with fewer than 2 RNS towers".into()));
        }

        let active_ntt = &self.ntt_towers[..active_towers];
        let mut rng = csprng()?;

        // Step 1: NOISE_FLOODING_HRA flooding noise added to c0
        let mut flood_coeffs = sample_karney_vec(&mut rng, self.ring_dim, self.flooding_sigma);
        let mut e_flood = DcrtPoly::from_signed_coeffs(&flood_coeffs, active_ntt);
        flood_coeffs.zeroize();
        e_flood.switch_to_evaluation(active_ntt);
        e_flood.scalar_mul_assign(self.noise_scale, active_ntt);

        let mut c0 = ct.c0.add(&e_flood, active_ntt);

        // Step 2: Convert c1 to COEFFICIENT representation (`CRTDecompose` in `dcrtpoly-impl.h:220-260`)
        let mut c1_coeff = ct.c1.clone();
        c1_coeff.switch_to_coefficient(active_ntt);

        // Step 3: BV digit decomposition & lazy-accumulated inner product with EvalKey.
        // At most 12 windows accumulate products < q_m^2, so sums stay < 12 * q_m^2 < 2^102 << 2^128
        // and reduce once per coefficient via division-free Barrett reduction.
        let r = self.params.digit_size;
        let mask = (1u64 << r) - 1;
        let mut b_acc = vec![vec![0u128; self.ring_dim]; active_towers];
        let mut a_acc = vec![vec![0u128; self.ring_dim]; active_towers];
        let mut digit_vec = vec![0u64; self.ring_dim];
        let mut digit_ntt = vec![0u64; self.ring_dim];

        let mut key_idx = 0usize;
        for i in 0..active_towers {
            let w_i = self.windows_per_tower[i];
            let tower_coeffs = &c1_coeff.towers[i];

            for k in 0..w_i {
                let shift = (k as u32) * r;
                // Extract unsigned base-2^r digit in [0, 2^r) for each coefficient.
                // Since 2^r = 1024 < q_m / 2 for every RNS prime q_m, SwitchModulus leaves digits identical across all towers.
                for (dst, &val) in digit_vec.iter_mut().zip(tower_coeffs.iter()) {
                    *dst = (val >> shift) & mask;
                }

                // Transform digit_vec to EVALUATION in each active tower m in 0..active_towers
                let b_key = &eval_key.b_parts[key_idx];
                let a_key = &eval_key.a_parts[key_idx];
                for (m, tower_m) in active_ntt.iter().enumerate() {
                    digit_ntt.copy_from_slice(&digit_vec);
                    tower_m.ntt_in_place(&mut digit_ntt);
                    let b_key_m = &b_key.towers[m];
                    let a_key_m = &a_key.towers[m];
                    let b_acc_m = &mut b_acc[m];
                    let a_acc_m = &mut a_acc[m];

                    for j in 0..self.ring_dim {
                        let d = digit_ntt[j] as u128;
                        b_acc_m[j] += d * (b_key_m[j] as u128);
                        a_acc_m[j] += d * (a_key_m[j] as u128);
                    }
                }

                key_idx += 1;
            }
        }

        let mut b_tilde = DcrtPoly::zero(active_towers, self.ring_dim, PolyFormat::Evaluation);
        let mut a_tilde = DcrtPoly::zero(active_towers, self.ring_dim, PolyFormat::Evaluation);
        for (m, tower_m) in active_ntt.iter().enumerate() {
            for j in 0..self.ring_dim {
                b_tilde.towers[m][j] = tower_m.barrett_reduce_wide(b_acc[m][j]);
                a_tilde.towers[m][j] = tower_m.barrett_reduce_wide(a_acc[m][j]);
            }
        }

        // Step 4: c0 = c0 + b_tilde, c1 = a_tilde
        c0.add_assign(&b_tilde, active_ntt);
        let mut c1 = a_tilde;

        // Step 5: Optional ModReduceInPlace
        if mod_reduce {
            c0.mod_reduce_in_place(self.params.plaintext_modulus, &self.negt_inv_mod_q, &self.ql_inv_mod_q, active_ntt);
            c1.mod_reduce_in_place(self.params.plaintext_modulus, &self.negt_inv_mod_q, &self.ql_inv_mod_q, active_ntt);
        }

        Ok(Ciphertext { c0, c1 })
    }

    /// Decrypt a ciphertext $(c_0, c_1)$ with `sk` and return the first `len`
    /// plaintext coefficients in `{0, 1}` (capped to `ring_dim`).
    pub fn decrypt_prefix(&self, sk: &SecretKey, ct: &Ciphertext, len: usize) -> Result<Vec<i64>, PreError> {
        let active_towers = ct.c0.num_towers();
        self.validate_eval_poly(&ct.c0, 1, Some(active_towers), "Ciphertext.c0", PreError::Decrypt)?;
        self.validate_eval_poly(&ct.c1, 1, Some(active_towers), "Ciphertext.c1", PreError::Decrypt)?;
        self.validate_eval_poly(&sk.s, active_towers, None, "SecretKey.s", PreError::Decrypt)?;

        let active_ntt = &self.ntt_towers[..active_towers];

        // Compute b = c0 + s * c1 in EVALUATION format across 0..active_towers
        let s_prod = sk.s.mul(&ct.c1, active_ntt);
        let mut b = ct.c0.add(&s_prod, active_ntt);

        // Convert b to COEFFICIENT representation
        b.switch_to_coefficient(active_ntt);

        // Multi-tower CRT interpolation & centered mod 2 (`CRTInterpolate().DecryptionCRTInterpolate(2)`)
        Ok(b.crt_interpolate_mod_2_with_table(&self.crt_tables[active_towers - 1], len))
    }

    /// Decrypt a ciphertext $(c_0, c_1)$ with `sk` and return the `ring_dim` plaintext coefficients in `{0, 1}`
    /// (computes $c_0 + c_1 \cdot s$ and reduces the centered result modulo 2).
    #[cfg(test)]
    pub fn decrypt(&self, sk: &SecretKey, ct: &Ciphertext) -> Result<Vec<i64>, PreError> {
        self.decrypt_prefix(sk, ct, self.ring_dim)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::SYSTEM_PARAMS;

    #[test]
    fn system_params_generate_3_towers() {
        let crypto = BgvCryptoParameters::from_context_params(&SYSTEM_PARAMS).unwrap();
        assert_eq!(crypto.ring_dim, 8192);
        assert_eq!(crypto.ntt_towers.len(), 3);
        assert_eq!(crypto.ntt_towers[0].modulus, 1_032_193);
        assert_eq!(get_msb(crypto.ntt_towers[1].modulus), 49);
        assert_eq!(get_msb(crypto.ntt_towers[2].modulus), 49);
        assert_eq!(crypto.windows_per_tower, vec![2, 5, 5]);
        assert_eq!(crypto.total_bv_windows(), 12);
    }

    #[test]
    fn secret_key_debug_is_redacted() {
        let crypto = BgvCryptoParameters::system_params_cached().unwrap();
        let (sk, _) = crypto.keygen().unwrap();
        assert_eq!(format!("{sk:?}"), "SecretKey([REDACTED])");
    }

    #[test]
    fn public_methods_reject_coefficient_format_and_bad_ring_dim() {
        let crypto = BgvCryptoParameters::system_params_cached().unwrap();
        let (mut sk, mut pk) = crypto.keygen().unwrap();
        pk.b.format = PolyFormat::Coefficient;
        assert!(crypto.encrypt(&pk, &[1, 0]).is_err());
        assert!(crypto.rekey_gen(&sk, &pk).is_err());

        pk.b.format = PolyFormat::Evaluation;
        let ct = crypto.encrypt(&pk, &[1, 0]).unwrap();
        sk.s.format = PolyFormat::Coefficient;
        assert!(crypto.decrypt(&sk, &ct).is_err());

        sk.s.format = PolyFormat::Evaluation;
        sk.s.towers[0].truncate(10);
        assert!(crypto.decrypt(&sk, &ct).is_err());
    }
}
