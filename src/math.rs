//! Modular arithmetic, prime generation, primitive roots of unity, and Negacyclic NTT
//! for 64-bit native RNS moduli.

use crate::error::PreError;

/// Maximum RNS prime bit-length (60) for 64-bit native integers.
pub const MAX_MODULUS_SIZE: u32 = 60;

/// Compute `(a + b) mod q` assuming `a < q` and `b < q`.
#[inline(always)]
pub fn mod_add(a: u64, b: u64, q: u64) -> u64 {
    let s = a + b;
    if s >= q {
        s - q
    } else {
        s
    }
}

/// Compute `(a - b) mod q` assuming `a < q` and `b < q`.
#[inline(always)]
pub fn mod_sub(a: u64, b: u64, q: u64) -> u64 {
    if a >= b {
        a - b
    } else {
        a + q - b
    }
}

/// Compute `(a * b) mod q` using native 128-bit intermediate product.
#[inline(always)]
pub fn mod_mul(a: u64, b: u64, q: u64) -> u64 {
    (((a as u128) * (b as u128)) % (q as u128)) as u64
}

/// Shoup's precomputation for a constant multiplier `b < q`: `b_precon = ((b as u128) << 64) / q`.
/// The result is the constant consumed by `mod_mul_fast_const`.
#[inline(always)]
pub fn prep_mod_mul_const(b: u64, q: u64) -> u64 {
    (((b as u128) << 64) / (q as u128)) as u64
}

/// Shoup's fast constant modular multiplication for `a < q`, `b < q`, and `q < 2^60`.
/// `b_inv` is the constant returned by `prep_mod_mul_const(b, q)`.
#[inline(always)]
pub fn mod_mul_fast_const(a: u64, b: u64, q: u64, b_inv: u64) -> u64 {
    let q_est = (((a as u128) * (b_inv as u128)) >> 64) as u64 + 1;
    let yprime = (a.wrapping_mul(b)).wrapping_sub(q_est.wrapping_mul(q)) as i64;
    if yprime >= 0 {
        yprime as u64
    } else {
        (yprime + (q as i64)) as u64
    }
}

/// Compute `base^exp mod q`.
pub fn mod_exp(mut base: u64, mut exp: u64, q: u64) -> u64 {
    if q == 1 {
        return 0;
    }
    let mut result = 1u64;
    base %= q;
    while exp > 0 {
        if (exp & 1) == 1 {
            result = mod_mul(result, base, q);
        }
        base = mod_mul(base, base, q);
        exp >>= 1;
    }
    result
}

/// Compute the multiplicative inverse `a^-1 mod q` for prime `q` via Fermat's Little Theorem,
/// or extended Euclidean algorithm for general coprime `a, q`.
pub fn mod_inv(a: u64, q: u64) -> Option<u64> {
    if q <= 1 || a == 0 {
        return None;
    }
    let (mut t, mut new_t) = (0i128, 1i128);
    let (mut r, mut new_r) = (q as i128, (a % q) as i128);
    while new_r != 0 {
        let quotient = r / new_r;
        let tmp_t = t - quotient * new_t;
        t = new_t;
        new_t = tmp_t;
        let tmp_r = r - quotient * new_r;
        r = new_r;
        new_r = tmp_r;
    }
    if r > 1 {
        return None;
    }
    if t < 0 {
        t += q as i128;
    }
    Some(t as u64)
}

/// 1-indexed position of the most significant bit.
#[inline(always)]
pub fn get_msb(x: u64) -> u32 {
    if x == 0 {
        0
    } else {
        64 - x.leading_zeros()
    }
}

/// Reverse the lowest `msb` bits of `x`.
#[inline(always)]
pub fn reverse_bits(x: u32, msb: u32) -> u32 {
    if msb == 0 {
        0
    } else {
        x.reverse_bits() >> (32 - msb)
    }
}

/// Deterministic Miller-Rabin primality test for all 64-bit unsigned integers.
/// The 12 prime bases `[2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]` are proven
/// 100% deterministic for all `n < 2^64`.
pub fn is_prime(n: u64) -> bool {
    if n < 2 {
        return false;
    }
    const SMALL_PRIMES: [u64; 12] = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37];
    for &p in &SMALL_PRIMES {
        if n == p {
            return true;
        }
        if n.is_multiple_of(p) {
            return false;
        }
    }
    let d_init = n - 1;
    let s = d_init.trailing_zeros();
    let d = d_init >> s;

    'witness: for &a in &SMALL_PRIMES {
        if a >= n {
            continue;
        }
        let mut x = mod_exp(a, d, n);
        if x == 1 || x == n - 1 {
            continue 'witness;
        }
        for _ in 1..s {
            x = mod_mul(x, x, n);
            if x == n - 1 {
                continue 'witness;
            }
        }
        return false;
    }
    true
}

/// Largest prime `< 2^n_bits` such that `q ≡ 1 (mod m)`.
pub fn last_prime(n_bits: u32, m: u64) -> Result<u64, PreError> {
    if !(2..=MAX_MODULUS_SIZE).contains(&n_bits) {
        return Err(PreError::ContextGen(format!(
            "Requested bit length {n_bits} out of valid range [2, {MAX_MODULUS_SIZE}]"
        )));
    }
    let q = 1u64 << n_bits;
    let r = q % m;
    let mut q_new = q + 1 - r;
    if r < 2 {
        q_new = q_new
            .checked_sub(m)
            .ok_or_else(|| PreError::ContextGen("overflow shrinking candidate in last_prime".into()))?;
    }
    while !is_prime(q_new) {
        q_new = q_new
            .checked_sub(m)
            .ok_or_else(|| PreError::ContextGen("overflow shrinking candidate in last_prime".into()))?;
        if q_new > q || q_new < 2 {
            return Err(PreError::ContextGen("overflow shrinking candidate in last_prime".into()));
        }
    }
    if get_msb(q_new) != n_bits {
        return Err(PreError::ContextGen(format!(
            "Requested {n_bits} bits, but returned {}. Please adjust parameters.",
            get_msb(q_new)
        )));
    }
    Ok(q_new)
}

/// Largest prime `< q` such that `q_new ≡ 1 (mod m)`.
pub fn previous_prime(q: u64, m: u64) -> Result<u64, PreError> {
    let mut q_new = q
        .checked_sub(m)
        .ok_or_else(|| PreError::ContextGen("Overflow shrinking candidate".into()))?;
    while !is_prime(q_new) {
        q_new = q_new
            .checked_sub(m)
            .ok_or_else(|| PreError::ContextGen("Overflow shrinking candidate".into()))?;
    }
    Ok(q_new)
}

/// Find the distinct prime factors of `n` (for `n < 2^60`).
fn prime_factors(mut n: u64) -> Vec<u64> {
    let mut factors = Vec::new();
    if n.is_multiple_of(2) {
        factors.push(2);
        while n.is_multiple_of(2) {
            n /= 2;
        }
    }
    let mut d = 3u64;
    while d * d <= n {
        if n.is_multiple_of(d) {
            factors.push(d);
            while n.is_multiple_of(d) {
                n /= d;
            }
        }
        d += 2;
    }
    if n > 1 {
        factors.push(n);
    }
    factors
}

/// Find the smallest primitive root of unity of order `m` (power of two) modulo prime `q`
/// (requires `q ≡ 1 (mod m)`).
pub fn root_of_unity(m: u64, q: u64) -> Result<u64, PreError> {
    if !m.is_power_of_two() || !(q - 1).is_multiple_of(m) {
        return Err(PreError::ContextGen(format!(
            "Prime modulus {q} and cyclotomic order {m} do not satisfy (q - 1) % m == 0"
        )));
    }
    let qm1 = q - 1;
    let factors = prime_factors(qm1);
    let mut gen = 2u64;
    loop {
        if factors.iter().all(|&pf| mod_exp(gen, qm1 / pf, q) != 1) {
            break;
        }
        gen += 1;
    }
    // Initial primitive m-th root of unity:
    let omega = mod_exp(gen, qm1 / m, q);
    // Cycle over all odd powers of `omega` (all primitive m-th roots of unity) and pick the minimum:
    let omega_sq = mod_mul(omega, omega, q);
    let mut cur = omega;
    let mut min_ru = omega;
    let num_odd = m / 2;
    for _ in 1..num_odd {
        cur = mod_mul(cur, omega_sq, q);
        if cur < min_ru && cur != 1 {
            min_ru = cur;
        }
    }
    Ok(min_ru)
}

/// Precomputed NTT / INTT and Barrett reduction tables for a single RNS prime tower `q_i`,
/// used by the forward and inverse negacyclic transforms.
#[derive(Debug, Clone)]
pub struct NttTower {
    pub modulus: u64,
    pub ring_dim: usize,
    pub root_table_rev: Vec<u64>,
    pub precon_root_table_rev: Vec<u64>,
    pub root_inv_table_rev: Vec<u64>,
    pub precon_root_inv_table_rev: Vec<u64>,
    pub n_inv: u64,
    pub precon_n_inv: u64,
    pub omega1_inv: u64,
    pub precon_omega1_inv: u64,
    barrett_k: u32,
    barrett_mu: u64,
    barrett_wide_mu: Option<u64>,
}

impl NttTower {
    /// Build precomputed Cooley-Tukey / Gentleman-Sande bit-reversed tables for `(ring_dim, modulus)`.
    pub fn new(ring_dim: usize, modulus: u64) -> Result<Self, PreError> {
        if !ring_dim.is_power_of_two() || ring_dim < 4 {
            return Err(PreError::ContextGen(format!("Invalid ring dimension {ring_dim}")));
        }
        let barrett_k = get_msb(modulus);
        if !(2..=MAX_MODULUS_SIZE).contains(&barrett_k) {
            return Err(PreError::ContextGen(format!(
                "Modulus {modulus} bit-length {barrett_k} out of range [2, {MAX_MODULUS_SIZE}]"
            )));
        }
        let cyclo_order = (ring_dim as u64) * 2;
        let root = root_of_unity(cyclo_order, modulus)?;
        let root_inv =
            mod_inv(root, modulus).ok_or_else(|| PreError::ContextGen("root of unity not invertible".into()))?;
        let msb = get_msb((ring_dim - 1) as u64);

        let mut root_table_rev = vec![0u64; ring_dim];
        let mut precon_root_table_rev = vec![0u64; ring_dim];
        let mut root_inv_table_rev = vec![0u64; ring_dim];
        let mut precon_root_inv_table_rev = vec![0u64; ring_dim];

        let mut x = 1u64;
        let mut x_inv = 1u64;
        for i in 0..(ring_dim as u32) {
            let i_rev = reverse_bits(i, msb) as usize;
            root_table_rev[i_rev] = x;
            precon_root_table_rev[i_rev] = prep_mod_mul_const(x, modulus);
            x = mod_mul(x, root, modulus);

            root_inv_table_rev[i_rev] = x_inv;
            precon_root_inv_table_rev[i_rev] = prep_mod_mul_const(x_inv, modulus);
            x_inv = mod_mul(x_inv, root_inv, modulus);
        }

        let n_inv = mod_inv(ring_dim as u64, modulus)
            .ok_or_else(|| PreError::ContextGen("ring_dim not invertible mod q".into()))?;
        let precon_n_inv = prep_mod_mul_const(n_inv, modulus);
        let omega1_inv = mod_mul_fast_const(root_inv_table_rev[1], n_inv, modulus, precon_n_inv);
        let precon_omega1_inv = prep_mod_mul_const(omega1_inv, modulus);

        let barrett_mu = ((1u128 << (2 * barrett_k)) / (modulus as u128)) as u64;
        let barrett_wide_mu =
            if barrett_k <= 55 { Some(((1u128 << (2 * barrett_k + 4)) / (modulus as u128)) as u64) } else { None };

        Ok(Self {
            modulus,
            ring_dim,
            root_table_rev,
            precon_root_table_rev,
            root_inv_table_rev,
            precon_root_inv_table_rev,
            n_inv,
            precon_n_inv,
            omega1_inv,
            precon_omega1_inv,
            barrett_k,
            barrett_mu,
            barrett_wide_mu,
        })
    }

    /// Division-free Barrett reduction for `x < 2^(2 * barrett_k)` (covers all `a * b` with `a, b < modulus`).
    #[inline(always)]
    pub fn barrett_reduce_u128(&self, x: u128) -> u64 {
        let q = self.modulus;
        let q1 = x >> (self.barrett_k - 1);
        let q_hat = (q1 * (self.barrett_mu as u128)) >> (self.barrett_k + 1);
        let mut r = (x - q_hat * (q as u128)) as u64;
        if r >= q {
            r -= q;
        }
        if r >= q {
            r -= q;
        }
        r
    }

    /// Division-free modular multiplication `(a * b) mod q` for `a, b < modulus`.
    #[inline(always)]
    pub fn mod_mul_fast(&self, a: u64, b: u64) -> u64 {
        self.barrett_reduce_u128((a as u128) * (b as u128))
    }

    /// Division-free Barrett reduction for lazy sums `x < 16 * modulus^2` (e.g. 12-window BV inner products).
    #[inline(always)]
    pub fn barrett_reduce_wide(&self, x: u128) -> u64 {
        let q = self.modulus;
        if let Some(wide_mu) = self.barrett_wide_mu {
            let q1 = x >> (self.barrett_k - 1);
            let q_hat = (q1 * (wide_mu as u128)) >> (self.barrett_k + 5);
            let mut r = (x - q_hat * (q as u128)) as u64;
            if r >= q {
                r -= q;
            }
            if r >= q {
                r -= q;
            }
            r
        } else {
            (x % (q as u128)) as u64
        }
    }

    /// In-place negacyclic forward NTT (`ForwardTransformToBitReverseInPlace`).
    /// Converts `COEFFICIENT` representation to `EVALUATION` representation.
    pub fn ntt_in_place(&self, element: &mut [u64]) {
        debug_assert_eq!(element.len(), self.ring_dim);
        let modulus = self.modulus;
        let n = self.ring_dim >> 1;
        let mut m = 1usize;
        let mut t = n;
        let mut logt = get_msb(t as u64);

        while m < n {
            for i in 0..m {
                let omega = self.root_table_rev[i + m];
                let precon_omega = self.precon_root_table_rev[i + m];
                let j1 = i << logt;
                let j2 = j1 + t;
                for idx_lo in j1..j2 {
                    let idx_hi = idx_lo + t;
                    let omega_factor = mod_mul_fast_const(element[idx_hi], omega, modulus, precon_omega);
                    let lo_val = element[idx_lo];
                    let mut hi_val = lo_val + omega_factor;
                    if hi_val >= modulus {
                        hi_val -= modulus;
                    }
                    let new_hi =
                        if lo_val < omega_factor { lo_val + modulus - omega_factor } else { lo_val - omega_factor };
                    element[idx_lo] = hi_val;
                    element[idx_hi] = new_hi;
                }
            }
            m <<= 1;
            t >>= 1;
            logt -= 1;
        }

        // Peeled last NTT stage
        let full_n = n << 1;
        let mut i = 0usize;
        while i < full_n {
            let idx = (i >> 1) + n;
            let omega = self.root_table_rev[idx];
            let precon_omega = self.precon_root_table_rev[idx];
            let omega_factor = mod_mul_fast_const(element[i + 1], omega, modulus, precon_omega);
            let lo_val = element[i];
            let mut hi_val = lo_val + omega_factor;
            if hi_val >= modulus {
                hi_val -= modulus;
            }
            let new_hi = if lo_val < omega_factor { lo_val + modulus - omega_factor } else { lo_val - omega_factor };
            element[i] = hi_val;
            element[i + 1] = new_hi;
            i += 2;
        }
    }

    /// In-place negacyclic inverse NTT (`InverseTransformFromBitReverseInPlace`).
    /// Converts `EVALUATION` representation back to `COEFFICIENT` representation.
    pub fn intt_in_place(&self, element: &mut [u64]) {
        debug_assert_eq!(element.len(), self.ring_dim);
        let modulus = self.modulus;
        let n = self.ring_dim;

        // Peeled first stage
        if n > 2 {
            let mut i = 0usize;
            while i < n {
                let idx = (i + n) >> 1;
                let omega = self.root_inv_table_rev[idx];
                let precon_omega = self.precon_root_inv_table_rev[idx];
                let lo_val = element[i];
                let hi_val = element[i + 1];
                let diff = if lo_val < hi_val { lo_val + modulus - hi_val } else { lo_val - hi_val };
                let mut sum = lo_val + hi_val;
                if sum >= modulus {
                    sum -= modulus;
                }
                element[i] = sum;
                element[i + 1] = mod_mul_fast_const(diff, omega, modulus, precon_omega);
                i += 2;
            }
        }

        // Inner stages
        let mut m = n >> 2;
        let mut t = 2usize;
        let mut logt = 2u32;
        while m > 1 {
            for i in 0..m {
                let omega = self.root_inv_table_rev[i + m];
                let precon_omega = self.precon_root_inv_table_rev[i + m];
                let j1 = i << logt;
                let j2 = j1 + t;
                for idx_lo in j1..j2 {
                    let idx_hi = idx_lo + t;
                    let lo_val = element[idx_lo];
                    let hi_val = element[idx_hi];
                    let diff = if lo_val < hi_val { lo_val + modulus - hi_val } else { lo_val - hi_val };
                    let mut sum = lo_val + hi_val;
                    if sum >= modulus {
                        sum -= modulus;
                    }
                    element[idx_lo] = sum;
                    element[idx_hi] = mod_mul_fast_const(diff, omega, modulus, precon_omega);
                }
            }
            m >>= 1;
            t <<= 1;
            logt += 1;
        }

        // Peeled final stage incorporating N^-1
        let j2 = n >> 1;
        for j1 in 0..j2 {
            let lo_val = element[j1];
            let hi_val = element[j1 + j2];
            let diff = if lo_val < hi_val { lo_val + modulus - hi_val } else { lo_val - hi_val };
            let mut sum = lo_val + hi_val;
            if sum >= modulus {
                sum -= modulus;
            }
            element[j1] = mod_mul_fast_const(sum, self.n_inv, modulus, self.precon_n_inv);
            element[j1 + j2] = mod_mul_fast_const(diff, self.omega1_inv, modulus, self.precon_omega1_inv);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{Rng, SeedableRng};
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn prime_selection_matches_pinned_primes() {
        let m = 16384u64;
        let q0 = last_prime(20, m).unwrap();
        assert_eq!(q0, 1_032_193);
        assert!(is_prime(q0));
        assert_eq!((q0 - 1) % m, 0);

        let q = last_prime(49, m).unwrap();
        let q1 = previous_prime(q, m).unwrap();
        let q2 = previous_prime(q1, m).unwrap();
        assert!(is_prime(q1) && is_prime(q2));
        assert_eq!((q1 - 1) % m, 0);
        assert_eq!((q2 - 1) % m, 0);
        assert_eq!(get_msb(q1), 49);
        assert_eq!(get_msb(q2), 49);
    }

    #[test]
    fn barrett_reduction_matches_exact_modulo_on_boundaries_and_random_inputs() {
        let m = 16384u64;
        let q0 = last_prime(20, m).unwrap();
        let q_top = last_prime(49, m).unwrap();
        let q1 = previous_prime(q_top, m).unwrap();
        let q2 = previous_prime(q1, m).unwrap();
        let mut rng = ChaCha20Rng::seed_from_u64(0xBA44_E771);

        for q in [q0, q1, q2] {
            let tower = NttTower::new(8192, q).unwrap();
            let edge_vals = [0, 1, 2, q / 2 - 1, q / 2, q / 2 + 1, q - 2, q - 1];
            for &a in &edge_vals {
                for &b in &edge_vals {
                    assert_eq!(tower.mod_mul_fast(a, b), mod_mul(a, b, q));
                }
            }
            let max_prod = ((q - 1) as u128) * ((q - 1) as u128);
            for mult in 0u128..=15 {
                let x = mult * max_prod;
                assert_eq!(tower.barrett_reduce_wide(x), (x % (q as u128)) as u64);
            }
            for _ in 0..4096 {
                let a = rng.gen_range(0..q);
                let b = rng.gen_range(0..q);
                assert_eq!(tower.mod_mul_fast(a, b), mod_mul(a, b, q));
                let mut acc = 0u128;
                for _ in 0..12 {
                    let u = rng.gen_range(0..q) as u128;
                    let v = rng.gen_range(0..q) as u128;
                    acc += u * v;
                }
                assert_eq!(tower.barrett_reduce_wide(acc), (acc % (q as u128)) as u64);
            }
        }
    }

    #[test]
    fn ntt_intt_roundtrip_and_negacyclic_convolution() {
        let n = 64usize;
        let m = (2 * n) as u64;
        let q = last_prime(20, m).unwrap();
        let tower = NttTower::new(n, q).unwrap();

        let mut a: Vec<u64> = (0..n).map(|i| ((i * 17 + 5) as u64) % q).collect();
        let orig = a.clone();
        tower.ntt_in_place(&mut a);
        assert_ne!(a, orig);
        tower.intt_in_place(&mut a);
        assert_eq!(a, orig);

        // Verify negacyclic polynomial multiplication in Z_q[X]/(X^n + 1)
        let p1: Vec<u64> = (0..n).map(|i| ((i + 1) as u64) % q).collect();
        let p2: Vec<u64> = (0..n).map(|i| ((3 * i + 2) as u64) % q).collect();

        let mut expected = vec![0u64; n];
        for i in 0..n {
            for j in 0..n {
                let prod = mod_mul(p1[i], p2[j], q);
                if i + j < n {
                    expected[i + j] = mod_add(expected[i + j], prod, q);
                } else {
                    expected[i + j - n] = mod_sub(expected[i + j - n], prod, q);
                }
            }
        }

        let mut f1 = p1;
        let mut f2 = p2;
        tower.ntt_in_place(&mut f1);
        tower.ntt_in_place(&mut f2);
        let mut prod_ntt: Vec<u64> = f1.iter().zip(f2.iter()).map(|(&x, &y)| tower.mod_mul_fast(x, y)).collect();
        tower.intt_in_place(&mut prod_ntt);
        assert_eq!(prod_ntt, expected);
    }
}
