//! RNS polynomial representation (`DcrtPoly`) over $\mathcal{R}_Q = \prod_{i=0}^{L-1} \mathbb{Z}_{q_i}[X]/(X^N + 1)$,
//! stored as one residue tower per RNS prime.

use std::sync::Arc;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::math::{mod_add, mod_inv, mod_mul_fast_const, mod_sub, prep_mod_mul_const, NttTower};

/// Precomputed CRT reconstruction constants for an active tower count `1..=L`.
#[derive(Debug, Clone)]
pub struct CrtLevelTable {
    pub moduli: Vec<u64>,
    pub big_q: u128,
    pub half_big_q: u128,
    pub q_hat: Vec<u128>,
    pub q_hat_inv: Vec<u64>,
    pub precon_q_hat_inv: Vec<u64>,
}

impl CrtLevelTable {
    /// Precompute CRT factors for `ntt_towers[0..l]`.
    pub fn from_towers(ntt_towers: &[Arc<NttTower>]) -> Self {
        let l = ntt_towers.len();
        let moduli: Vec<u64> = ntt_towers.iter().map(|t| t.modulus).collect();
        let mut big_q = 1u128;
        for &qi in &moduli {
            big_q *= qi as u128;
        }
        let half_big_q = big_q >> 1;

        let mut q_hat = Vec::with_capacity(l);
        let mut q_hat_inv = Vec::with_capacity(l);
        let mut precon_q_hat_inv = Vec::with_capacity(l);
        for &qi in &moduli {
            if l == 1 {
                q_hat.push(1);
                q_hat_inv.push(1);
                precon_q_hat_inv.push(prep_mod_mul_const(1, qi));
            } else {
                let qh = big_q / (qi as u128);
                let qh_mod_qi = (qh % (qi as u128)) as u64;
                let inv = mod_inv(qh_mod_qi, qi).expect("RNS primes are pairwise coprime");
                q_hat.push(qh);
                q_hat_inv.push(inv);
                precon_q_hat_inv.push(prep_mod_mul_const(inv, qi));
            }
        }

        Self { moduli, big_q, half_big_q, q_hat, q_hat_inv, precon_q_hat_inv }
    }
}

/// Polynomial representation domain (`COEFFICIENT` vs `EVALUATION` / NTT).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Zeroize)]
pub enum PolyFormat {
    Coefficient,
    Evaluation,
}

/// RNS polynomial over active towers `0..towers.len()`.
#[derive(Debug, Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct DcrtPoly {
    pub towers: Vec<Vec<u64>>,
    pub format: PolyFormat,
}

impl DcrtPoly {
    /// Create a zero polynomial across `num_towers` towers of dimension `ring_dim`.
    pub fn zero(num_towers: usize, ring_dim: usize, format: PolyFormat) -> Self {
        Self { towers: vec![vec![0u64; ring_dim]; num_towers], format }
    }

    /// Number of active RNS towers.
    #[inline]
    pub fn num_towers(&self) -> usize {
        self.towers.len()
    }

    /// Ring dimension $N$.
    #[inline]
    pub fn ring_dim(&self) -> usize {
        self.towers.first().map_or(0, Vec::len)
    }

    /// Check that every active tower has exact length `ring_dim`.
    #[inline]
    pub fn has_ring_dim(&self, ring_dim: usize) -> bool {
        !self.towers.is_empty() && self.towers.iter().all(|t| t.len() == ring_dim)
    }

    /// Build a `DcrtPoly` in `COEFFICIENT` format from signed coefficients `coeffs[0..N]`
    /// by reducing each signed integer modulo each tower's $q_i$ (`DCRTPolyImpl` signed constructor).
    pub fn from_signed_coeffs(coeffs: &[i64], ntt_towers: &[Arc<NttTower>]) -> Self {
        let num_towers = ntt_towers.len();
        let ring_dim = ntt_towers.first().map_or(coeffs.len(), |t| t.ring_dim);
        let mut towers = Vec::with_capacity(num_towers);
        for t in ntt_towers {
            let q = t.modulus;
            let q_i128 = q as i128;
            let mut vec = vec![0u64; ring_dim];
            for (j, &c) in coeffs.iter().take(ring_dim).enumerate() {
                let rem = (c as i128).rem_euclid(q_i128) as u64;
                vec[j] = rem;
            }
            towers.push(vec);
        }
        Self { towers, format: PolyFormat::Coefficient }
    }

    /// Build a `DcrtPoly` in `COEFFICIENT` format from ternary coefficients `{-1, 0, 1}`.
    pub fn from_ternary_coeffs(coeffs: &[i8], ntt_towers: &[Arc<NttTower>]) -> Self {
        let num_towers = ntt_towers.len();
        let ring_dim = ntt_towers.first().map_or(coeffs.len(), |t| t.ring_dim);
        let mut towers = Vec::with_capacity(num_towers);
        for t in ntt_towers {
            let q = t.modulus;
            let q_minus_1 = q - 1;
            let mut vec = vec![0u64; ring_dim];
            for (j, &c) in coeffs.iter().take(ring_dim).enumerate() {
                vec[j] = match c {
                    1 => 1,
                    -1 => q_minus_1,
                    _ => 0,
                };
            }
            towers.push(vec);
        }
        Self { towers, format: PolyFormat::Coefficient }
    }

    /// Convert to `EVALUATION` (NTT) format in place.
    pub fn switch_to_evaluation(&mut self, ntt_towers: &[Arc<NttTower>]) {
        if self.format == PolyFormat::Evaluation {
            return;
        }
        for (i, tower_vec) in self.towers.iter_mut().enumerate() {
            ntt_towers[i].ntt_in_place(tower_vec);
        }
        self.format = PolyFormat::Evaluation;
    }

    /// Convert to `COEFFICIENT` (INTT) format in place.
    pub fn switch_to_coefficient(&mut self, ntt_towers: &[Arc<NttTower>]) {
        if self.format == PolyFormat::Coefficient {
            return;
        }
        for (i, tower_vec) in self.towers.iter_mut().enumerate() {
            ntt_towers[i].intt_in_place(tower_vec);
        }
        self.format = PolyFormat::Coefficient;
    }

    /// Add `other` into `self` (`self += other mod Q`).
    pub fn add_assign(&mut self, other: &Self, ntt_towers: &[Arc<NttTower>]) {
        debug_assert_eq!(self.format, other.format);
        let l = self.towers.len().min(other.towers.len());
        for (i, tower) in ntt_towers.iter().enumerate().take(l) {
            let q = tower.modulus;
            for (a, &b) in self.towers[i].iter_mut().zip(other.towers[i].iter()) {
                *a = mod_add(*a, b, q);
            }
        }
    }

    /// Return `self + other mod Q`.
    pub fn add(&self, other: &Self, ntt_towers: &[Arc<NttTower>]) -> Self {
        let mut out = self.clone();
        out.add_assign(other, ntt_towers);
        out
    }

    /// Subtract `other` from `self` (`self -= other mod Q`).
    pub fn sub_assign(&mut self, other: &Self, ntt_towers: &[Arc<NttTower>]) {
        debug_assert_eq!(self.format, other.format);
        let l = self.towers.len().min(other.towers.len());
        for (i, tower) in ntt_towers.iter().enumerate().take(l) {
            let q = tower.modulus;
            for (a, &b) in self.towers[i].iter_mut().zip(other.towers[i].iter()) {
                *a = mod_sub(*a, b, q);
            }
        }
    }

    /// Return `self - other mod Q`.
    pub fn sub(&self, other: &Self, ntt_towers: &[Arc<NttTower>]) -> Self {
        let mut out = self.clone();
        out.sub_assign(other, ntt_towers);
        out
    }

    /// Component-wise product in `EVALUATION` format (`self * other mod Q`),
    /// using division-free Barrett reduction per tower.
    pub fn mul(&self, other: &Self, ntt_towers: &[Arc<NttTower>]) -> Self {
        debug_assert_eq!(self.format, PolyFormat::Evaluation);
        debug_assert_eq!(other.format, PolyFormat::Evaluation);
        let l = self.towers.len().min(other.towers.len());
        let mut towers = Vec::with_capacity(l);
        for (i, tower) in ntt_towers.iter().enumerate().take(l) {
            let prod: Vec<u64> = self.towers[i]
                .iter()
                .zip(other.towers[i].iter())
                .map(|(&a, &b)| tower.mod_mul_fast(a, b))
                .collect();
            towers.push(prod);
        }
        Self { towers, format: self.format }
    }

    /// Multiply by scalar `scalar` across all active towers (`self * scalar mod Q`).
    pub fn scalar_mul(&self, scalar: u64, ntt_towers: &[Arc<NttTower>]) -> Self {
        let mut out = self.clone();
        out.scalar_mul_assign(scalar, ntt_towers);
        out
    }

    /// In-place multiply by scalar `scalar` across all active towers.
    pub fn scalar_mul_assign(&mut self, scalar: u64, ntt_towers: &[Arc<NttTower>]) {
        if scalar == 2 {
            for (i, tower_vec) in self.towers.iter_mut().enumerate() {
                let q = ntt_towers[i].modulus;
                for coeff in tower_vec.iter_mut() {
                    *coeff = mod_add(*coeff, *coeff, q);
                }
            }
            return;
        }
        for (i, tower_vec) in self.towers.iter_mut().enumerate() {
            let q = ntt_towers[i].modulus;
            let s_mod = scalar % q;
            let precon = prep_mod_mul_const(s_mod, q);
            for coeff in tower_vec.iter_mut() {
                *coeff = mod_mul_fast_const(*coeff, s_mod, q, precon);
            }
        }
    }

    /// BGVrns in-place modulus reduction (`DCRTPolyImpl::ModReduce` in `dcrtpoly-impl.h:595-612`).
    /// Drops the last active tower `l = L - 1` while preserving congruence modulo plaintext modulus `t`.
    pub fn mod_reduce_in_place(
        &mut self,
        plaintext_modulus: u64,
        negt_inv_mod_q: &[u64],
        ql_inv_mod_q: &[Vec<u64>],
        ntt_towers: &[Arc<NttTower>],
    ) {
        debug_assert_eq!(self.format, PolyFormat::Evaluation);
        let l = self.towers.len() - 1;
        let q_l = ntt_towers[l].modulus;
        let half_q_l = q_l >> 1;

        // 1. Pop the last tower and transform it to COEFFICIENT representation (`delta = INTT(m_vectors[l])`)
        let mut delta = self.towers.pop().expect("at least 2 towers for ModReduce");
        ntt_towers[l].intt_in_place(&mut delta);

        // 2. delta *= negtInvModq[l] mod q_l
        let neg_t_inv = negt_inv_mod_q[l];
        let precon_neg_t_inv = prep_mod_mul_const(neg_t_inv, q_l);
        for v in delta.iter_mut() {
            *v = mod_mul_fast_const(*v, neg_t_inv, q_l, precon_neg_t_inv);
        }

        // 3. For each remaining tower i in 0..l:
        //    SwitchModulus of `delta` from q_l to q_i (centered around q_l/2),
        //    transform to EVALUATION, and update:
        //    m_vectors[i] = (m_vectors[i] + t * tmp) * (q_l^-1 mod q_i)
        let ring_dim = delta.len();
        let mut tmp = vec![0u64; ring_dim];
        for i in 0..l {
            let q_i = ntt_towers[i].modulus;
            for (j, &v) in delta.iter().enumerate() {
                // Switch modulus from q_l to q_i
                if v > half_q_l {
                    let neg_mag = (q_l - v) % q_i;
                    tmp[j] = if neg_mag == 0 { 0 } else { q_i - neg_mag };
                } else {
                    tmp[j] = v % q_i;
                }
            }
            ntt_towers[i].ntt_in_place(&mut tmp);
            let ql_inv = ql_inv_mod_q[l][i];
            let precon_ql_inv = prep_mod_mul_const(ql_inv, q_i);
            if plaintext_modulus == 2 {
                for (c_val, &t_val) in self.towers[i].iter_mut().zip(tmp.iter()) {
                    let t_times_tmp = mod_add(t_val, t_val, q_i);
                    let sum = mod_add(*c_val, t_times_tmp, q_i);
                    *c_val = mod_mul_fast_const(sum, ql_inv, q_i, precon_ql_inv);
                }
            } else {
                let t_mod = plaintext_modulus % q_i;
                let precon_t = prep_mod_mul_const(t_mod, q_i);
                for (c_val, &t_val) in self.towers[i].iter_mut().zip(tmp.iter()) {
                    let t_times_tmp = mod_mul_fast_const(t_val, t_mod, q_i, precon_t);
                    let sum = mod_add(*c_val, t_times_tmp, q_i);
                    *c_val = mod_mul_fast_const(sum, ql_inv, q_i, precon_ql_inv);
                }
            }
        }
        delta.zeroize();
        tmp.zeroize();
    }

    /// Interpolate the first `count` coefficients of a `COEFFICIENT`-format `DcrtPoly`
    /// using precomputed CRT constants, returning centered values modulo `t = 2`.
    pub fn crt_interpolate_mod_2_with_table(&self, table: &CrtLevelTable, count: usize) -> Vec<i64> {
        debug_assert_eq!(self.format, PolyFormat::Coefficient);
        let l = self.towers.len();
        debug_assert_eq!(l, table.moduli.len());
        let n = count.min(self.ring_dim());

        if l == 1 {
            let q0 = table.moduli[0];
            let half_q0 = q0 >> 1;
            return self.towers[0][..n]
                .iter()
                .map(|&v| {
                    // Centered representation in (-q0/2, q0/2], then mod 2
                    let bit = (v & 1) ^ ((v > half_q0) as u64);
                    bit as i64
                })
                .collect();
        }

        let big_q = table.big_q;
        let half_big_q = table.half_big_q;
        let mut out = Vec::with_capacity(n);
        for j in 0..n {
            let mut sum = 0u128;
            for i in 0..l {
                let qi = table.moduli[i];
                let factor =
                    mod_mul_fast_const(self.towers[i][j], table.q_hat_inv[i], qi, table.precon_q_hat_inv[i]) as u128;
                // factor < qi and q_hat[i] = big_q / qi => factor * q_hat[i] < big_q (no % big_q needed).
                let term = factor * table.q_hat[i];
                sum += term;
                if sum >= big_q {
                    sum -= big_q;
                }
            }
            // If sum > Q_L / 2, the centered value is sum - Q_L (which flips parity since Q_L is odd)
            let bit = ((sum & 1) as u8) ^ ((sum > half_big_q) as u8);
            out.push(bit as i64);
        }
        out
    }
}
