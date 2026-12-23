//! Cryptographically secure sampling routines for the discrete Gaussian and
//! ternary uniform distributions.

use rand::{Rng, RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use zeroize::Zeroizing;

use crate::error::PreError;

/// `ChaCha20Rng` wrapper that overwrites its internal state on drop.
pub struct ZeroizingRng {
    inner: ChaCha20Rng,
}

impl ZeroizingRng {
    fn from_seed(seed: [u8; 32]) -> Self {
        Self { inner: ChaCha20Rng::from_seed(seed) }
    }
}

impl Drop for ZeroizingRng {
    fn drop(&mut self) {
        // Overwrite internal ChaCha20 key/counter/buffer state before stack deallocation.
        self.inner = ChaCha20Rng::from_seed([0u8; 32]);
        let _ = std::hint::black_box(self.inner.next_u64());
    }
}

impl RngCore for ZeroizingRng {
    #[inline]
    fn next_u32(&mut self) -> u32 {
        self.inner.next_u32()
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        self.inner.next_u64()
    }

    #[inline]
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.inner.fill_bytes(dest);
    }

    #[inline]
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand::Error> {
        self.inner.try_fill_bytes(dest)
    }
}

/// Fill `dest` from OS / WebCrypto entropy, reporting failure instead of panicking.
pub fn fill_random(dest: &mut [u8]) -> Result<(), PreError> {
    getrandom::getrandom(dest).map_err(|e| PreError::Entropy(e.to_string()))
}

/// Build a cryptographically secure `ZeroizingRng` seeded from OS / WebCrypto entropy.
pub fn csprng() -> Result<ZeroizingRng, PreError> {
    let mut seed = Zeroizing::new([0u8; 32]);
    fill_random(seed.as_mut())?;
    Ok(ZeroizingRng::from_seed(*seed))
}

/// Sample `n` uniform ternary values in `{-1, 0, 1}` with unbiased rejection sampling.
pub fn sample_ternary(rng: &mut impl RngCore, n: usize) -> Vec<i8> {
    let mut out = Vec::with_capacity(n);
    while out.len() < n {
        let mut word = rng.next_u64();
        // Extract bytes < 252 (since 252 = 3 * 84)
        for _ in 0..8 {
            if out.len() == n {
                break;
            }
            let b = (word & 0xFF) as u8;
            word >>= 8;
            if b < 252 {
                let rem = (b % 3) as i8;
                out.push(rem - 1);
            }
        }
    }
    out
}

/// Sample `n` uniform integers in `[0, q)` using rejection sampling.
pub fn sample_uniform_mod(rng: &mut impl RngCore, n: usize, q: u64) -> Vec<u64> {
    let mask = if q.is_power_of_two() { q - 1 } else { (1u64 << (64 - q.leading_zeros())) - 1 };
    let mut out = Vec::with_capacity(n);
    while out.len() < n {
        let cand = rng.next_u64() & mask;
        if cand < q {
            out.push(cand);
        }
    }
    out
}

/// Constant-time Peikert's inversion discrete Gaussian sampler (`DiscreteGaussianGeneratorImpl`).
/// Precomputes the scaled 64-bit CDF table for `std` (e.g., `sigma = 3.19`).
#[derive(Debug, Clone)]
pub struct BaseDiscreteGaussian {
    /// Precomputed CDF thresholds in `[0, 2^53)` for positive integers `1..=max_val`.
    cdf_u64: Vec<u64>,
    half_p0_u64: u64,
}

impl BaseDiscreteGaussian {
    /// Scale factor `2^53` matching IEEE-754 double precision mantissa.
    const SCALE: f64 = (1u64 << 53) as f64;

    pub fn new(std: f64) -> Self {
        let fin = (std * (-2.0 * (5e-32f64).ln()).sqrt()).ceil() as usize;
        let variance = 2.0 * std * std;
        let mut cusum = 0.0f64;
        for x in 1..=fin {
            cusum += (-((x * x) as f64) / variance).exp();
        }
        let a = 1.0 / (2.0 * cusum + 1.0);
        let half_p0_u64 = (0.5 * a * Self::SCALE).round() as u64;
        let mut cdf_u64 = Vec::with_capacity(fin);
        let mut c = 0.5 * a;
        for x in 1..=fin {
            c += a * (-((x * x) as f64) / variance).exp();
            cdf_u64.push((c * Self::SCALE).round() as u64);
        }
        Self { cdf_u64, half_p0_u64 }
    }

    /// Sample one integer from `D_{Z, std}` in constant time over the CDF table.
    #[inline]
    pub fn sample_one(&self, rng: &mut impl RngCore) -> i64 {
        let raw = rng.next_u64();
        let sign_bit = (raw & 1) as i64;
        // The table is a half-CDF: sample uniformly on [0, 1/2).
        // Keep the sign bit independent of the 52 magnitude bits.
        let u = raw >> 12;

        // Constant-time scan over the small CDF table (~38 entries for sigma = 3.19)
        let mut val = ((u >= self.half_p0_u64) as i64) & 1;
        for &thresh in &self.cdf_u64 {
            val += (u >= thresh) as i64;
        }
        // Apply random sign in {-1, +1} (note: if val == 0, sign doesn't matter)
        let sign = 1 - 2 * sign_bit;
        val * sign
    }

    /// Sample `n` integers from `D_{Z, std}`.
    pub fn sample_vec(&self, rng: &mut impl RngCore, n: usize) -> Vec<i64> {
        (0..n).map(|_| self.sample_one(rng)).collect()
    }
}

/// Exact Karney discrete Gaussian sampler
/// used for `NOISE_FLOODING_HRA` flooding noise (`sigma_flood ≈ 9.23e16`).
pub fn sample_karney(rng: &mut impl Rng, mean: f64, stddev: f64) -> i64 {
    loop {
        // Step D1: Generate integer k >= 0 with probability exp(-k) * (1 - exp(-1))
        let k = algorithm_g(rng);

        // Step D2: Reject k with probability 1 - exp(-k*(k - 1)/2)
        if !algorithm_p(rng, k * (k - 1)) {
            continue;
        }

        // Step D3: Choose random sign s in {-1, +1}
        let s: i64 = if rng.gen_bool(0.5) { 1 } else { -1 };

        // Step D4: Compute j0 and x0
        let di0 = stddev * (k as f64) + (s as f64) * mean;
        let i0 = di0.ceil();
        let x0 = (i0 - di0) / stddev;
        let mut j0 = i0 as i64;

        // Step D5: Sample j uniformly in [0, ceil(stddev))
        let k_max = stddev.ceil() as i64;
        let j = rng.gen_range(0..k_max);
        j0 += j;

        // Step D6: x = x0 + j / stddev
        let x = x0 + (j as f64) / stddev;

        // Step D7: If x >= 1, reject
        if x >= 1.0 {
            continue;
        }

        // Step D8: If x == 0 and k == 0 and s < 0, reject
        if x == 0.0 && k == 0 && s < 0 {
            continue;
        }

        // Step D9: Accept with probability exp(-x * (2*k + x) / 2)
        if !(0..=k).all(|_| algorithm_b_double(rng, k, x)) {
            continue;
        }

        // Step D10: Return s * j0
        return s * j0;
    }
}

/// Sample `n` integers using Karney's exact Gaussian sampler with mean 0 and standard deviation `stddev`.
pub fn sample_karney_vec(rng: &mut impl Rng, n: usize, stddev: f64) -> Vec<i64> {
    (0..n).map(|_| sample_karney(rng, 0.0, stddev)).collect()
}

fn algorithm_h_double(rng: &mut impl Rng) -> bool {
    let mut h_a: f64 = rng.gen_range(0.0..1.0);
    if h_a >= 0.5 {
        return true;
    }
    loop {
        let h_b: f64 = rng.gen_range(0.0..1.0);
        if h_b >= h_a {
            return false;
        }
        h_a = rng.gen_range(0.0..1.0);
        if h_a >= h_b {
            return true;
        }
    }
}

fn algorithm_g(rng: &mut impl Rng) -> i32 {
    let mut n = 0i32;
    while algorithm_h_double(rng) {
        n += 1;
    }
    n
}

fn algorithm_p(rng: &mut impl Rng, mut n: i32) -> bool {
    while n > 0 && algorithm_h_double(rng) {
        n -= 1;
    }
    n <= 0
}

fn algorithm_b_double(rng: &mut impl Rng, k: i32, x: f64) -> bool {
    let mut y = x;
    let mut n = 0i32;
    let m = (2 * k + 2) as f64;
    let thresh = (2.0 * (k as f64) + x) / m;

    loop {
        let z: f64 = rng.gen_range(0.0..1.0);
        if z >= y {
            break;
        }
        let r: f64 = rng.gen_range(0.0..1.0);
        if r >= thresh {
            break;
        }
        y = z;
        n += 1;
    }
    (n % 2) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gaussian_distributions_match_their_parameters() {
        // Fixed seed makes this regression test reproducible. Check moments and
        // probability masses, not just a loose maximum that accepts a wrong law.
        let mut rng = ChaCha20Rng::seed_from_u64(1);
        let count = 100_000;
        let dgg = BaseDiscreteGaussian::new(3.19);
        let samples = dgg.sample_vec(&mut rng, count);
        let mean = samples.iter().map(|&x| x as f64).sum::<f64>() / count as f64;
        let variance = samples.iter().map(|&x| (x * x) as f64).sum::<f64>() / count as f64;
        let zeros = samples.iter().filter(|&&x| x == 0).count() as f64 / count as f64;
        assert!(mean.abs() < 0.05, "mean={mean}");
        assert!((variance - 3.19_f64.powi(2)).abs() < 0.3, "variance={variance}");
        assert!((zeros - 0.12506).abs() < 0.005, "P(0)={zeros}");
        assert!(samples.iter().all(|x| x.abs() < 20));

        let sigma = 9.230604e16;
        let samples = sample_karney_vec(&mut rng, count, sigma);
        let mean = samples.iter().map(|&x| x as f64 / sigma).sum::<f64>() / count as f64;
        let variance = samples.iter().map(|&x| (x as f64 / sigma).powi(2)).sum::<f64>() / count as f64;
        let tail = samples.iter().filter(|&&x| (x as f64).abs() >= sigma).count() as f64 / count as f64;
        assert!(mean.abs() < 0.02, "flood mean={mean}");
        assert!((variance - 1.0).abs() < 0.03, "flood variance={variance}");
        assert!((tail - 0.31731).abs() < 0.01, "flood tail={tail}");
    }

    #[test]
    fn base_gaussian_and_karney_sample_within_bounds() {
        let mut rng = csprng().unwrap();
        let dgg = BaseDiscreteGaussian::new(3.19);
        let samples = dgg.sample_vec(&mut rng, 1000);
        for &s in &samples {
            assert!(s.abs() <= 40, "base Gaussian sample {s} out of tail bound");
        }

        let flood_std = 9.230604e16;
        let flood_samples = sample_karney_vec(&mut rng, 256, flood_std);
        let non_zero = flood_samples.iter().filter(|&&x| x != 0).count();
        assert!(non_zero > 250);
        for &s in &flood_samples {
            assert!((s as f64).abs() < 10.0 * flood_std);
        }
    }
}
