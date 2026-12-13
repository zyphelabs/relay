//! End-to-end async latency, including admission queueing. Each request opens
//! a 64 KiB document. Every sample checks the recovered bytes.
use std::time::Instant;
use zyphe_relay::{
    generate_context_bytes,
    hybrid::{hybrid_decrypt_async, hybrid_encrypt},
    EnvelopeFormat, PreEngine,
};

fn main() {
    let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
    let engine = PreEngine::load_with_concurrency(generate_context_bytes().unwrap(), 1, 8)
        .unwrap()
        .with_envelope_format(EnvelopeFormat::V2);
    let (sk, pk) = engine.keygen_zeroizing().unwrap();
    let body = vec![42; 65536];
    let ct = hybrid_encrypt(&engine, &pk, &body, b"vault:doc").unwrap();
    runtime.block_on(async {
        for concurrency in [1, 8, 32] {
            let mut samples = Vec::new();
            for batch in 0..=256 / concurrency {
                let mut tasks = tokio::task::JoinSet::new();
                for _ in 0..concurrency {
                    let engine = engine.clone();
                    let sk = sk.clone();
                    let ct = ct.clone();
                    tasks.spawn(async move {
                        let start = Instant::now();
                        let result = hybrid_decrypt_async(engine, sk.to_vec(), ct, b"vault:doc".to_vec())
                            .await
                            .unwrap();
                        (start.elapsed(), result)
                    });
                }
                while let Some(task) = tasks.join_next().await {
                    let (elapsed, result) = task.unwrap();
                    assert_eq!(result, body);
                    if batch > 0 {
                        samples.push(elapsed.as_secs_f64() * 1000.0);
                    }
                }
            }
            samples.sort_by(f64::total_cmp);
            let percentile = |p: usize| samples[(samples.len() * p).div_ceil(100) - 1];
            println!(
                "decrypt 64 KiB, concurrency={concurrency}, cap=8, n={} p50={:.2} p95={:.2} p99={:.2} ms",
                samples.len(),
                percentile(50),
                percentile(95),
                percentile(99)
            );
        }
    });
}
