use std::hint::black_box;
use std::time::Instant;

use zyphe_relay::{generate_context_bytes, Relay};

fn bench<F: FnMut()>(name: &str, iters: usize, mut f: F) {
    f();
    let start = Instant::now();
    for _ in 0..iters {
        f();
    }
    let elapsed = start.elapsed();
    let per_iter = elapsed / (iters as u32);
    println!(
        "{name:<24} {:>8.3} ms/op ({iters} iters, total {:.2} ms)",
        per_iter.as_secs_f64() * 1000.0,
        elapsed.as_secs_f64() * 1000.0,
    );
}

fn main() {
    let ctx_bytes = generate_context_bytes().expect("generate");
    bench("context_load", 20, || {
        black_box(Relay::load(&ctx_bytes, 1).expect("load"));
    });

    let ctx = Relay::load(&ctx_bytes, 1).expect("load");
    let (sk_u, pk_u) = ctx.keygen().expect("keygen u");
    let (sk_o, pk_o) = ctx.keygen().expect("keygen o");
    let (sk_e, pk_e) = ctx.keygen().expect("keygen e");
    let dek = [0x42u8; 32];

    bench("keygen", 10, || {
        black_box(ctx.keygen().expect("keygen"));
    });
    bench("rekey_gen", 5, || {
        black_box(ctx.rekey_gen(&sk_u, &pk_o).expect("rekey_gen"));
    });
    let rk_uo = ctx.rekey_gen(&sk_u, &pk_o).expect("rk_uo");
    let rk_oe = ctx.rekey_gen(&sk_o, &pk_e).expect("rk_oe");

    bench("kem_encrypt", 20, || {
        black_box(ctx.kem_encrypt(&dek, &pk_u).expect("encrypt"));
    });
    let ct0 = ctx.kem_encrypt(&dek, &pk_u).expect("ct0");

    bench("kem_re_encrypt_hop1", 10, || {
        black_box(ctx.kem_re_encrypt(&ct0, &rk_uo).expect("hop1"));
    });
    let parsed = ctx.load_rekey(&rk_uo).expect("load_rekey");
    bench("hop1_parsed_rekey", 10, || {
        black_box(ctx.kem_re_encrypt_with(&ct0, &parsed).expect("hop1 parsed"));
    });
    let ct1 = ctx.kem_re_encrypt(&ct0, &rk_uo).expect("ct1");

    bench("kem_re_encrypt_hop2", 10, || {
        black_box(ctx.kem_re_encrypt(&ct1, &rk_oe).expect("hop2"));
    });
    let envelope = ctx.encrypt(&pk_u, &dek, b"bench").unwrap();
    let delegated = ctx.re_encrypt(ctx.re_encrypt(envelope, &rk_uo).unwrap(), &rk_oe).unwrap();
    bench("decrypt_hop2", 20, || {
        assert_eq!(ctx.decrypt(&sk_e, &delegated, b"bench").unwrap(), dek);
    });
}
