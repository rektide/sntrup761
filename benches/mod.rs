//! Benchmarks

use criterion::{Criterion, criterion_group, criterion_main};
use sntrup761::*;

fn key_gen_bench(c: &mut Criterion) {
    c.bench_function("keygen", |b| b.iter(|| generate_key(rand::rng())));
}

fn encapsulate_bench(c: &mut Criterion) {
    let pk = generate_key(rand::rng()).encapsulation_key;
    c.bench_function("encapsulate", |b| b.iter(|| pk.encapsulate(rand::rng())));
}

fn decapsulate_bench(c: &mut Criterion) {
    let kp = generate_key(rand::rng());
    let ct = kp.encapsulation_key.encapsulate(rand::rng()).ciphertext;
    let sk = &kp.decapsulation_key;
    c.bench_function("decapsulate", |b| b.iter(|| sk.decapsulate(&ct)));
}

criterion_group!(benches, key_gen_bench, encapsulate_bench, decapsulate_bench);
criterion_main!(benches);
