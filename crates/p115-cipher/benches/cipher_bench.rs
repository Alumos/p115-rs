use std::hint::black_box;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use p115_cipher::ec115::EcdhCipher;
use p115_cipher::{base36_decode, base36_encode, m115};

fn bench_base36_roundtrip(c: &mut Criterion) {
    let sample_id = 2_691_590_992_858_971_545_u64;
    let sample_pc = base36_encode(sample_id);

    c.bench_function("base36_encode", |b| {
        b.iter(|| base36_encode(black_box(sample_id)));
    });
    c.bench_function("base36_decode", |b| {
        b.iter(|| base36_decode(black_box(sample_pc.as_str())).expect("valid base36"));
    });
}

fn bench_xor_and_ec115_throughput(c: &mut Criterion) {
    let mut payload = vec![0x5Au8; 64 * 1024];
    let key = m115::xor_derive_key(b"0123456789abcdef", 12).expect("key");

    let mut group = c.benchmark_group("throughput_64k");
    group.throughput(Throughput::Bytes(64 * 1024));
    group.bench_function("m115_xor_transform", |b| {
        b.iter(|| {
            m115::xor_transform(black_box(&mut payload), &key);
        });
    });

    let ecdh = EcdhCipher::from_parts([0x13; 16], [0x27; 16], [0x02; 30]);
    let plain = vec![0xA5u8; 64 * 1024];
    group.bench_function("ec115_aes_128_cbc_encrypt", |b| {
        b.iter(|| ecdh.encrypt(black_box(&plain)));
    });
    group.finish();
}

fn bench_m115_encode(c: &mut Criterion) {
    let key = [0x42u8; 16];
    let payload = br#"{"pickcode":"ecjq9ichcb40lzlvx"}"#;
    c.bench_function("m115_rsa_encode_pickcode", |b| {
        b.iter(|| m115::encode(black_box(payload), key).expect("encode"));
    });
}

criterion_group!(
    benches,
    bench_base36_roundtrip,
    bench_xor_and_ec115_throughput,
    bench_m115_encode
);
criterion_main!(benches);
