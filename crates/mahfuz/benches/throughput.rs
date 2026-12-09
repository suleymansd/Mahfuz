//! Hız ölçümleri: `cargo bench -p mahfuz`

use std::hint::black_box;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use mahfuz::{Cipher, Lock, Options, PasswordParams, SecretKey};

fn bulk(c: &mut Criterion) {
    let secret = SecretKey::generate().unwrap();
    let mut group = c.benchmark_group("veri");
    for (name, cipher) in [
        ("xchacha20-poly1305", Cipher::XChaCha20Poly1305),
        ("aes-256-gcm", Cipher::Aes256Gcm),
    ] {
        let options = Options {
            cipher,
            ..Default::default()
        };
        for size in [64 * 1024usize, 16 * 1024 * 1024] {
            let plain = vec![0xA5u8; size];
            let sealed =
                mahfuz::encrypt_to_vec(Lock::Recipient(secret.public_key()), &plain, &options)
                    .unwrap();
            let label = if size < 1024 * 1024 { "64KiB" } else { "16MiB" };
            group.throughput(Throughput::Bytes(size as u64));
            group.bench_function(format!("{name}/sifrele/{label}"), |b| {
                b.iter(|| {
                    mahfuz::encrypt_to_vec(
                        Lock::Recipient(secret.public_key()),
                        black_box(&plain),
                        &options,
                    )
                    .unwrap()
                })
            });
            group.bench_function(format!("{name}/coz/{label}"), |b| {
                b.iter(|| mahfuz::decrypt_with_key(black_box(&sealed), &secret).unwrap())
            });
        }
    }
    group.finish();
}

fn keys(c: &mut Criterion) {
    let secret = SecretKey::generate().unwrap();
    let sealed = mahfuz::encrypt_for(b"", secret.public_key()).unwrap();
    let mut group = c.benchmark_group("anahtar");
    group.bench_function("anahtar-cifti-uret", |b| {
        b.iter(|| SecretKey::generate().unwrap())
    });
    group.bench_function("hibrit-kapsulle (bos mesaj sifrele)", |b| {
        b.iter(|| mahfuz::encrypt_for(b"", secret.public_key()).unwrap())
    });
    group.bench_function("hibrit-ac (bos mesaj coz)", |b| {
        b.iter(|| mahfuz::decrypt_with_key(&sealed, &secret).unwrap())
    });
    group.finish();
}

fn password(c: &mut Criterion) {
    let mut group = c.benchmark_group("parola");
    group.sample_size(10);
    for (name, params) in [
        ("argon2id-min-19MiB", PasswordParams::INTERACTIVE_MIN),
        ("argon2id-onerilen-64MiB", PasswordParams::RECOMMENDED),
    ] {
        let options = Options {
            password: params,
            ..Default::default()
        };
        group.bench_function(name, |b| {
            b.iter(|| mahfuz::encrypt_to_vec(Lock::Password(b"parola"), b"", &options).unwrap())
        });
    }
    group.finish();
}

criterion_group!(benches, bulk, keys, password);
criterion_main!(benches);
