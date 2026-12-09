//! Saldırgan şifreli veriyi değiştirirse çözme her zaman başarısız olmalı;
//! hiçbir koşulda yanlış ya da eksik veri "başarılı" diye dönmemeli.

mod common;

use common::*;
use mahfuz::{Error, Lock, SecretKey, Unlock};

fn sealed_hybrid(secret: &SecretKey, cipher: mahfuz::Cipher, size: usize) -> (Vec<u8>, Vec<u8>) {
    let plain = pattern(size);
    let sealed =
        mahfuz::encrypt_to_vec(Lock::Recipient(secret.public_key()), &plain, &fast(cipher))
            .unwrap();
    (plain, sealed)
}

fn must_fail(secret: &SecretKey, data: &[u8], what: &str) {
    match mahfuz::decrypt_with_key(data, secret) {
        Ok(_) => panic!("değiştirilmiş veri kabul edildi: {what}"),
        Err(Error::Io(e)) => panic!("beklenmeyen G/Ç hatası ({what}): {e}"),
        Err(_) => {}
    }
}

#[test]
fn every_single_bit_flip_is_detected_hybrid() {
    let secret = SecretKey::generate().unwrap();
    for cipher in CIPHERS {
        let (_, sealed) = sealed_hybrid(&secret, cipher, 100);
        for byte in 0..sealed.len() {
            for bit in 0..8 {
                let mut bad = sealed.clone();
                bad[byte] ^= 1 << bit;
                must_fail(&secret, &bad, &format!("{cipher:?} bayt {byte} bit {bit}"));
            }
        }
    }
}

#[test]
fn bit_flips_are_detected_password() {
    let options = fast(Default::default());
    let sealed = mahfuz::encrypt_to_vec(Lock::Password(b"parola"), b"kisa veri", &options).unwrap();
    // Argon2 maliyet alanları (40..52) ayrı testte: rastgele bit çevirmek
    // gigabaytlarca bellek isteyen parametreler üretebilir.
    let positions = (0..40).chain(52..sealed.len());
    for byte in positions {
        let mut bad = sealed.clone();
        bad[byte] ^= 0x01;
        assert!(
            mahfuz::decrypt_with_password(&bad, b"parola").is_err(),
            "bayt {byte} değişikliği kabul edildi"
        );
    }
}

#[test]
fn password_cost_parameters_are_authenticated() {
    let options = fast(Default::default());
    let sealed = mahfuz::encrypt_to_vec(Lock::Password(b"parola"), b"veri", &options).unwrap();
    let set = |offset: usize, value: u32| {
        let mut bad = sealed.clone();
        bad[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
        bad
    };
    let p = options.password;
    // Küçük değişiklikler (daha zayıf ya da daha güçlü) doğrulamadan geçmemeli.
    for bad in [
        set(40, p.memory_kib + 8),
        set(40, p.memory_kib - 8),
        set(44, p.iterations + 1),
        set(44, p.iterations - 1),
        set(48, p.parallelism + 1),
    ] {
        assert!(matches!(
            mahfuz::decrypt_with_password(&bad, b"parola"),
            Err(Error::DecryptionFailed)
        ));
    }
    // Aşırı değerler hiç çalıştırılmadan reddedilmeli (hizmet engelleme koruması).
    let started = std::time::Instant::now();
    for bad in [
        set(40, u32::MAX),
        set(44, u32::MAX),
        set(48, u32::MAX),
        set(40, 0),
        set(44, 0),
    ] {
        assert!(matches!(
            mahfuz::decrypt_with_password(&bad, b"parola"),
            Err(Error::InvalidParams(_) | Error::InvalidFormat(_))
        ));
    }
    assert!(
        started.elapsed().as_secs() < 2,
        "aşırı parametreler çalıştırıldı"
    );
}

#[test]
fn every_truncation_is_detected() {
    let secret = SecretKey::generate().unwrap();
    for cipher in CIPHERS {
        let (_, sealed) = sealed_hybrid(&secret, cipher, 2 * CHUNK + 500);
        // Başlık ve ilk baytlar: her uzunluk. Gövde: seyrek + parça sınırları çevresi.
        let mut lengths: Vec<usize> = (0..HYBRID_HEADER + 64).collect();
        lengths.extend((HYBRID_HEADER..sealed.len()).step_by(997));
        for k in 1..=3 {
            let edge = HYBRID_HEADER + k * (CHUNK + TAG);
            lengths.extend(edge.saturating_sub(18)..(edge + 18).min(sealed.len()));
        }
        lengths.extend(sealed.len() - 40..sealed.len());
        for len in lengths {
            must_fail(
                &secret,
                &sealed[..len],
                &format!("{cipher:?} uzunluk {len}"),
            );
        }
    }
}

#[test]
fn truncated_stream_reports_error_even_after_partial_output() {
    // Akış çözmede ilk parçalar yazılmış olsa bile sonuç hata olmalı.
    let secret = SecretKey::generate().unwrap();
    let (plain, sealed) = sealed_hybrid(&secret, Default::default(), 3 * CHUNK);
    let cut = HYBRID_HEADER + 2 * (CHUNK + TAG);
    let mut out = Vec::new();
    let result = mahfuz::decrypt_stream(Unlock::SecretKey(&secret), &sealed[..cut], &mut out);
    assert!(matches!(result, Err(Error::DecryptionFailed)));
    // Yazılan kısım yalnızca gerçek düz metnin bir ön eki olabilir.
    assert!(plain.starts_with(&out));
}

#[test]
fn chunk_reordering_duplication_and_removal_are_detected() {
    let secret = SecretKey::generate().unwrap();
    let full = CHUNK + TAG;
    for cipher in CIPHERS {
        let (_, sealed) = sealed_hybrid(&secret, cipher, 4 * CHUNK);
        let (header, body) = sealed.split_at(HYBRID_HEADER);
        let chunks: Vec<&[u8]> = body.chunks(full).collect();
        assert_eq!(chunks.len(), 4);
        let build = |order: &[usize]| {
            let mut v = header.to_vec();
            for &i in order {
                v.extend_from_slice(chunks[i]);
            }
            v
        };
        assert!(mahfuz::decrypt_with_key(&build(&[0, 1, 2, 3]), &secret).is_ok());
        for (order, what) in [
            (&[1, 0, 2, 3][..], "ilk iki parça yer değiştirdi"),
            (&[0, 2, 1, 3], "orta parçalar yer değiştirdi"),
            (&[0, 1, 3, 2], "son iki parça yer değiştirdi"),
            (&[0, 1, 2], "son parça silindi"),
            (&[0, 1, 3], "orta parça silindi"),
            (&[1, 2, 3], "ilk parça silindi"),
            (&[0, 1, 1, 2, 3], "parça çoğaltıldı"),
            (&[0, 1, 2, 3, 3], "son parça tekrarlandı"),
            (&[0, 1, 2, 3, 0], "sona parça eklendi"),
            (&[3], "yalnızca son parça"),
        ] {
            must_fail(&secret, &build(order), &format!("{cipher:?}: {what}"));
        }
    }
}

#[test]
fn appended_data_is_detected() {
    let secret = SecretKey::generate().unwrap();
    for size in [0, 10, CHUNK, CHUNK + 10] {
        let (_, sealed) = sealed_hybrid(&secret, Default::default(), size);
        for extra in [1usize, 16, 17, CHUNK + TAG] {
            let mut bad = sealed.clone();
            bad.extend(std::iter::repeat_n(0u8, extra));
            must_fail(&secret, &bad, &format!("boyut {size} + {extra} ek bayt"));
        }
    }
}

#[test]
fn chunks_cannot_be_moved_between_files() {
    // Aynı alıcıya şifrelenmiş iki dosyanın parçaları birbirine eklenemez.
    let secret = SecretKey::generate().unwrap();
    let (_, a) = sealed_hybrid(&secret, Default::default(), 2 * CHUNK);
    let (_, b) = sealed_hybrid(&secret, Default::default(), 2 * CHUNK);
    let full = CHUNK + TAG;

    let mut spliced = a[..HYBRID_HEADER + full].to_vec();
    spliced.extend_from_slice(&b[HYBRID_HEADER + full..]);
    must_fail(&secret, &spliced, "başka dosyanın ikinci parçası");

    let mut swapped_header = b[..HYBRID_HEADER].to_vec();
    swapped_header.extend_from_slice(&a[HYBRID_HEADER..]);
    must_fail(&secret, &swapped_header, "başka dosyanın başlığı");
}

#[test]
fn cipher_downgrade_is_detected() {
    // Başlıktaki şifre kimliğini değiştirmek (ör. AES <-> XChaCha) çözmeyi bozmalı.
    let secret = SecretKey::generate().unwrap();
    for cipher in CIPHERS {
        let (_, mut sealed) = sealed_hybrid(&secret, cipher, 64);
        sealed[6] = if sealed[6] == 1 { 2 } else { 1 };
        must_fail(&secret, &sealed, "şifre kimliği değiştirildi");
    }
}

#[test]
fn header_validation() {
    let secret = SecretKey::generate().unwrap();
    let (_, sealed) = sealed_hybrid(&secret, Default::default(), 10);
    let with = |offset: usize, value: u8| {
        let mut bad = sealed.clone();
        bad[offset] = value;
        bad
    };
    assert!(matches!(
        mahfuz::decrypt_with_key(&with(0, b'X'), &secret),
        Err(Error::InvalidFormat(_))
    ));
    assert!(matches!(
        mahfuz::decrypt_with_key(&with(4, 2), &secret),
        Err(Error::UnsupportedVersion(2))
    ));
    assert!(matches!(
        mahfuz::decrypt_with_key(&with(5, 9), &secret),
        Err(Error::InvalidFormat(_))
    ));
    assert!(matches!(
        mahfuz::decrypt_with_key(&with(6, 0), &secret),
        Err(Error::InvalidFormat(_))
    ));
    assert!(matches!(
        mahfuz::decrypt_with_key(&with(7, 1), &secret),
        Err(Error::InvalidFormat(_))
    ));
    assert!(matches!(
        mahfuz::decrypt_with_key(b"", &secret),
        Err(Error::InvalidFormat(_))
    ));
}
