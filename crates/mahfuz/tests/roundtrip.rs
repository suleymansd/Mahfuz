mod common;

use common::*;
use mahfuz::{Error, Lock, Options, PasswordParams, PublicKey, SecretKey, Unlock};

const SIZES: [usize; 9] = [
    0,
    1,
    15,
    CHUNK - 1,
    CHUNK,
    CHUNK + 1,
    2 * CHUNK,
    2 * CHUNK + 1,
    5 * CHUNK + 12345,
];

/// Beklenen şifreli boyut: başlık + her parça için bir etiket.
fn expected_len(header: usize, plain: usize) -> usize {
    let chunks = plain.div_ceil(CHUNK).max(1);
    header + plain + chunks * TAG
}

#[test]
fn hybrid_roundtrip_all_sizes_and_ciphers() {
    let secret = SecretKey::generate().unwrap();
    for cipher in CIPHERS {
        for size in SIZES {
            let plain = pattern(size);
            let sealed =
                mahfuz::encrypt_to_vec(Lock::Recipient(secret.public_key()), &plain, &fast(cipher))
                    .unwrap();
            assert_eq!(
                sealed.len(),
                expected_len(HYBRID_HEADER, size),
                "boyut {size}"
            );
            let opened = mahfuz::decrypt_with_key(&sealed, &secret).unwrap();
            assert_eq!(opened, plain, "{cipher:?} boyut {size}");
        }
    }
}

#[test]
fn password_roundtrip_all_ciphers() {
    for cipher in CIPHERS {
        for size in [0, 1, CHUNK, 3 * CHUNK + 7] {
            let plain = pattern(size);
            let sealed =
                mahfuz::encrypt_to_vec(Lock::Password(b"parola 123"), &plain, &fast(cipher))
                    .unwrap();
            assert_eq!(sealed.len(), expected_len(PASSWORD_HEADER, size));
            assert_eq!(
                mahfuz::decrypt_with_password(&sealed, b"parola 123").unwrap(),
                plain
            );
        }
    }
}

#[test]
fn default_options_roundtrip() {
    let sealed = mahfuz::encrypt_with_password(b"merhaba", b"p").unwrap();
    assert_eq!(
        mahfuz::decrypt_with_password(&sealed, b"p").unwrap(),
        b"merhaba"
    );

    let secret = SecretKey::generate().unwrap();
    let sealed = mahfuz::encrypt_for(b"merhaba", secret.public_key()).unwrap();
    assert_eq!(
        mahfuz::decrypt_with_key(&sealed, &secret).unwrap(),
        b"merhaba"
    );
}

#[test]
fn wrong_password_fails() {
    let o = fast(Default::default());
    let sealed = mahfuz::encrypt_to_vec(Lock::Password(b"dogru"), b"veri", &o).unwrap();
    for wrong in [&b"yanlis"[..], b"", b"dogru ", b"Dogru"] {
        assert!(matches!(
            mahfuz::decrypt_with_password(&sealed, wrong),
            Err(Error::DecryptionFailed)
        ));
    }
}

#[test]
fn wrong_key_fails() {
    let a = SecretKey::generate().unwrap();
    let b = SecretKey::generate().unwrap();
    let sealed = mahfuz::encrypt_for(b"veri", a.public_key()).unwrap();
    assert!(matches!(
        mahfuz::decrypt_with_key(&sealed, &b),
        Err(Error::DecryptionFailed)
    ));
}

#[test]
fn half_wrong_key_fails() {
    // Hibrit güvenlik: yalnızca X25519 ya da yalnızca ML-KEM yarısı doğru olan
    // bir anahtar veriyi açamamalı.
    let a = SecretKey::generate().unwrap();
    let b = SecretKey::generate().unwrap();
    let sealed = mahfuz::encrypt_for(b"veri", a.public_key()).unwrap();
    let (a_bytes, b_bytes) = (a.to_bytes(), b.to_bytes());

    let mut x_from_a = [0u8; mahfuz::SECRET_KEY_LEN];
    x_from_a[..32].copy_from_slice(&a_bytes[..32]);
    x_from_a[32..].copy_from_slice(&b_bytes[32..]);
    let mut kem_from_a = [0u8; mahfuz::SECRET_KEY_LEN];
    kem_from_a[..32].copy_from_slice(&b_bytes[..32]);
    kem_from_a[32..].copy_from_slice(&a_bytes[32..]);

    for mixed in [x_from_a, kem_from_a] {
        let key = SecretKey::from_bytes(&mixed).unwrap();
        assert!(matches!(
            mahfuz::decrypt_with_key(&sealed, &key),
            Err(Error::DecryptionFailed)
        ));
    }
}

#[test]
fn wrong_unlock_method_is_reported() {
    let secret = SecretKey::generate().unwrap();
    let by_key = mahfuz::encrypt_for(b"veri", secret.public_key()).unwrap();
    let by_password =
        mahfuz::encrypt_to_vec(Lock::Password(b"p"), b"veri", &fast(Default::default())).unwrap();

    assert!(matches!(
        mahfuz::decrypt_with_password(&by_key, b"p"),
        Err(Error::WrongUnlockMethod { .. })
    ));
    assert!(matches!(
        mahfuz::decrypt_with_key(&by_password, &secret),
        Err(Error::WrongUnlockMethod { .. })
    ));
}

#[test]
fn encryption_is_randomized() {
    let secret = SecretKey::generate().unwrap();
    let a = mahfuz::encrypt_for(b"ayni veri", secret.public_key()).unwrap();
    let b = mahfuz::encrypt_for(b"ayni veri", secret.public_key()).unwrap();
    assert_ne!(a, b);
    // Başlıktan sonraki şifreli gövde de farklı olmalı (anahtar her seferinde yeni).
    assert_ne!(a[HYBRID_HEADER..], b[HYBRID_HEADER..]);

    let o = fast(Default::default());
    let a = mahfuz::encrypt_to_vec(Lock::Password(b"p"), b"ayni veri", &o).unwrap();
    let b = mahfuz::encrypt_to_vec(Lock::Password(b"p"), b"ayni veri", &o).unwrap();
    assert_ne!(a[PASSWORD_HEADER..], b[PASSWORD_HEADER..]);
}

#[test]
fn ciphertext_does_not_contain_plaintext() {
    let secret = SecretKey::generate().unwrap();
    let plain = b"cok gizli ve kolay taninan bir cumle 0123456789";
    for cipher in CIPHERS {
        let sealed =
            mahfuz::encrypt_to_vec(Lock::Recipient(secret.public_key()), plain, &fast(cipher))
                .unwrap();
        assert!(!sealed.windows(8).any(|w| plain.windows(8).any(|p| p == w)));
    }
}

#[test]
fn key_text_encoding_roundtrip() {
    let secret = SecretKey::generate().unwrap();
    let public_text = secret.public_key().to_string();
    let secret_text = secret.to_encoded();
    assert!(public_text.starts_with("mahfuz-pub-v1:"));
    assert!(secret_text.starts_with("mahfuz-sec-v1:"));

    let public: PublicKey = public_text.parse().unwrap();
    let restored: SecretKey = secret_text.parse().unwrap();
    assert_eq!(&public, secret.public_key());
    assert_eq!(restored.public_key(), secret.public_key());

    let sealed = mahfuz::encrypt_for(b"veri", &public).unwrap();
    assert_eq!(
        mahfuz::decrypt_with_key(&sealed, &restored).unwrap(),
        b"veri"
    );

    // Boşluk/satır sonu toleransı (dosyadan okunan anahtarlar için).
    assert!(format!("  {public_text}\n").parse::<PublicKey>().is_ok());
}

#[test]
fn invalid_keys_are_rejected() {
    let secret = SecretKey::generate().unwrap();
    let public_text = secret.public_key().to_string();

    assert!("".parse::<PublicKey>().is_err());
    assert!("mahfuz-pub-v1:".parse::<PublicKey>().is_err());
    assert!("mahfuz-pub-v1:AAAA".parse::<PublicKey>().is_err());
    assert!(
        public_text
            .replace("pub", "sec")
            .parse::<PublicKey>()
            .is_err()
    );
    assert!(public_text.parse::<SecretKey>().is_err());
    assert!(secret.to_encoded().parse::<PublicKey>().is_err());
    assert!(PublicKey::from_bytes(&[0u8; 10]).is_err());
    assert!(SecretKey::from_bytes(&[0u8; 95]).is_err());

    // ML-KEM açık anahtarında mod q dışı katsayılar reddedilmeli (FIPS 203 girdi denetimi).
    let mut bytes = secret.public_key().as_bytes().to_vec();
    for b in &mut bytes[32..64] {
        *b = 0xFF;
    }
    assert!(PublicKey::from_bytes(&bytes).is_err());

    // Düşük mertebeli (sıfır) X25519 noktası: şifreleme reddedilmeli.
    let mut bytes = secret.public_key().as_bytes().to_vec();
    bytes[..32].fill(0);
    let weak = PublicKey::from_bytes(&bytes).unwrap();
    assert!(matches!(
        mahfuz::encrypt_for(b"veri", &weak),
        Err(Error::InvalidKey(_))
    ));
}

#[test]
fn secret_key_debug_does_not_leak() {
    let secret = SecretKey::generate().unwrap();
    let debug = format!("{secret:?}");
    let encoded = secret.to_encoded();
    assert!(!debug.contains(&encoded[12..40]));
}

#[test]
fn weak_password_params_are_rejected_on_encrypt() {
    for password in [
        PasswordParams {
            memory_kib: 1024,
            ..PasswordParams::INTERACTIVE_MIN
        },
        PasswordParams {
            iterations: 1,
            ..PasswordParams::INTERACTIVE_MIN
        },
        PasswordParams {
            parallelism: 0,
            ..PasswordParams::INTERACTIVE_MIN
        },
        PasswordParams {
            memory_kib: u32::MAX,
            ..PasswordParams::INTERACTIVE_MIN
        },
        PasswordParams {
            iterations: 1000,
            ..PasswordParams::INTERACTIVE_MIN
        },
    ] {
        let options = Options {
            password,
            ..Default::default()
        };
        assert!(matches!(
            mahfuz::encrypt_to_vec(Lock::Password(b"p"), b"veri", &options),
            Err(Error::InvalidParams(_))
        ));
    }
}

#[test]
fn streaming_matches_one_shot() {
    // Okuyucu veriyi tek baytlık ve düzensiz parçalarla verse de sonuç aynı olmalı.
    struct Trickle<'a>(&'a [u8], usize);
    impl std::io::Read for Trickle<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.1 = self.1 % 7 + 1;
            let n = self.1.min(buf.len()).min(self.0.len());
            buf[..n].copy_from_slice(&self.0[..n]);
            self.0 = &self.0[n..];
            Ok(n)
        }
    }

    let secret = SecretKey::generate().unwrap();
    let plain = pattern(2 * CHUNK + 99);
    let mut sealed = Vec::new();
    mahfuz::encrypt_stream(
        Lock::Recipient(secret.public_key()),
        Trickle(&plain, 0),
        &mut sealed,
        &Options::default(),
    )
    .unwrap();

    let mut opened = Vec::new();
    mahfuz::decrypt_stream(Unlock::SecretKey(&secret), Trickle(&sealed, 0), &mut opened).unwrap();
    assert_eq!(opened, plain);
}
