//! Bilinen-cevap testleri (KAT).
//!
//! 1. Kullandığımız ilkellerin yayımlanmış standart test vektörleriyle
//!    eşleştiğini doğrular (bağımlılık güncellemesi bir ilkeli bozarsa yakalar).
//! 2. "Altın" dosyalar: v1 biçiminde bir kez üretilmiş şifreli dosyaların her
//!    sürümde hâlâ açılabildiğini doğrular (biçim kararlılığı).

mod common;

use aes_gcm::Aes256Gcm;
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use hex_literal::hex;
use hkdf::Hkdf;
use mahfuz::{Cipher, Lock, SecretKey};
use sha2::Sha256;

/// RFC 5869, Ek A.1 (HKDF-SHA-256, test durumu 1).
#[test]
fn hkdf_sha256_rfc5869_case_1() {
    let ikm = hex!("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    let salt = hex!("000102030405060708090a0b0c");
    let info = hex!("f0f1f2f3f4f5f6f7f8f9");
    let mut okm = [0u8; 42];
    Hkdf::<Sha256>::new(Some(&salt), &ikm)
        .expand(&info, &mut okm)
        .unwrap();
    assert_eq!(
        okm,
        hex!(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
            "34007208d5b887185865"
        )
    );
}

/// RFC 7748, Bölüm 5.2 (X25519, ilk test vektörü).
#[test]
fn x25519_rfc7748() {
    let scalar = hex!("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
    let u = hex!("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
    assert_eq!(
        x25519_dalek::x25519(scalar, u),
        hex!("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")
    );
}

/// McGrew & Viega GCM belirtimi, test durumları 13 ve 14 (AES-256).
#[test]
fn aes_256_gcm_spec_cases_13_14() {
    let cipher = Aes256Gcm::new(&[0u8; 32].into());
    let nonce = [0u8; 12].into();

    let mut empty = Vec::new();
    cipher.encrypt_in_place(&nonce, b"", &mut empty).unwrap();
    assert_eq!(empty, hex!("530f8afbc74536b9a963b4f1c4cb738b"));

    let mut block = vec![0u8; 16];
    cipher.encrypt_in_place(&nonce, b"", &mut block).unwrap();
    assert_eq!(
        block,
        hex!("cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919")
    );
}

// ---- Altın dosyalar -------------------------------------------------------

/// HERKESÇE BİLİNEN test anahtarı (0,1,2,...). Asla gerçek veri için kullanmayın.
fn golden_key() -> SecretKey {
    let bytes: Vec<u8> = (0..mahfuz::SECRET_KEY_LEN as u8).collect();
    SecretKey::from_bytes(&bytes).unwrap()
}

const GOLDEN_PASSWORD: &[u8] = b"mahfuz altin test parolasi";

fn golden_plaintext() -> Vec<u8> {
    // İki tam parça + artık: parça sayacı ve son-parça bayrağı da kapsanır.
    common::pattern(2 * common::CHUNK + 321)
}

const GOLDEN: [(&str, Cipher, bool); 4] = [
    ("v1_hibrit_xchacha.mahfuz", Cipher::XChaCha20Poly1305, false),
    ("v1_hibrit_aes.mahfuz", Cipher::Aes256Gcm, false),
    ("v1_parola_xchacha.mahfuz", Cipher::XChaCha20Poly1305, true),
    ("v1_parola_aes.mahfuz", Cipher::Aes256Gcm, true),
];

fn golden_path(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data")
        .join(name)
}

/// Altın dosyaları yeniden üretir. Yalnızca biçim sürümü bilerek
/// değiştirildiğinde çalıştırılmalı:
/// `cargo test -p mahfuz --test kat -- --ignored regenerate_golden_files`
#[test]
#[ignore]
fn regenerate_golden_files() {
    let key = golden_key();
    for (name, cipher, by_password) in GOLDEN {
        let lock = if by_password {
            Lock::Password(GOLDEN_PASSWORD)
        } else {
            Lock::Recipient(key.public_key())
        };
        let sealed =
            mahfuz::encrypt_to_vec(lock, &golden_plaintext(), &common::fast(cipher)).unwrap();
        std::fs::write(golden_path(name), sealed).unwrap();
    }
}

#[test]
fn golden_files_still_decrypt() {
    let key = golden_key();
    for (name, cipher, by_password) in GOLDEN {
        let sealed = std::fs::read(golden_path(name))
            .unwrap_or_else(|e| panic!("altın dosya okunamadı {name}: {e}"));
        assert_eq!(&sealed[..5], b"MHFZ\x01");
        assert_eq!(sealed[6], if cipher == Cipher::Aes256Gcm { 2 } else { 1 });
        let opened = if by_password {
            mahfuz::decrypt_with_password(&sealed, GOLDEN_PASSWORD)
        } else {
            mahfuz::decrypt_with_key(&sealed, &key)
        }
        .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(opened, golden_plaintext(), "{name}");
    }
}

/// Altın anahtarın açık anahtarı da sabit kalmalı (anahtar türetme kararlılığı).
#[test]
fn golden_public_key_is_stable() {
    use sha2::Digest;
    let digest = Sha256::digest(golden_key().public_key().as_bytes());
    let expected = std::fs::read_to_string(golden_path("v1_acik_anahtar.sha256")).unwrap();
    assert_eq!(hex_string(&digest), expected.trim());
}

fn hex_string(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
#[ignore]
fn regenerate_golden_public_key_digest() {
    use sha2::Digest;
    let digest = Sha256::digest(golden_key().public_key().as_bytes());
    std::fs::write(
        golden_path("v1_acik_anahtar.sha256"),
        hex_string(&digest) + "\n",
    )
    .unwrap();
}
