//! Özellik tabanlı testler: rastgele üretilmiş binlerce girdi üzerinde
//! değişmezlerin korunduğunu doğrular.

mod common;

use std::sync::OnceLock;

use common::*;
use mahfuz::{Cipher, Lock, SecretKey};
use proptest::prelude::*;

fn secret() -> &'static SecretKey {
    static KEY: OnceLock<SecretKey> = OnceLock::new();
    KEY.get_or_init(|| SecretKey::generate().unwrap())
}

fn cipher() -> impl Strategy<Value = Cipher> {
    prop_oneof![Just(Cipher::XChaCha20Poly1305), Just(Cipher::Aes256Gcm)]
}

/// Parça sınırlarının çevresine yoğunlaşan uzunluklar.
fn length() -> impl Strategy<Value = usize> {
    prop_oneof![
        0usize..512,
        (CHUNK - 64)..(CHUNK + 64),
        (2 * CHUNK - 64)..(2 * CHUNK + 64),
        0usize..(3 * CHUNK),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(400))]

    #[test]
    fn roundtrip_any_data(len in length(), seed in any::<u64>(), cipher in cipher()) {
        let mut plain = pattern(len);
        for (i, b) in plain.iter_mut().enumerate() {
            *b ^= (seed >> (i % 8 * 8)) as u8;
        }
        let sealed = mahfuz::encrypt_to_vec(Lock::Recipient(secret().public_key()), &plain, &fast(cipher)).unwrap();
        let opened = mahfuz::decrypt_with_key(&sealed, secret()).unwrap();
        prop_assert_eq!(opened, plain);
    }

    #[test]
    fn any_mutation_is_rejected(
        len in length(),
        cipher in cipher(),
        position in any::<prop::sample::Index>(),
        xor in 1u8..=255,
    ) {
        let plain = pattern(len);
        let mut sealed = mahfuz::encrypt_to_vec(Lock::Recipient(secret().public_key()), &plain, &fast(cipher)).unwrap();
        let at = position.index(sealed.len());
        sealed[at] ^= xor;
        prop_assert!(mahfuz::decrypt_with_key(&sealed, secret()).is_err());
    }

    #[test]
    fn any_truncation_is_rejected(
        len in length(),
        cipher in cipher(),
        position in any::<prop::sample::Index>(),
    ) {
        let plain = pattern(len);
        let sealed = mahfuz::encrypt_to_vec(Lock::Recipient(secret().public_key()), &plain, &fast(cipher)).unwrap();
        let cut = position.index(sealed.len());
        prop_assert!(mahfuz::decrypt_with_key(&sealed[..cut], secret()).is_err());
    }

    #[test]
    fn garbage_never_panics_or_decrypts(data in prop::collection::vec(any::<u8>(), 0..4096)) {
        prop_assert!(mahfuz::decrypt_with_key(&data, secret()).is_err());
    }

    #[test]
    fn garbage_with_valid_prefix_never_panics(
        mode in 1u8..=2,
        cipher_id in 1u8..=2,
        // Argon2 maliyetini küçük tut: saldırgan seçse de sınırlar içinde kalır,
        // ama testte her vakada gigabaytlarca bellek harcamak istemiyoruz.
        memory in 8u32..64,
        iterations in 1u32..3,
        tail in prop::collection::vec(any::<u8>(), 0..2048),
    ) {
        let mut data = vec![b'Z', b'I', b'R', b'H', 1, mode, cipher_id, 0];
        data.extend_from_slice(&[7u8; 32]);
        if mode == 1 {
            data.extend_from_slice(&memory.to_be_bytes());
            data.extend_from_slice(&iterations.to_be_bytes());
            data.extend_from_slice(&1u32.to_be_bytes());
        }
        data.extend_from_slice(&tail);
        prop_assert!(mahfuz::decrypt_with_key(&data, secret()).is_err());
        prop_assert!(mahfuz::decrypt_with_password(&data, b"parola").is_err());
    }

    #[test]
    fn key_parsing_never_panics(text in ".{0,200}", bytes in prop::collection::vec(any::<u8>(), 0..1400)) {
        let _ = text.parse::<mahfuz::PublicKey>();
        let _ = text.parse::<mahfuz::SecretKey>();
        let _ = format!("mahfuz-pub-v1:{text}").parse::<mahfuz::PublicKey>();
        let _ = format!("mahfuz-sec-v1:{text}").parse::<mahfuz::SecretKey>();
        let _ = mahfuz::PublicKey::from_bytes(&bytes);
    }

    #[test]
    fn secret_key_bytes_roundtrip(bytes in prop::array::uniform32(any::<u8>()), more in prop::collection::vec(any::<u8>(), 64)) {
        let mut all = bytes.to_vec();
        all.extend_from_slice(&more);
        let key = SecretKey::from_bytes(&all).unwrap();
        prop_assert_eq!(&key.to_bytes()[..], &all[..]);
        let sealed = mahfuz::encrypt_for(b"x", key.public_key()).unwrap();
        prop_assert_eq!(mahfuz::decrypt_with_key(&sealed, &key).unwrap(), b"x");
    }
}
