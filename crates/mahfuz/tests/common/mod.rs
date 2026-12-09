#![allow(dead_code)]

use mahfuz::{Cipher, Options, PasswordParams};

pub const CHUNK: usize = 64 * 1024;
pub const TAG: usize = 16;
pub const HYBRID_HEADER: usize = 8 + 32 + 32 + 1088;
pub const PASSWORD_HEADER: usize = 8 + 32 + 12 + 16;

pub const CIPHERS: [Cipher; 2] = [Cipher::XChaCha20Poly1305, Cipher::Aes256Gcm];

/// Testlerin hızlı çalışması için izin verilen en düşük Argon2 maliyeti.
pub fn fast(cipher: Cipher) -> Options {
    Options {
        cipher,
        password: PasswordParams::INTERACTIVE_MIN,
    }
}

/// Tekrarlanabilir sözde rastgele veri (kriptografik değil; yalnızca test girdisi).
pub fn pattern(len: usize) -> Vec<u8> {
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15 ^ len as u64;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect()
}
