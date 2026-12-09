//! Mahfuz'un tarayıcı bağlayıcısı. Canlı panel (`docs/`) bu modülü kullanır;
//! tüm şifreleme ziyaretçinin tarayıcısında çalışır, hiçbir veri sunucuya
//! gitmez.

use mahfuz::{Cipher, Lock, Options, PasswordParams, PublicKey, SecretKey, Unlock};
use wasm_bindgen::prelude::*;

fn js_error(error: mahfuz::Error) -> JsError {
    JsError::new(&error.to_string())
}

fn cipher(name: &str) -> Result<Cipher, JsError> {
    match name {
        "xchacha" => Ok(Cipher::XChaCha20Poly1305),
        "aes" => Ok(Cipher::Aes256Gcm),
        _ => Err(JsError::new(
            "bilinmeyen şifre: 'xchacha' ya da 'aes' olmalı",
        )),
    }
}

fn cost(name: &str) -> Result<PasswordParams, JsError> {
    match name {
        "min" => Ok(PasswordParams::INTERACTIVE_MIN),
        "recommended" => Ok(PasswordParams::RECOMMENDED),
        _ => Err(JsError::new(
            "bilinmeyen maliyet: 'min' ya da 'recommended' olmalı",
        )),
    }
}

/// Yeni üretilmiş anahtar çifti (metin kodlamasıyla).
#[wasm_bindgen(getter_with_clone)]
pub struct KeyPair {
    /// `mahfuz-sec-v1:...`
    pub secret: String,
    /// `mahfuz-pub-v1:...`
    pub public: String,
}

/// Yeni bir hibrit (X25519 + ML-KEM-768) anahtar çifti üretir.
#[wasm_bindgen]
pub fn keygen() -> Result<KeyPair, JsError> {
    let secret = SecretKey::generate().map_err(js_error)?;
    Ok(KeyPair {
        secret: secret.to_encoded().to_string(),
        public: secret.public_key().to_string(),
    })
}

/// Veriyi parola ile şifreler.
#[wasm_bindgen]
pub fn encrypt_password(
    data: &[u8],
    password: &str,
    cipher_name: &str,
    cost_name: &str,
) -> Result<Vec<u8>, JsError> {
    let options = Options {
        cipher: cipher(cipher_name)?,
        password: cost(cost_name)?,
    };
    mahfuz::encrypt_to_vec(Lock::Password(password.as_bytes()), data, &options).map_err(js_error)
}

/// Parola ile şifrelenmiş veriyi çözer.
#[wasm_bindgen]
pub fn decrypt_password(data: &[u8], password: &str) -> Result<Vec<u8>, JsError> {
    mahfuz::decrypt_to_vec(Unlock::Password(password.as_bytes()), data).map_err(js_error)
}

/// Veriyi alıcının açık anahtarına şifreler.
#[wasm_bindgen]
pub fn encrypt_for(data: &[u8], public_key: &str, cipher_name: &str) -> Result<Vec<u8>, JsError> {
    let public: PublicKey = public_key.parse().map_err(js_error)?;
    let options = Options {
        cipher: cipher(cipher_name)?,
        ..Default::default()
    };
    mahfuz::encrypt_to_vec(Lock::Recipient(&public), data, &options).map_err(js_error)
}

/// Açık anahtara şifrelenmiş veriyi gizli anahtarla çözer.
#[wasm_bindgen]
pub fn decrypt_key(data: &[u8], secret_key: &str) -> Result<Vec<u8>, JsError> {
    let secret: SecretKey = secret_key.parse().map_err(js_error)?;
    mahfuz::decrypt_to_vec(Unlock::SecretKey(&secret), data).map_err(js_error)
}

/// Kütüphane sürümü.
#[wasm_bindgen]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}
