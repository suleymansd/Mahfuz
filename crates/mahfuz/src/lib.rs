//! # Mahfuz
//!
//! Denetlenmiş, standart kriptografik ilkeller üzerine kurulu; yanlış
//! kullanılması zor bir şifreleme kütüphanesi.
//!
//! | Katman | Algoritma |
//! |---|---|
//! | Veri şifreleme (AEAD) | XChaCha20-Poly1305 (varsayılan) veya AES-256-GCM |
//! | Anahtar değişimi | X25519 + ML-KEM-768 (FIPS 203) hibrit |
//! | Paroladan anahtar | Argon2id (RFC 9106) |
//! | Anahtar türetme | HKDF-SHA-256 (RFC 5869) |
//!
//! Kütüphane kendi şifre algoritmasını **icat etmez**; yukarıdaki ilkelleri
//! güvenli biçimde birleştirir. Nonce, tuz ve anahtar yönetimi tamamen
//! içeride yapılır; çağıranın yanlış yapabileceği bir ayar bırakılmaz.
//!
//! ## Parola ile
//!
//! ```
//! # fn main() -> mahfuz::Result<()> {
//! let sifreli = mahfuz::encrypt_with_password(b"gizli mesaj", b"dogru at pil zimba")?;
//! let acik = mahfuz::decrypt_with_password(&sifreli, b"dogru at pil zimba")?;
//! assert_eq!(acik, b"gizli mesaj");
//! # Ok(()) }
//! ```
//!
//! ## Açık anahtar ile (kuantum sonrası hibrit)
//!
//! ```
//! # fn main() -> mahfuz::Result<()> {
//! let gizli_anahtar = mahfuz::SecretKey::generate()?;
//! let acik_anahtar = gizli_anahtar.public_key();
//!
//! let sifreli = mahfuz::encrypt_for(b"gizli mesaj", acik_anahtar)?;
//! let acik = mahfuz::decrypt_with_key(&sifreli, &gizli_anahtar)?;
//! assert_eq!(acik, b"gizli mesaj");
//! # Ok(()) }
//! ```
//!
//! ## Güvenlik sınırları
//!
//! - Açık anahtarla şifreleme **anonimdir**: alıcı, gönderenin kim olduğunu
//!   doğrulayamaz. Gönderen doğrulaması için ayrıca imza gerekir.
//! - Akış çözmede her parça yazılmadan önce doğrulanır, ancak dosyanın sondan
//!   kesildiği ancak en sonda anlaşılır. [`decrypt_stream`] hata döndürürse
//!   o ana kadar yazılan çıktı atılmalıdır.
//! - Şifreli veri, düz metnin uzunluğunu gizlemez.
//! - Parola modunun gücü parolanın gücüyle sınırlıdır.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod error;
mod format;
mod keys;
mod stream;

use std::io::{Read, Write};

use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub use error::{Error, Result};
pub use keys::{PUBLIC_KEY_LEN, PublicKey, SECRET_KEY_LEN, SecretKey};

use error::random_bytes;
use format::{Header, Mode};
use stream::ChunkCipher;

/// Veri şifrelemede kullanılacak AEAD algoritması.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum Cipher {
    /// XChaCha20-Poly1305. Her işlemcide sabit zamanlı ve hızlıdır.
    #[default]
    XChaCha20Poly1305,
    /// AES-256-GCM. AES donanım hızlandırması olan işlemcilerde en hızlısıdır;
    /// FIPS uyumluluğu gereken yerlerde tercih edilir.
    Aes256Gcm,
}

impl Cipher {
    pub(crate) fn id(self) -> u8 {
        match self {
            Cipher::XChaCha20Poly1305 => 1,
            Cipher::Aes256Gcm => 2,
        }
    }

    pub(crate) fn from_id(id: u8) -> Option<Self> {
        match id {
            1 => Some(Cipher::XChaCha20Poly1305),
            2 => Some(Cipher::Aes256Gcm),
            _ => None,
        }
    }
}

/// Argon2id maliyet parametreleri.
///
/// Değerler dosya başlığına yazılır; çözerken ayrıca belirtmek gerekmez.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PasswordParams {
    /// Bellek maliyeti (KiB).
    pub memory_kib: u32,
    /// Tur sayısı.
    pub iterations: u32,
    /// Paralellik (şerit sayısı).
    pub parallelism: u32,
}

impl PasswordParams {
    /// Varsayılan: RFC 9106'nın ikinci önerilen ayarı (64 MiB, 3 tur, 4 şerit).
    pub const RECOMMENDED: Self = Self {
        memory_kib: 64 * 1024,
        iterations: 3,
        parallelism: 4,
    };

    /// Hassas ve uzun ömürlü veriler için: 1 GiB, 4 tur, 4 şerit.
    pub const SENSITIVE: Self = Self {
        memory_kib: 1024 * 1024,
        iterations: 4,
        parallelism: 4,
    };

    /// İzin verilen en düşük ayar: OWASP alt sınırı (19 MiB, 2 tur, 1 şerit).
    /// Yalnızca kısıtlı cihazlar ve testler için.
    pub const INTERACTIVE_MIN: Self = Self {
        memory_kib: 19 * 1024,
        iterations: 2,
        parallelism: 1,
    };

    // Çözerken başlıktan gelen değerler saldırgan denetimindedir; üst sınırlar
    // "1 TB bellek iste" türü hizmet engelleme girişimlerini keser.
    const MAX_MEMORY_KIB: u32 = 4 * 1024 * 1024;
    const MAX_ITERATIONS: u32 = 64;
    const MAX_PARALLELISM: u32 = 64;

    fn check_upper(&self) -> Result<()> {
        if self.memory_kib > Self::MAX_MEMORY_KIB
            || self.iterations > Self::MAX_ITERATIONS
            || self.parallelism > Self::MAX_PARALLELISM
        {
            return Err(Error::InvalidParams(
                "Argon2 maliyeti üst sınırı aşıyor (4 GiB / 64 tur / 64 şerit)",
            ));
        }
        Ok(())
    }

    fn check_for_encryption(&self) -> Result<()> {
        self.check_upper()?;
        let min = Self::INTERACTIVE_MIN;
        if self.memory_kib < min.memory_kib
            || self.iterations < min.iterations
            || self.parallelism < min.parallelism
        {
            return Err(Error::InvalidParams(
                "Argon2 maliyeti güvenli alt sınırın altında (19 MiB / 2 tur / 1 şerit)",
            ));
        }
        Ok(())
    }

    fn derive(&self, password: &[u8], salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        let params = Params::new(self.memory_kib, self.iterations, self.parallelism, Some(32))
            .map_err(|_| Error::InvalidParams("Argon2 parametreleri tutarsız"))?;
        let mut out = Zeroizing::new([0u8; 32]);
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(password, salt, &mut out[..])
            .map_err(|_| {
                Error::InvalidParams("Argon2 çalıştırılamadı (bellek yetersiz olabilir)")
            })?;
        Ok(out)
    }
}

impl Default for PasswordParams {
    fn default() -> Self {
        Self::RECOMMENDED
    }
}

/// Şifreleme seçenekleri. Varsayılanlar güvenlidir; çoğu kullanımda
/// `Options::default()` yeterlidir.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// Veri şifreleme algoritması.
    pub cipher: Cipher,
    /// Parola modunda kullanılacak Argon2id maliyeti.
    pub password: PasswordParams,
}

/// Verinin neyle kilitleneceği.
#[derive(Clone, Copy, Debug)]
pub enum Lock<'a> {
    /// Parola (Argon2id ile anahtara dönüştürülür).
    Password(&'a [u8]),
    /// Alıcının hibrit açık anahtarı.
    Recipient(&'a PublicKey),
}

/// Verinin neyle açılacağı.
#[derive(Clone, Copy, Debug)]
pub enum Unlock<'a> {
    /// Parola.
    Password(&'a [u8]),
    /// Alıcının gizli anahtarı.
    SecretKey(&'a SecretKey),
}

/// Paylaşılan sırdan parça şifreleme anahtarını türetir.
///
/// Başlığın tamamı (ve hibrit modda alıcının açık anahtarı) türetmeye
/// bağlanır: başlıktaki tek bir bit değişse farklı bir anahtar çıkar ve ilk
/// parçanın doğrulaması başarısız olur.
fn payload_key(
    secret: &[u8],
    header: &Header,
    raw_header: &[u8],
    recipient: Option<&PublicKey>,
) -> Zeroizing<[u8; 32]> {
    let mut transcript = Sha256::new();
    transcript.update(b"mahfuz/v1/transcript");
    transcript.update(raw_header);
    if let Some(public) = recipient {
        transcript.update(public.as_bytes());
    }
    let transcript = transcript.finalize();

    let mut info = Vec::with_capacity(64);
    info.extend_from_slice(b"mahfuz/v1/payload-key");
    info.extend_from_slice(&transcript);

    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(&header.file_salt), secret)
        .expand(&info, &mut key[..])
        .expect("32 bayt geçerli bir HKDF-SHA-256 çıktı uzunluğudur");
    key
}

/// `reader`'daki veriyi şifreleyip `writer`'a yazar. Bellek kullanımı sabittir;
/// dosya boyutundan bağımsızdır.
pub fn encrypt_stream<R: Read, W: Write>(
    lock: Lock<'_>,
    mut reader: R,
    mut writer: W,
    options: &Options,
) -> Result<()> {
    let file_salt = random_bytes()?;
    let (header, secret, recipient): (Header, Zeroizing<Vec<u8>>, Option<&PublicKey>) = match lock {
        Lock::Password(password) => {
            options.password.check_for_encryption()?;
            let salt = random_bytes()?;
            let secret = options.password.derive(password, &salt)?;
            let mode = Mode::Password {
                params: options.password,
                salt,
            };
            (
                Header {
                    cipher: options.cipher,
                    file_salt,
                    mode,
                },
                Zeroizing::new(secret.to_vec()),
                None,
            )
        }
        Lock::Recipient(public) => {
            let (ephemeral, kem_ct, secrets) = public.encapsulate()?;
            let mode = Mode::Hybrid { ephemeral, kem_ct };
            (
                Header {
                    cipher: options.cipher,
                    file_salt,
                    mode,
                },
                Zeroizing::new(secrets.to_vec()),
                Some(public),
            )
        }
    };

    let raw_header = header.encode();
    let key = payload_key(&secret, &header, &raw_header, recipient);
    writer.write_all(&raw_header)?;
    stream::encrypt(
        &ChunkCipher::new(header.cipher, &key),
        &mut reader,
        &mut writer,
    )?;
    writer.flush()?;
    Ok(())
}

/// `reader`'daki şifreli veriyi çözüp `writer`'a yazar.
///
/// **Önemli:** hata dönerse `writer`'a o ana kadar yazılan veri eksiktir ve
/// atılmalıdır.
pub fn decrypt_stream<R: Read, W: Write>(
    unlock: Unlock<'_>,
    mut reader: R,
    mut writer: W,
) -> Result<()> {
    let (header, raw_header) = Header::read_from(&mut reader)?;

    let (secret, recipient): (Zeroizing<Vec<u8>>, Option<&PublicKey>) = match (&header.mode, unlock)
    {
        (Mode::Password { params, salt }, Unlock::Password(password)) => {
            params.check_upper()?;
            let secret = params
                .derive(password, salt)
                .map_err(|_| Error::InvalidFormat("Argon2 parametreleri geçersiz"))?;
            (Zeroizing::new(secret.to_vec()), None)
        }
        (Mode::Hybrid { ephemeral, kem_ct }, Unlock::SecretKey(secret_key)) => {
            let secrets = secret_key.decapsulate(ephemeral, kem_ct)?;
            (
                Zeroizing::new(secrets.to_vec()),
                Some(secret_key.public_key()),
            )
        }
        (Mode::Password { .. }, Unlock::SecretKey(_)) => {
            return Err(Error::WrongUnlockMethod { expected: "parola" });
        }
        (Mode::Hybrid { .. }, Unlock::Password(_)) => {
            return Err(Error::WrongUnlockMethod {
                expected: "açık anahtar",
            });
        }
    };

    let key = payload_key(&secret, &header, &raw_header, recipient);
    stream::decrypt(
        &ChunkCipher::new(header.cipher, &key),
        &mut reader,
        &mut writer,
    )?;
    writer.flush()?;
    Ok(())
}

/// Bellekteki veriyi şifreler ve şifreli baytları döndürür.
pub fn encrypt_to_vec(lock: Lock<'_>, plaintext: &[u8], options: &Options) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(plaintext.len() + 2048);
    encrypt_stream(lock, plaintext, &mut out, options)?;
    Ok(out)
}

/// Bellekteki şifreli veriyi çözer. Yalnızca tamamı doğrulanmış veri döner.
pub fn decrypt_to_vec(unlock: Unlock<'_>, ciphertext: &[u8]) -> Result<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(ciphertext.len()));
    decrypt_stream(unlock, ciphertext, &mut *out)?;
    Ok(std::mem::take(&mut *out))
}

/// Veriyi parola ile, varsayılan ayarlarla şifreler.
pub fn encrypt_with_password(plaintext: &[u8], password: &[u8]) -> Result<Vec<u8>> {
    encrypt_to_vec(Lock::Password(password), plaintext, &Options::default())
}

/// Parola ile şifrelenmiş veriyi çözer.
pub fn decrypt_with_password(ciphertext: &[u8], password: &[u8]) -> Result<Vec<u8>> {
    decrypt_to_vec(Unlock::Password(password), ciphertext)
}

/// Veriyi alıcının açık anahtarına, varsayılan ayarlarla şifreler.
pub fn encrypt_for(plaintext: &[u8], recipient: &PublicKey) -> Result<Vec<u8>> {
    encrypt_to_vec(Lock::Recipient(recipient), plaintext, &Options::default())
}

/// Açık anahtara şifrelenmiş veriyi gizli anahtarla çözer.
pub fn decrypt_with_key(ciphertext: &[u8], secret_key: &SecretKey) -> Result<Vec<u8>> {
    decrypt_to_vec(Unlock::SecretKey(secret_key), ciphertext)
}
