//! Hibrit (klasik + kuantum sonrası) anahtar çiftleri.
//!
//! Her anahtar çifti bir X25519 ve bir ML-KEM-768 (FIPS 203) anahtarından
//! oluşur. Paylaşılan sır ikisinin birleşimidir; bir saldırganın veriyi
//! çözebilmesi için **her ikisini de** kırması gerekir. Böylece ML-KEM'de
//! ileride bir zayıflık bulunsa bile X25519 güvenliği, kuantum bilgisayar
//! X25519'u kırsa bile ML-KEM güvenliği korunur.

use std::fmt;
use std::str::FromStr;

use base64ct::{Base64, Encoding};
use ml_kem::kem::{Decapsulate, Encapsulate, KeyExport};
use ml_kem::{DecapsulationKey768, EncapsulationKey768};
use x25519_dalek::StaticSecret;
use zeroize::Zeroizing;

use crate::error::{Error, Result, random_bytes};
use crate::format::{MLKEM_CT_LEN, X25519_LEN};

const MLKEM_PK_LEN: usize = 1184;
const MLKEM_SEED_LEN: usize = 64;
/// Kodlanmış açık anahtarın bayt uzunluğu.
pub const PUBLIC_KEY_LEN: usize = X25519_LEN + MLKEM_PK_LEN;
/// Kodlanmış gizli anahtarın bayt uzunluğu.
pub const SECRET_KEY_LEN: usize = X25519_LEN + MLKEM_SEED_LEN;

const PUBLIC_PREFIX: &str = "mahfuz-pub-v1:";
const SECRET_PREFIX: &str = "mahfuz-sec-v1:";

/// İki paylaşılan sırrın birleşimi: ML-KEM (32) || X25519 (32).
pub(crate) type SharedSecrets = Zeroizing<[u8; 64]>;

/// Alıcının açık anahtarı. Serbestçe paylaşılabilir.
#[derive(Clone)]
pub struct PublicKey {
    x25519: [u8; X25519_LEN],
    kem: Box<EncapsulationKey768>,
    bytes: Box<[u8; PUBLIC_KEY_LEN]>,
}

impl PublicKey {
    /// Ham baytlardan açık anahtar çözümler ve doğrular.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let bytes: [u8; PUBLIC_KEY_LEN] = bytes
            .try_into()
            .map_err(|_| Error::InvalidKey("açık anahtar uzunluğu yanlış"))?;
        let mut x25519 = [0u8; X25519_LEN];
        x25519.copy_from_slice(&bytes[..X25519_LEN]);
        let kem_bytes = bytes[X25519_LEN..]
            .try_into()
            .map_err(|_| Error::InvalidKey("açık anahtar uzunluğu yanlış"))?;
        let kem = EncapsulationKey768::new(&kem_bytes)
            .map_err(|_| Error::InvalidKey("ML-KEM açık anahtarı geçersiz"))?;
        Ok(Self {
            x25519,
            kem: Box::new(kem),
            bytes: Box::new(bytes),
        })
    }

    /// Açık anahtarın ham baytları.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..]
    }

    /// Bu anahtara yeni bir paylaşılan sır kapsüller.
    pub(crate) fn encapsulate(
        &self,
    ) -> Result<([u8; X25519_LEN], Box<[u8; MLKEM_CT_LEN]>, SharedSecrets)> {
        let ephemeral = StaticSecret::from(random_bytes::<32>()?);
        let ephemeral_public = x25519_dalek::PublicKey::from(&ephemeral);
        let dh = ephemeral.diffie_hellman(&x25519_dalek::PublicKey::from(self.x25519));
        if !dh.was_contributory() {
            return Err(Error::InvalidKey("X25519 açık anahtarı düşük mertebeli"));
        }

        let (kem_ct, kem_ss) = self.kem.encapsulate();
        let mut kem_ct_bytes = Box::new([0u8; MLKEM_CT_LEN]);
        kem_ct_bytes.copy_from_slice(kem_ct.as_slice());

        let mut secrets: SharedSecrets = Zeroizing::new([0u8; 64]);
        secrets[..32].copy_from_slice(kem_ss.as_slice());
        secrets[32..].copy_from_slice(dh.as_bytes());
        Ok((ephemeral_public.to_bytes(), kem_ct_bytes, secrets))
    }
}

impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}
impl Eq for PublicKey {}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{PUBLIC_PREFIX}{}",
            Base64::encode_string(&self.bytes[..])
        )
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = self.to_string();
        write!(f, "PublicKey({}…)", &text[..PUBLIC_PREFIX.len() + 16])
    }
}

impl FromStr for PublicKey {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let body = s
            .trim()
            .strip_prefix(PUBLIC_PREFIX)
            .ok_or(Error::InvalidKey(
                "açık anahtar 'mahfuz-pub-v1:' ile başlamalı",
            ))?;
        let bytes =
            Base64::decode_vec(body).map_err(|_| Error::InvalidKey("base64 çözümlenemedi"))?;
        Self::from_bytes(&bytes)
    }
}

/// Gizli anahtar. Asla paylaşılmamalı; bellekten silinirken sıfırlanır.
pub struct SecretKey {
    x25519: StaticSecret,
    kem_seed: Zeroizing<[u8; MLKEM_SEED_LEN]>,
    kem: Box<DecapsulationKey768>,
    public: PublicKey,
}

impl SecretKey {
    /// İşletim sisteminin güvenli rastgele sayı üretecinden yeni bir anahtar
    /// çifti üretir.
    pub fn generate() -> Result<Self> {
        let bytes = Zeroizing::new(random_bytes::<SECRET_KEY_LEN>()?);
        Self::from_bytes(&bytes[..])
    }

    /// Ham baytlardan gizli anahtar yükler.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != SECRET_KEY_LEN {
            return Err(Error::InvalidKey("gizli anahtar uzunluğu yanlış"));
        }
        let mut x = Zeroizing::new([0u8; X25519_LEN]);
        x.copy_from_slice(&bytes[..X25519_LEN]);
        let mut kem_seed = Zeroizing::new([0u8; MLKEM_SEED_LEN]);
        kem_seed.copy_from_slice(&bytes[X25519_LEN..]);

        let x25519 = StaticSecret::from(*x);
        let kem = DecapsulationKey768::from_seed((*kem_seed).into());

        let mut public = [0u8; PUBLIC_KEY_LEN];
        public[..X25519_LEN].copy_from_slice(x25519_dalek::PublicKey::from(&x25519).as_bytes());
        public[X25519_LEN..].copy_from_slice(kem.encapsulation_key().to_bytes().as_slice());
        let public = PublicKey::from_bytes(&public)?;

        Ok(Self {
            x25519,
            kem_seed,
            kem: Box::new(kem),
            public,
        })
    }

    /// Bu gizli anahtara karşılık gelen açık anahtar.
    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    /// Gizli anahtarın ham baytları (sıfırlanan bir kapta).
    pub fn to_bytes(&self) -> Zeroizing<[u8; SECRET_KEY_LEN]> {
        let mut out = Zeroizing::new([0u8; SECRET_KEY_LEN]);
        out[..X25519_LEN].copy_from_slice(self.x25519.as_bytes());
        out[X25519_LEN..].copy_from_slice(&self.kem_seed[..]);
        out
    }

    /// Gizli anahtarın metin kodlaması (`mahfuz-sec-v1:...`).
    pub fn to_encoded(&self) -> Zeroizing<String> {
        let bytes = self.to_bytes();
        let mut text = Zeroizing::new(String::from(SECRET_PREFIX));
        text.push_str(&Zeroizing::new(Base64::encode_string(&bytes[..])));
        text
    }

    /// Başlıktaki kapsülden paylaşılan sırları geri elde eder.
    pub(crate) fn decapsulate(
        &self,
        ephemeral: &[u8; X25519_LEN],
        kem_ct: &[u8; MLKEM_CT_LEN],
    ) -> Result<SharedSecrets> {
        let dh = self
            .x25519
            .diffie_hellman(&x25519_dalek::PublicKey::from(*ephemeral));
        if !dh.was_contributory() {
            return Err(Error::DecryptionFailed);
        }
        // ML-KEM örtük reddetme kullanır: bozuk bir kapsül hata yerine
        // rastgele görünen bir sır üretir ve AEAD doğrulaması başarısız olur.
        let kem_ss = self.kem.decapsulate(&(*kem_ct).into());

        let mut secrets: SharedSecrets = Zeroizing::new([0u8; 64]);
        secrets[..32].copy_from_slice(kem_ss.as_slice());
        secrets[32..].copy_from_slice(dh.as_bytes());
        Ok(secrets)
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey(<gizli>)")
    }
}

impl FromStr for SecretKey {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let body = s
            .trim()
            .strip_prefix(SECRET_PREFIX)
            .ok_or(Error::InvalidKey(
                "gizli anahtar 'mahfuz-sec-v1:' ile başlamalı",
            ))?;
        let bytes = Zeroizing::new(
            Base64::decode_vec(body).map_err(|_| Error::InvalidKey("base64 çözümlenemedi"))?,
        );
        Self::from_bytes(&bytes)
    }
}
