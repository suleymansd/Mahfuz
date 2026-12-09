use std::io;

/// Kütüphanenin döndürdüğü tüm hatalar.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// Okuma/yazma hatası.
    #[error("G/Ç hatası: {0}")]
    Io(#[from] io::Error),

    /// Veri bir Mahfuz dosyası değil ya da başlığı bozuk.
    #[error("geçersiz biçim: {0}")]
    InvalidFormat(&'static str),

    /// Dosya, bu sürümün tanımadığı bir biçim sürümüyle yazılmış.
    #[error("desteklenmeyen biçim sürümü: {0}")]
    UnsupportedVersion(u8),

    /// Kimlik doğrulama başarısız: parola/anahtar yanlış ya da veri
    /// değiştirilmiş, kesilmiş veya bozulmuş. Bilerek tek bir hata olarak
    /// raporlanır; saldırgana hangisi olduğu söylenmez.
    #[error("şifre çözülemedi: parola/anahtar yanlış ya da veri değiştirilmiş")]
    DecryptionFailed,

    /// Dosya başka bir yöntemle şifrelenmiş (parola yerine anahtar ya da tersi).
    #[error("bu dosya {expected} ile şifrelenmiş")]
    WrongUnlockMethod {
        /// Dosyanın gerektirdiği yöntem.
        expected: &'static str,
    },

    /// Anahtar çözümlenemedi ya da geçersiz.
    #[error("geçersiz anahtar: {0}")]
    InvalidKey(&'static str),

    /// Parametreler izin verilen aralığın dışında.
    #[error("geçersiz parametre: {0}")]
    InvalidParams(&'static str),

    /// Veri, tek dosya sınırını (256 TiB) aşıyor.
    #[error("veri tek bir dosya için fazla büyük")]
    TooLarge,

    /// İşletim sisteminin rastgele sayı üreteci kullanılamadı.
    #[error("işletim sistemi rastgele sayı üreteci kullanılamıyor")]
    Rng,
}

/// Kütüphane sonuç tipi.
pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|_| Error::Rng)?;
    Ok(out)
}
