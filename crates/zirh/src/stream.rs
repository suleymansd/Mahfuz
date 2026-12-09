//! Parçalı (STREAM) AEAD şifreleme.
//!
//! Veri 64 KiB'lik parçalara bölünür; her parça ayrı ayrı kimlik doğrulamalı
//! şifrelenir. Nonce = sıfırlar || parça sayacı (u32, big-endian) || son-parça
//! bayrağı. Anahtar her dosya için benzersiz olduğundan (rastgele dosya tuzu)
//! nonce tekrar edemez. Sayaç parçaların yer değiştirmesini/tekrarını,
//! bayrak ise dosyanın sondan kesilmesini yakalar.
//!
//! Bu yapı Hoang–Reyhanitabar–Rogaway–Vizár "STREAM" yapısıdır (age ve Tink
//! ile aynı yaklaşım).

use std::io::{Read, Write};

use aes_gcm::Aes256Gcm;
use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use zeroize::Zeroizing;

use crate::Cipher;
use crate::error::{Error, Result};

/// Bir parçadaki düz metin bayt sayısı.
pub(crate) const CHUNK: usize = 64 * 1024;
/// AEAD doğrulama etiketi uzunluğu.
pub(crate) const TAG: usize = 16;

pub(crate) enum ChunkCipher {
    XChaCha(Box<XChaCha20Poly1305>),
    Aes(Box<Aes256Gcm>),
}

impl ChunkCipher {
    pub(crate) fn new(cipher: Cipher, key: &[u8; 32]) -> Self {
        match cipher {
            Cipher::XChaCha20Poly1305 => {
                Self::XChaCha(Box::new(XChaCha20Poly1305::new(&(*key).into())))
            }
            Cipher::Aes256Gcm => Self::Aes(Box::new(Aes256Gcm::new(&(*key).into()))),
        }
    }

    fn nonce<const N: usize>(counter: u32, last: bool) -> [u8; N] {
        let mut nonce = [0u8; N];
        nonce[N - 5..N - 1].copy_from_slice(&counter.to_be_bytes());
        nonce[N - 1] = last as u8;
        nonce
    }

    fn seal(&self, counter: u32, last: bool, buf: &mut Vec<u8>) -> Result<()> {
        match self {
            Self::XChaCha(c) => {
                c.encrypt_in_place(&Self::nonce::<24>(counter, last).into(), b"", buf)
            }
            Self::Aes(c) => c.encrypt_in_place(&Self::nonce::<12>(counter, last).into(), b"", buf),
        }
        // Yalnızca arabellek büyütülemezse oluşur; Vec için oluşmaz.
        .map_err(|_| Error::TooLarge)
    }

    fn open(&self, counter: u32, last: bool, buf: &mut Vec<u8>) -> Result<()> {
        match self {
            Self::XChaCha(c) => {
                c.decrypt_in_place(&Self::nonce::<24>(counter, last).into(), b"", buf)
            }
            Self::Aes(c) => c.decrypt_in_place(&Self::nonce::<12>(counter, last).into(), b"", buf),
        }
        .map_err(|_| Error::DecryptionFailed)
    }
}

/// `buf`'u boşaltır ve okuyucudan en fazla `max` bayt doldurur.
fn fill<R: Read>(reader: &mut R, buf: &mut Vec<u8>, max: usize) -> Result<()> {
    buf.clear();
    reader.by_ref().take(max as u64).read_to_end(buf)?;
    Ok(())
}

pub(crate) fn encrypt<R: Read, W: Write>(
    aead: &ChunkCipher,
    reader: &mut R,
    writer: &mut W,
) -> Result<()> {
    // Düz metin tutan arabellekler bırakılırken sıfırlanır.
    let mut current = Zeroizing::new(Vec::with_capacity(CHUNK + TAG));
    let mut next = Zeroizing::new(Vec::with_capacity(CHUNK + TAG));
    let mut counter: u32 = 0;

    fill(reader, &mut current, CHUNK)?;
    loop {
        fill(reader, &mut next, CHUNK)?;
        let last = next.is_empty();
        aead.seal(counter, last, &mut current)?;
        writer.write_all(&current)?;
        if last {
            return Ok(());
        }
        counter = counter.checked_add(1).ok_or(Error::TooLarge)?;
        std::mem::swap(&mut current, &mut next);
    }
}

pub(crate) fn decrypt<R: Read, W: Write>(
    aead: &ChunkCipher,
    reader: &mut R,
    writer: &mut W,
) -> Result<()> {
    let mut current = Zeroizing::new(Vec::with_capacity(CHUNK + TAG));
    let mut next = Zeroizing::new(Vec::with_capacity(CHUNK + TAG));
    let mut counter: u32 = 0;

    fill(reader, &mut current, CHUNK + TAG)?;
    loop {
        fill(reader, &mut next, CHUNK + TAG)?;
        let last = next.is_empty();
        // Boş bir parça yalnızca boş dosyanın tek parçası olabilir; bu kural
        // aynı düz metnin tek bir geçerli kodlaması olmasını sağlar.
        if current.len() < TAG || (current.len() == TAG && counter != 0) {
            return Err(Error::DecryptionFailed);
        }
        aead.open(counter, last, &mut current)?;
        writer.write_all(&current)?;
        if last {
            return Ok(());
        }
        counter = counter.checked_add(1).ok_or(Error::DecryptionFailed)?;
        std::mem::swap(&mut current, &mut next);
    }
}
