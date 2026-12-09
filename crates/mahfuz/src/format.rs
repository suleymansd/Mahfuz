//! Mahfuz v1 dosya başlığı.
//!
//! ```text
//! sihir       4   "MHFZ"
//! sürüm       1   0x01
//! mod         1   0x01 parola | 0x02 hibrit alıcı anahtarı
//! şifre       1   0x01 XChaCha20-Poly1305 | 0x02 AES-256-GCM
//! ayrılmış    1   0x00
//! dosya tuzu  32  rastgele
//! -- mod 0x01 --
//! m_cost      4   Argon2id bellek (KiB, big-endian)
//! t_cost      4   Argon2id tur sayısı
//! p_cost      4   Argon2id paralellik
//! tuz         16  Argon2id tuzu
//! -- mod 0x02 --
//! x25519      32  gönderenin tek kullanımlık X25519 açık anahtarı
//! ml-kem      1088 ML-KEM-768 şifreli metni
//! ```
//!
//! Başlığın ardından 64 KiB'lik AEAD parçaları gelir (bkz. `stream`).

use std::io::Read;

use crate::error::{Error, Result};
use crate::{Cipher, PasswordParams};

pub(crate) const MAGIC: &[u8; 4] = b"MHFZ";
pub(crate) const VERSION: u8 = 1;
pub(crate) const FILE_SALT_LEN: usize = 32;
pub(crate) const ARGON_SALT_LEN: usize = 16;
pub(crate) const X25519_LEN: usize = 32;
pub(crate) const MLKEM_CT_LEN: usize = 1088;

const MODE_PASSWORD: u8 = 1;
const MODE_HYBRID: u8 = 2;

pub(crate) enum Mode {
    Password {
        params: PasswordParams,
        salt: [u8; ARGON_SALT_LEN],
    },
    Hybrid {
        ephemeral: [u8; X25519_LEN],
        kem_ct: Box<[u8; MLKEM_CT_LEN]>,
    },
}

pub(crate) struct Header {
    pub cipher: Cipher,
    pub file_salt: [u8; FILE_SALT_LEN],
    pub mode: Mode,
}

impl Header {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + FILE_SALT_LEN + X25519_LEN + MLKEM_CT_LEN);
        out.extend_from_slice(MAGIC);
        out.push(VERSION);
        out.push(match self.mode {
            Mode::Password { .. } => MODE_PASSWORD,
            Mode::Hybrid { .. } => MODE_HYBRID,
        });
        out.push(self.cipher.id());
        out.push(0);
        out.extend_from_slice(&self.file_salt);
        match &self.mode {
            Mode::Password { params, salt } => {
                out.extend_from_slice(&params.memory_kib.to_be_bytes());
                out.extend_from_slice(&params.iterations.to_be_bytes());
                out.extend_from_slice(&params.parallelism.to_be_bytes());
                out.extend_from_slice(salt);
            }
            Mode::Hybrid { ephemeral, kem_ct } => {
                out.extend_from_slice(ephemeral);
                out.extend_from_slice(&kem_ct[..]);
            }
        }
        out
    }

    /// Başlığı okur; çözümlenen başlıkla birlikte ham baytlarını da döndürür
    /// (ham baytlar anahtar türetmeye bağlanır).
    pub(crate) fn read_from<R: Read>(reader: &mut R) -> Result<(Self, Vec<u8>)> {
        let mut raw = Vec::with_capacity(8 + FILE_SALT_LEN + X25519_LEN + MLKEM_CT_LEN);

        let fixed: [u8; 8] = read_array(reader, &mut raw)?;
        if &fixed[..4] != MAGIC {
            return Err(Error::InvalidFormat(
                "Mahfuz dosyası değil (sihir baytları yok)",
            ));
        }
        if fixed[4] != VERSION {
            return Err(Error::UnsupportedVersion(fixed[4]));
        }
        let cipher =
            Cipher::from_id(fixed[6]).ok_or(Error::InvalidFormat("bilinmeyen şifre kimliği"))?;
        if fixed[7] != 0 {
            return Err(Error::InvalidFormat("ayrılmış bayt sıfır değil"));
        }
        let file_salt: [u8; FILE_SALT_LEN] = read_array(reader, &mut raw)?;

        let mode = match fixed[5] {
            MODE_PASSWORD => {
                let p: [u8; 12] = read_array(reader, &mut raw)?;
                let word = |i: usize| u32::from_be_bytes([p[i], p[i + 1], p[i + 2], p[i + 3]]);
                let params = PasswordParams {
                    memory_kib: word(0),
                    iterations: word(4),
                    parallelism: word(8),
                };
                let salt = read_array(reader, &mut raw)?;
                Mode::Password { params, salt }
            }
            MODE_HYBRID => {
                let ephemeral = read_array(reader, &mut raw)?;
                let kem_ct: [u8; MLKEM_CT_LEN] = read_array(reader, &mut raw)?;
                Mode::Hybrid {
                    ephemeral,
                    kem_ct: Box::new(kem_ct),
                }
            }
            _ => return Err(Error::InvalidFormat("bilinmeyen mod")),
        };

        Ok((
            Header {
                cipher,
                file_salt,
                mode,
            },
            raw,
        ))
    }
}

fn read_array<R: Read, const N: usize>(reader: &mut R, raw: &mut Vec<u8>) -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    reader.read_exact(&mut buf).map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            Error::InvalidFormat("başlık eksik (dosya kesilmiş)")
        } else {
            Error::Io(e)
        }
    })?;
    raw.extend_from_slice(&buf);
    Ok(buf)
}
