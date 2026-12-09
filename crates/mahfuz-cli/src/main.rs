//! `mahfuz` komut satırı aracı: anahtar üretme, dosya şifreleme ve çözme.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use mahfuz::{Cipher, Lock, Options, PasswordParams, PublicKey, SecretKey, Unlock};
use zeroize::Zeroizing;

const EXTENSION: &str = "mahfuz";
/// Etkileşimsiz kullanım (betikler, testler) için parola ortam değişkeni.
const PASSWORD_ENV: &str = "MAHFUZ_PASSWORD";

#[derive(Parser)]
#[command(
    name = "mahfuz",
    version,
    about = "Mahfuz: kuantum sonrası hibrit dosya şifreleme",
    long_about = "Mahfuz: dosyaları parola ya da açık anahtar ile şifreler.\n\
                  XChaCha20-Poly1305 / AES-256-GCM, X25519 + ML-KEM-768, Argon2id."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Yeni bir anahtar çifti üretir: <AD>.key (gizli) ve <AD>.pub (açık)
    Keygen {
        /// Anahtar dosyalarının adı (uzantısız)
        #[arg(short, long, value_name = "AD", default_value = "mahfuz")]
        out: PathBuf,
    },
    /// Bir dosyayı şifreler
    Encrypt {
        /// Şifrelenecek dosya
        input: PathBuf,
        /// Alıcının açık anahtar dosyası (.pub); verilmezse parola sorulur
        #[arg(short = 'r', long, value_name = "DOSYA")]
        recipient: Option<PathBuf>,
        /// Çıktı dosyası (varsayılan: <girdi>.mahfuz)
        #[arg(short, long, value_name = "DOSYA")]
        out: Option<PathBuf>,
        /// Veri şifreleme algoritması
        #[arg(long, value_enum, default_value_t = CipherArg::Xchacha)]
        cipher: CipherArg,
        /// Parola modunda Argon2id maliyeti
        #[arg(long, value_enum, default_value_t = CostArg::Recommended)]
        cost: CostArg,
        /// Var olan çıktı dosyasının üzerine yaz
        #[arg(short, long)]
        force: bool,
    },
    /// Şifreli bir dosyayı çözer
    Decrypt {
        /// Çözülecek .mahfuz dosyası
        input: PathBuf,
        /// Gizli anahtar dosyası (.key); verilmezse parola sorulur
        #[arg(short, long, value_name = "DOSYA")]
        key: Option<PathBuf>,
        /// Çıktı dosyası (varsayılan: girdi adından .mahfuz çıkarılır)
        #[arg(short, long, value_name = "DOSYA")]
        out: Option<PathBuf>,
        /// Var olan çıktı dosyasının üzerine yaz
        #[arg(short, long)]
        force: bool,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum CipherArg {
    /// XChaCha20-Poly1305 (varsayılan)
    Xchacha,
    /// AES-256-GCM
    Aes,
}

#[derive(Clone, Copy, ValueEnum)]
enum CostArg {
    /// 19 MiB, 2 tur: kısıtlı cihazlar için alt sınır
    Min,
    /// 64 MiB, 3 tur (varsayılan)
    Recommended,
    /// 1 GiB, 4 tur: hassas, uzun ömürlü veriler
    Sensitive,
}

type AnyResult<T> = Result<T, Box<dyn std::error::Error>>;

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("hata: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> AnyResult<()> {
    match cli.command {
        Command::Keygen { out } => keygen(&out),
        Command::Encrypt {
            input,
            recipient,
            out,
            cipher,
            cost,
            force,
        } => {
            let out = out.unwrap_or_else(|| append_extension(&input));
            let options = Options {
                cipher: match cipher {
                    CipherArg::Xchacha => Cipher::XChaCha20Poly1305,
                    CipherArg::Aes => Cipher::Aes256Gcm,
                },
                password: match cost {
                    CostArg::Min => PasswordParams::INTERACTIVE_MIN,
                    CostArg::Recommended => PasswordParams::RECOMMENDED,
                    CostArg::Sensitive => PasswordParams::SENSITIVE,
                },
            };
            match recipient {
                Some(path) => {
                    let public: PublicKey = fs::read_to_string(&path)
                        .map_err(|e| format!("{}: {e}", path.display()))?
                        .parse()?;
                    transform(&input, &out, force, |r, w| {
                        mahfuz::encrypt_stream(Lock::Recipient(&public), r, w, &options)
                    })
                }
                None => {
                    let password = read_password(true)?;
                    transform(&input, &out, force, |r, w| {
                        mahfuz::encrypt_stream(Lock::Password(password.as_bytes()), r, w, &options)
                    })
                }
            }?;
            eprintln!("şifrelendi: {}", out.display());
            Ok(())
        }
        Command::Decrypt {
            input,
            key,
            out,
            force,
        } => {
            let out = match out {
                Some(out) => out,
                None => strip_extension(&input)
                    .ok_or("girdi '.mahfuz' ile bitmiyor; çıktı dosyasını --out ile belirtin")?,
            };
            match key {
                Some(path) => {
                    let text = Zeroizing::new(
                        fs::read_to_string(&path)
                            .map_err(|e| format!("{}: {e}", path.display()))?,
                    );
                    let secret: SecretKey = text.parse()?;
                    transform(&input, &out, force, |r, w| {
                        mahfuz::decrypt_stream(Unlock::SecretKey(&secret), r, w)
                    })
                }
                None => {
                    let password = read_password(false)?;
                    transform(&input, &out, force, |r, w| {
                        mahfuz::decrypt_stream(Unlock::Password(password.as_bytes()), r, w)
                    })
                }
            }?;
            eprintln!("çözüldü: {}", out.display());
            Ok(())
        }
    }
}

fn keygen(base: &Path) -> AnyResult<()> {
    let secret_path = with_suffix(base, "key");
    let public_path = with_suffix(base, "pub");
    for path in [&secret_path, &public_path] {
        if path.exists() {
            return Err(format!("{} zaten var; üzerine yazılmadı", path.display()).into());
        }
    }

    let secret = SecretKey::generate()?;

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600); // gizli anahtarı yalnızca sahibi okuyabilsin
    }
    let mut file = options.open(&secret_path)?;
    writeln!(file, "{}", *secret.to_encoded())?;
    file.sync_all()?;

    fs::write(&public_path, format!("{}\n", secret.public_key()))?;

    eprintln!(
        "gizli anahtar: {}  (kimseyle paylaşmayın, yedekleyin)",
        secret_path.display()
    );
    eprintln!(
        "açık anahtar:  {}  (size dosya gönderecek kişilere verin)",
        public_path.display()
    );
    Ok(())
}

/// `input`'u okuyup `work` ile dönüştürür ve sonucu `out`'a yazar.
///
/// Çıktı önce geçici bir dosyaya yazılır ve yalnızca işlem tamamen başarılı
/// olursa yerine taşınır. Böylece doğrulaması başarısız olan (değiştirilmiş ya
/// da kesilmiş) bir dosyanın yarım çözülmüş hali asla diskte kalmaz.
fn transform(
    input: &Path,
    out: &Path,
    force: bool,
    work: impl FnOnce(BufReader<File>, &mut BufWriter<File>) -> mahfuz::Result<()>,
) -> AnyResult<()> {
    if out.exists() && !force {
        return Err(format!(
            "{} zaten var; üzerine yazmak için --force kullanın",
            out.display()
        )
        .into());
    }
    let reader =
        BufReader::new(File::open(input).map_err(|e| format!("{}: {e}", input.display()))?);

    let mut temp_name = out.file_name().ok_or("geçersiz çıktı yolu")?.to_os_string();
    temp_name.push(format!(".{}.tmp", std::process::id()));
    let temp = out.with_file_name(temp_name);

    let result = (|| -> AnyResult<()> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut writer = BufWriter::new(options.open(&temp)?);
        work(reader, &mut writer)?;
        let file = writer.into_inner().map_err(|e| e.into_error())?;
        file.sync_all()?;
        fs::rename(&temp, out)?;
        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

fn read_password(confirm: bool) -> AnyResult<Zeroizing<String>> {
    if let Ok(password) = std::env::var(PASSWORD_ENV) {
        return Ok(Zeroizing::new(password));
    }
    let password = Zeroizing::new(rpassword::prompt_password("Parola: ")?);
    if password.is_empty() {
        return Err("parola boş olamaz".into());
    }
    if confirm {
        let again = Zeroizing::new(rpassword::prompt_password("Parola (tekrar): ")?);
        if *password != *again {
            return Err("parolalar eşleşmiyor".into());
        }
    }
    io::stderr().flush().ok();
    Ok(password)
}

fn with_suffix(base: &Path, extension: &str) -> PathBuf {
    let mut name = base.as_os_str().to_os_string();
    name.push(".");
    name.push(extension);
    PathBuf::from(name)
}

fn append_extension(path: &Path) -> PathBuf {
    with_suffix(path, EXTENSION)
}

fn strip_extension(path: &Path) -> Option<PathBuf> {
    (path.extension()? == EXTENSION).then(|| path.with_extension(""))
}
