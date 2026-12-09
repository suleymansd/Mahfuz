# Mahfuz

Denetlenmiş, standart kriptografik ilkeller üzerine kurulu; kuantum sonrası
hibrit, yanlış kullanılması zor bir şifreleme kütüphanesi ve komut satırı aracı.

[![CI](https://github.com/suleymansd/Mahfuz/actions/workflows/ci.yml/badge.svg)](https://github.com/suleymansd/Mahfuz/actions/workflows/ci.yml)
![Lisans: MIT veya Apache-2.0](https://img.shields.io/badge/lisans-MIT%20veya%20Apache--2.0-blue)

**Canlı panel: <https://suleymansd.github.io/Mahfuz/>** (tarayıcıda şifrele,
dosya yapısını incele, bir biti boz ve reddedildiğini gör.)

*English: Mahfuz ("protected" in Ottoman Turkish) is a post-quantum hybrid file
encryption library and CLI written in Rust. It combines X25519 + ML-KEM-768
for key exchange with XChaCha20-Poly1305 or AES-256-GCM for data, and
Argon2id for passwords. It invents no new cipher. Version 0.1, not
independently audited: do not use it for sensitive data yet.*

> **Durum: 0.1, bağımsız güvenlik denetiminden geçmedi.** Gerçek, hassas
> veriler için kullanılmadan önce bağımsız bir kriptografi denetimi gerekir.
> Hiçbir şifreleme "kırılamaz" ya da "%100 güvenli" değildir; Mahfuz'un iddiası,
> bilinen en iyi algoritmaları doğru biçimde birleştirmektir.

## Ne kullanıyor

| Katman | Algoritma | Standart |
|---|---|---|
| Veri şifreleme | XChaCha20-Poly1305 (varsayılan) veya AES-256-GCM | RFC 8439, NIST SP 800-38D |
| Anahtar değişimi | X25519 + ML-KEM-768 hibrit | RFC 7748, FIPS 203 |
| Paroladan anahtar | Argon2id | RFC 9106 |
| Anahtar türetme | HKDF-SHA-256 | RFC 5869 |

Mahfuz kendi şifre algoritmasını icat etmez. Özgün olan kısım; dosya biçimi,
anahtar çizelgesi, API ve araçlardır. Tasarım ayrıntıları ve tehdit modeli:
[GUVENLIK.md](GUVENLIK.md).

## Canlı panel

`docs/` klasöründe, kütüphanenin WebAssembly derlemesini tarayıcıda çalıştıran
etkileşimli bir panel var: mesaj şifreleme, şifreli dosyanın bayt bayt
anatomisi, kurcalama laboratuvarı (bit çevir, kes, ekle, yanlış anahtar) ve hız
ölçümü. Tüm işlemler tarayıcıda yapılır; sunucuya veri gitmez.

```sh
./scripts/panel.sh          # http://localhost:8000 adresinde açar
./scripts/panel.sh --build  # önce WebAssembly modülünü yeniden derler
```

Yayımlanan sürüm: <https://suleymansd.github.io/Mahfuz/> (GitHub Pages,
`main` dalının `docs/` klasöründen).

## Komut satırı

```sh
cargo install --git https://github.com/suleymansd/Mahfuz mahfuz-cli   # kurulum
# ya da depoyu klonlayıp: cargo build --release  (ikili: target/release/mahfuz)

mahfuz keygen --out ali          # ali.key (gizli) + ali.pub (açık)
mahfuz encrypt rapor.pdf -r ali.pub      # -> rapor.pdf.mahfuz
mahfuz decrypt rapor.pdf.mahfuz -k ali.key # -> rapor.pdf

mahfuz encrypt rapor.pdf         # parola sorar
mahfuz decrypt rapor.pdf.mahfuz    # parola sorar
```

Seçenekler: `--cipher xchacha|aes`, `--cost min|recommended|sensitive`,
`--out`, `--force`. Betiklerde parola `MAHFUZ_PASSWORD` ortam değişkeniyle
verilebilir.

## Kütüphane (Rust)

```rust
// Parola ile
let sifreli = mahfuz::encrypt_with_password(b"gizli mesaj", b"dogru at pil zimba")?;
let acik = mahfuz::decrypt_with_password(&sifreli, b"dogru at pil zimba")?;

// Açık anahtar ile (X25519 + ML-KEM-768)
let gizli_anahtar = mahfuz::SecretKey::generate()?;
let sifreli = mahfuz::encrypt_for(b"gizli mesaj", gizli_anahtar.public_key())?;
let acik = mahfuz::decrypt_with_key(&sifreli, &gizli_anahtar)?;

// Büyük dosyalar: sabit bellekle akış
mahfuz::encrypt_stream(mahfuz::Lock::Recipient(&acik_anahtar), girdi, cikti, &Default::default())?;
```

## Testler

```sh
cargo test --workspace     # tüm testler
cargo bench -p mahfuz        # hız ölçümü
```

| Test dosyası | Ne doğrular |
|---|---|
| `tests/roundtrip.rs` | Parça sınırlarındaki tüm boyutlar, iki şifre, iki mod; yanlış parola/anahtar; anahtar kodlama |
| `tests/tamper.rs` | Her tek bit değişikliği, her kesme noktası, parça sırası/çoğaltma/silme, dosyalar arası parça taşıma, şifre düşürme |
| `tests/properties.rs` | Rastgele üretilmiş binlerce girdide gidiş-dönüş, değişiklik reddi, çöp girdide çökmeme |
| `tests/kat.rs` | RFC 5869, RFC 7748 ve GCM belirtimi vektörleri; biçim kararlılığı için altın dosyalar |
| `mahfuz-cli/tests/cli.rs` | İkili uçtan uca; bozuk dosyada yarım çıktı kalmaması; üzerine yazmama |

## Hız

Apple Silicon (arm64), tek çekirdek, `cargo bench` ile ölçüldü:

| İşlem | Sonuç |
|---|---|
| AES-256-GCM, 16 MiB | ~4,9 GiB/s |
| XChaCha20-Poly1305, 16 MiB | ~1,0 GiB/s |
| Anahtar çifti üretme | ~26 µs |
| Hibrit kapsülleme / açma | ~33 µs / ~28 µs |
| Argon2id önerilen (64 MiB, 3 tur) | ~70 ms |

Rakamlar donanıma göre değişir; AES donanım hızlandırması olmayan işlemcilerde
XChaCha20-Poly1305 daha hızlıdır.

## Yol haritası

1. Bağımsız kriptografi denetimi (ticari kullanımdan önce şart).
2. `cargo-fuzz` ile sürekli fuzzing; yan kanal (sabit zaman) incelemesi.
3. Gönderen doğrulaması: Ed25519 + ML-DSA hibrit imza.
4. Birden çok alıcı; anahtar dosyasını parolayla koruma.
5. Diğer diller için bağlayıcılar (Python, JavaScript/WASM, Swift, Kotlin).
6. Anahtar yönetimi ve donanım anahtarı (HSM/Secure Enclave) desteği.

## Katkı ve güvenlik bildirimi

Hata bildirimi, inceleme ve eleştiri memnuniyetle karşılanır; GitHub üzerinden
konu (issue) açabilirsiniz. Bir güvenlik açığı bulduysanız lütfen herkese açık
konu açmak yerine deponun **Security → Report a vulnerability** bölümünü
kullanın.

## Lisans

İsteğinize göre [MIT](LICENSE-MIT) ya da [Apache-2.0](LICENSE-APACHE) lisansı
altında kullanılabilir. Yazılım "olduğu gibi", hiçbir garanti verilmeden
sunulur.
