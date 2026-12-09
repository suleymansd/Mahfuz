<div align="center">

# Mahfuz

**Kuantum sonrası hibrit dosya şifreleme**<br>
Rust kütüphanesi · komut satırı aracı · tarayıcıda çalışan canlı panel

[![CI](https://github.com/suleymansd/Mahfuz/actions/workflows/ci.yml/badge.svg)](https://github.com/suleymansd/Mahfuz/actions/workflows/ci.yml)
![Lisans](https://img.shields.io/badge/lisans-MIT%20veya%20Apache--2.0-blue)
![Rust](https://img.shields.io/badge/rust-2024%20edition-orange?logo=rust)
![unsafe yok](https://img.shields.io/badge/unsafe-yasak-success)
![Durum](https://img.shields.io/badge/durum-0.1%20%C2%B7%20denetlenmedi-yellow)

[**Canlı panel**](https://suleymansd.github.io/Mahfuz/) ·
[Hızlı başlangıç](#hızlı-başlangıç) ·
[Nasıl çalışır](#nasıl-çalışır) ·
[Güvenlik](#güvenlik-durumu) ·
[Yol haritası](#yol-haritası)

<br>

<img src="docs/assets/akis.svg" alt="Mahfuz nasıl çalışır: X25519 ve ML-KEM-768 sırları birleşip HKDF ile dosya anahtarına dönüşür; düz metin 64 KiB'lik parçalar hâlinde AEAD ile şifrelenir" width="100%">

</div>

> *English: Mahfuz ("protected" in Ottoman Turkish) is a post-quantum hybrid
> file encryption library and CLI written in Rust. It combines X25519 +
> ML-KEM-768 for key exchange with XChaCha20-Poly1305 or AES-256-GCM for data,
> and Argon2id for passwords. It invents no new cipher. Version 0.1, not
> independently audited: do not use it for sensitive data yet.*

## Neden Mahfuz

- **Kuantum sonrası hibrit.** Anahtar değişiminde X25519 ile NIST'in
  standartlaştırdığı ML-KEM-768 birlikte kullanılır. Veriyi açmak için ikisini
  birden kırmak gerekir; bugün kaydedilip ileride kuantum bilgisayarla
  çözülmeye çalışılan veriler de korunur.
- **Yeni şifre icat etmez.** Yalnızca yıllarca incelenmiş standart ilkeller
  kullanılır. Özgün olan kısım dosya biçimi, anahtar çizelgesi, API ve
  araçlardır.
- **Yanlış kullanılması zor.** Nonce'u kullanıcı üretmez ya da yönetmez; her
  dosya kendi anahtarını alır; zayıf parola ayarları reddedilir.
- **Kurcalamaya karşı sıkı.** Değiştirilmiş, kesilmiş, yeniden sıralanmış ya da
  başka dosyadan parça eklenmiş veri başarıyla çözülmez.
- **Büyük dosyalar sabit bellekle.** Veri 64 KiB'lik parçalar hâlinde akış
  olarak işlenir.
- **`unsafe` kod yok.** Kütüphane `#![forbid(unsafe_code)]` ile derlenir;
  gizli anahtarlar ve düz metin arabellekleri bırakılırken sıfırlanır.

## Hızlı başlangıç

```sh
cargo install --git https://github.com/suleymansd/Mahfuz mahfuz-cli
```

```sh
# Açık anahtar ile
mahfuz keygen --out ali                    # ali.key (gizli) + ali.pub (açık)
mahfuz encrypt rapor.pdf -r ali.pub        # -> rapor.pdf.mahfuz
mahfuz decrypt rapor.pdf.mahfuz -k ali.key # -> rapor.pdf

# Parola ile
mahfuz encrypt rapor.pdf                   # parola sorar
mahfuz decrypt rapor.pdf.mahfuz            # parola sorar
```

Seçenekler: `--cipher xchacha|aes`, `--cost min|recommended|sensitive`,
`--out`, `--force`. Betiklerde parola `MAHFUZ_PASSWORD` ortam değişkeniyle
verilebilir; ancak etkileşimli giriş daha güvenlidir.

Kurmadan denemek için: **[canlı panel](https://suleymansd.github.io/Mahfuz/)**.
Mesaj şifreleme, şifreli dosyanın bayt bayt anatomisi, kurcalama laboratuvarı
ve hız ölçümü tarayıcıda çalışır; sunucuya veri gitmez.

## Nasıl çalışır

Yukarıdaki şema iki aşamayı gösterir.

**1 · Anahtar.** Alıcının açık anahtarına karşı iki bağımsız anahtar değişimi
yapılır: X25519 (klasik) ve ML-KEM-768 (kuantum sonrası). İki paylaşılan sır
birleştirilir ve HKDF-SHA-256 ile 32 baytlık dosya anahtarına dönüştürülür.
Türetmeye dosya tuzu ve başlığın tamamının dökümü de girer; bu yüzden başlıkta
tek bir bit değişirse farklı bir anahtar çıkar. Parola modunda birleşik sırrın
yerini Argon2id çıktısı alır.

**2 · Veri.** Düz metin 64 KiB'lik parçalara bölünür. Her parça
XChaCha20-Poly1305 ya da AES-256-GCM ile şifrelenir ve kendi 16 baytlık
doğrulama etiketini taşır. Nonce, parça sayacı ile son-parça bayrağından
oluşur: sayaç yer değiştirmeyi, çoğaltmayı ve silmeyi; bayrak dosyanın sondan
kesilmesini yakalar.

| Katman | Algoritma | Standart |
|---|---|---|
| Veri şifreleme | XChaCha20-Poly1305 (varsayılan) veya AES-256-GCM | RFC 8439, NIST SP 800-38D |
| Anahtar değişimi | X25519 + ML-KEM-768 hibrit | RFC 7748, FIPS 203 |
| Paroladan anahtar | Argon2id | RFC 9106 |
| Anahtar türetme | HKDF-SHA-256 | RFC 5869 |

<details>
<summary><b>Dosya biçimi ve anahtar çizelgesi</b></summary>

```text
sihir "MHFZ" (4) | sürüm 0x01 | mod | şifre | ayrılmış 0x00 | dosya tuzu (32)
mod 0x01 parola : m_cost (4) | t_cost (4) | p_cost (4) | Argon2 tuzu (16)
mod 0x02 hibrit : tek kullanımlık X25519 açık anahtarı (32) | ML-KEM-768 şifreli metni (1088)
ardından        : 64 KiB düz metin + 16 bayt etiketten oluşan AEAD parçaları
```

```text
parola modu : sır = Argon2id(parola, tuz, m, t, p) -> 32 bayt
hibrit mod  : sır = ML-KEM-768 paylaşılan sırrı (32) || X25519 paylaşılan sırrı (32)

döküm   = SHA-256("mahfuz/v1/transcript" || başlık || [alıcı açık anahtarı])
anahtar = HKDF-SHA-256(tuz = dosya tuzu, ikm = sır, info = "mahfuz/v1/payload-key" || döküm)
```

Tasarımın tamamı ve tehdit modeli: [GUVENLIK.md](GUVENLIK.md).

</details>

### Kurcalamaya karşı

<div align="center">
<img src="docs/assets/kurcalama.svg" alt="Tek bir bit değişirse: dokunulmamış dosya doğrulanıp çözülür; tek bir bit çevrildiğinde etiket uyuşmaz ve çözme reddedilir" width="100%">
</div>

Bu davranış varsayım değil, testlerle doğrulanır: dosyadaki her tek bitin
değiştirilmesi, her noktadan kesme, parçaların yer değiştirmesi, çoğaltılması,
silinmesi ve başka dosyadan parça taşınması denenir; hepsinin reddedildiği
kontrol edilir. Aynısını [canlı panelin](https://suleymansd.github.io/Mahfuz/)
kurcalama laboratuvarında kendiniz deneyebilirsiniz.

## Kütüphane (Rust)

```toml
[dependencies]
mahfuz = { git = "https://github.com/suleymansd/Mahfuz" }
```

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
cargo bench -p mahfuz      # hız ölçümü
```

| Test dosyası | Ne doğrular |
|---|---|
| `tests/roundtrip.rs` | Parça sınırlarındaki tüm boyutlar, iki şifre, iki mod; yanlış parola/anahtar; anahtar kodlama |
| `tests/tamper.rs` | Her tek bit değişikliği, her kesme noktası, parça sırası/çoğaltma/silme, dosyalar arası parça taşıma, şifre düşürme |
| `tests/properties.rs` | Rastgele üretilmiş binlerce girdide gidiş-dönüş, değişiklik reddi, çöp girdide çökmeme |
| `tests/kat.rs` | RFC 5869, RFC 7748 ve GCM belirtimi vektörleri; biçim kararlılığı için altın dosyalar |
| `mahfuz-cli/tests/cli.rs` | İkili uçtan uca; bozuk dosyada yarım çıktı kalmaması; üzerine yazmama |

CI her gönderimde testleri Linux, macOS ve Windows'ta çalıştırır; ayrıca biçim,
clippy ve WebAssembly derlemesi denetlenir.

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

## Güvenlik durumu

> **Sürüm 0.1, bağımsız güvenlik denetiminden geçmedi.** Gerçek, hassas veriler
> için kullanılmadan önce bağımsız bir kriptografi denetimi gerekir. Hiçbir
> şifreleme "kırılamaz" ya da "%100 güvenli" değildir; Mahfuz'un iddiası,
> bilinen en iyi algoritmaları doğru biçimde birleştirmektir.

Bilinçli olarak kapsam dışında kalanlar: gönderen doğrulaması (imza), ileri
gizlilik ve uzunluk gizleme. Sabit zamanlılık, kullanılan RustCrypto ve dalek
kütüphanelerine dayanır; ayrıca doğrulanmadı. Ayrıntılar:
[GUVENLIK.md](GUVENLIK.md).

Bir güvenlik açığı bulduysanız lütfen herkese açık konu açmak yerine deponun
**Security → Report a vulnerability** bölümünü kullanın.

## Yol haritası

1. Bağımsız kriptografi denetimi (ticari kullanımdan önce şart).
2. `cargo-fuzz` ile sürekli fuzzing; yan kanal (sabit zaman) incelemesi.
3. Gönderen doğrulaması: Ed25519 + ML-DSA hibrit imza.
4. Birden çok alıcı; anahtar dosyasını parolayla koruma.
5. Diğer diller için bağlayıcılar (Python, JavaScript/WASM, Swift, Kotlin).
6. Anahtar yönetimi ve donanım anahtarı (HSM/Secure Enclave) desteği.

## Geliştirme

```sh
cargo build --release       # ikili: target/release/mahfuz
./scripts/panel.sh          # paneli http://localhost:8000 adresinde açar
./scripts/panel.sh --build  # önce WebAssembly modülünü yeniden derler
```

Hata bildirimi, inceleme ve eleştiri memnuniyetle karşılanır; GitHub üzerinden
konu (issue) açabilirsiniz.

## Lisans

İsteğinize göre [MIT](LICENSE-MIT) ya da [Apache-2.0](LICENSE-APACHE) lisansı
altında kullanılabilir. Yazılım "olduğu gibi", hiçbir garanti verilmeden
sunulur.
