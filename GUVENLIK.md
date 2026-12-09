# Mahfuz v1: tasarım ve tehdit modeli

## Hedefler

Şifreli dosyayı ele geçiren, değiştirebilen ve alıcıya istediği dosyayı
sunabilen bir saldırgana karşı:

- **Gizlilik:** anahtar/parola olmadan düz metin hakkında uzunluk dışında bilgi sızmaz.
- **Bütünlük:** değiştirilmiş, kesilmiş, yeniden sıralanmış ya da başka
  dosyadan parça eklenmiş veri asla başarıyla çözülmez.
- **Kuantum sonrası gizlilik:** bugün kaydedilip ileride kuantum bilgisayarla
  çözülmeye çalışılan ("şimdi topla, sonra çöz") veriler ML-KEM-768 ile korunur.

## Kapsam dışı

- **Gönderen doğrulaması yok.** Açık anahtarı bilen herkes o anahtara dosya
  şifreleyebilir.
- **Uzunluk gizlenmez.** Şifreli boyut düz metin boyutunu açığa çıkarır.
- **Zayıf parola.** Argon2id tahmini pahalılaştırır, imkânsız kılmaz.
- **Ele geçirilmiş cihaz.** Bellekteki anahtarı okuyabilen kötü amaçlı yazılım.
- **İleri gizlilik yok.** Gizli anahtar sızarsa o anahtara şifrelenmiş eski
  dosyalar da açılır.
- **Yan kanallar.** Sabit zamanlılık, kullanılan RustCrypto / dalek
  kütüphanelerine dayanır; ayrıca doğrulanmadı.

## Dosya biçimi

```text
sihir "MHFZ" (4) | sürüm 0x01 | mod | şifre | ayrılmış 0x00 | dosya tuzu (32)
mod 0x01 parola : m_cost (4) | t_cost (4) | p_cost (4) | Argon2 tuzu (16)
mod 0x02 hibrit : tek kullanımlık X25519 açık anahtarı (32) | ML-KEM-768 şifreli metni (1088)
ardından        : 64 KiB düz metin + 16 bayt etiketten oluşan AEAD parçaları
```

Tam sayılar big-endian'dır. Şifre: `0x01` XChaCha20-Poly1305, `0x02` AES-256-GCM.

## Anahtar çizelgesi

```text
parola modu : sır = Argon2id(parola, tuz, m, t, p) -> 32 bayt
hibrit mod  : sır = ML-KEM-768 paylaşılan sırrı (32) || X25519 paylaşılan sırrı (32)

döküm   = SHA-256("mahfuz/v1/transcript" || başlık || [alıcı açık anahtarı])
anahtar = HKDF-SHA-256(tuz = dosya tuzu, ikm = sır, info = "mahfuz/v1/payload-key" || döküm)
```

- Başlığın tamamı anahtara bağlıdır: şifre kimliği, Argon2 maliyeti ya da
  kapsüldeki tek bir bit değişirse farklı bir anahtar çıkar ve ilk parça
  doğrulanamaz. Bu, algoritma düşürme saldırılarını engeller.
- Hibrit sır iki bileşenin birleşimidir; veriyi açmak için X25519 **ve**
  ML-KEM'in ikisini birden kırmak gerekir.
- Düşük mertebeli X25519 noktaları (sıfır paylaşılan sır) reddedilir.
- ML-KEM açık anahtarları FIPS 203 girdi denetiminden geçirilir.

## Parça şifreleme (STREAM)

Her parçanın nonce'u: `sıfırlar || parça sayacı (u32) || son-parça bayrağı (1 bayt)`.

- Anahtar her dosyada benzersizdir (32 baytlık rastgele dosya tuzu), bu yüzden
  nonce hiçbir zaman tekrar etmez. Kullanıcı nonce üretmez ya da yönetmez.
- Sayaç, parçaların yer değiştirmesini, çoğaltılmasını ve silinmesini yakalar.
- Son-parça bayrağı, dosyanın sondan kesilmesini yakalar.
- Boş parça yalnızca boş dosyanın tek parçası olabilir (tek geçerli kodlama).
- Tek dosya sınırı: 2³² parça × 64 KiB = 256 TiB.

## Hizmet engellemeye karşı

Çözerken başlıktaki Argon2 maliyeti saldırgan denetimindedir. 4 GiB / 64 tur /
64 şerit üzerindeki değerler çalıştırılmadan reddedilir. Şifrelerken 19 MiB /
2 tur altındaki (zayıf) ayarlar reddedilir.

## Bellek hijyeni

Gizli anahtarlar, türetilmiş anahtarlar ve düz metin arabellekleri
bırakılırken sıfırlanır (`zeroize`). Kütüphanede `unsafe` kod yoktur
(`#![forbid(unsafe_code)]`).

## Bilinen eksikler

- Bağımsız denetim yapılmadı.
- Sürekli fuzzing (`cargo-fuzz`) henüz kurulmadı; şu an özellik tabanlı
  testler aynı işi kısmen görüyor.
- Komut satırında parola ortam değişkeniyle verilirse süreç listesinden ve
  kabuk geçmişinden sızabilir; etkileşimli girişi tercih edin.
