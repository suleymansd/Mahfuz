//! Derlenmiş `mahfuz` ikilisini uçtan uca çalıştıran testler.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn mahfuz(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_mahfuz"))
        .args(args)
        .current_dir(dir)
        .env_remove("MAHFUZ_PASSWORD")
        .output()
        .unwrap()
}

fn mahfuz_with_password(dir: &Path, password: &str, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_mahfuz"))
        .args(args)
        .current_dir(dir)
        .env("MAHFUZ_PASSWORD", password)
        .output()
        .unwrap()
}

fn workdir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("mahfuz-cli-test-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn ok(output: &Output) {
    assert!(
        output.status.success(),
        "komut başarısız: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn keygen_encrypt_decrypt_roundtrip() {
    let dir = workdir("anahtar");
    let data: Vec<u8> = (0..300_000u32).map(|i| (i * 31 % 251) as u8).collect();
    fs::write(dir.join("belge.bin"), &data).unwrap();

    ok(&mahfuz(&dir, &["keygen", "--out", "ali"]));
    assert!(
        fs::read_to_string(dir.join("ali.pub"))
            .unwrap()
            .starts_with("mahfuz-pub-v1:")
    );
    assert!(
        fs::read_to_string(dir.join("ali.key"))
            .unwrap()
            .starts_with("mahfuz-sec-v1:")
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(dir.join("ali.key"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(
            mode & 0o777,
            0o600,
            "gizli anahtar yalnızca sahibine açık olmalı"
        );
    }

    for cipher in ["xchacha", "aes"] {
        ok(&mahfuz(
            &dir,
            &[
                "encrypt",
                "belge.bin",
                "-r",
                "ali.pub",
                "--cipher",
                cipher,
                "--force",
            ],
        ));
        ok(&mahfuz(
            &dir,
            &[
                "decrypt",
                "belge.bin.mahfuz",
                "-k",
                "ali.key",
                "-o",
                "geri.bin",
                "--force",
            ],
        ));
        assert_eq!(fs::read(dir.join("geri.bin")).unwrap(), data);
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn password_roundtrip_and_wrong_password() {
    let dir = workdir("parola");
    fs::write(dir.join("not.txt"), "gizli not").unwrap();

    ok(&mahfuz_with_password(
        &dir,
        "dogru parola",
        &["encrypt", "not.txt", "--cost", "min"],
    ));
    fs::remove_file(dir.join("not.txt")).unwrap();

    let bad = mahfuz_with_password(&dir, "yanlis parola", &["decrypt", "not.txt.mahfuz"]);
    assert!(!bad.status.success());
    assert!(
        !dir.join("not.txt").exists(),
        "yanlış parolada çıktı oluşmamalı"
    );

    ok(&mahfuz_with_password(
        &dir,
        "dogru parola",
        &["decrypt", "not.txt.mahfuz"],
    ));
    assert_eq!(
        fs::read_to_string(dir.join("not.txt")).unwrap(),
        "gizli not"
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn tampered_file_leaves_no_output() {
    let dir = workdir("kurcalama");
    fs::write(dir.join("veri.bin"), vec![7u8; 200_000]).unwrap();
    ok(&mahfuz(&dir, &["keygen", "--out", "k"]));
    ok(&mahfuz(&dir, &["encrypt", "veri.bin", "-r", "k.pub"]));

    // Son parçadaki bir baytı boz: ilk parçalar geçerli olsa da çıktı oluşmamalı.
    let mut sealed = fs::read(dir.join("veri.bin.mahfuz")).unwrap();
    let last = sealed.len() - 1;
    sealed[last] ^= 1;
    fs::write(dir.join("veri.bin.mahfuz"), &sealed).unwrap();

    let result = mahfuz(
        &dir,
        &[
            "decrypt",
            "veri.bin.mahfuz",
            "-k",
            "k.key",
            "-o",
            "cikti.bin",
        ],
    );
    assert!(!result.status.success());
    let leftovers: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.starts_with("cikti"))
        .collect();
    assert!(leftovers.is_empty(), "yarım çıktı kaldı: {leftovers:?}");
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn refuses_to_overwrite() {
    let dir = workdir("ustune-yazma");
    fs::write(dir.join("a.txt"), "bir").unwrap();
    ok(&mahfuz(&dir, &["keygen", "--out", "k"]));
    assert!(!mahfuz(&dir, &["keygen", "--out", "k"]).status.success());

    ok(&mahfuz(&dir, &["encrypt", "a.txt", "-r", "k.pub"]));
    assert!(
        !mahfuz(&dir, &["encrypt", "a.txt", "-r", "k.pub"])
            .status
            .success()
    );
    // Çözme de var olan a.txt'nin üzerine yazmamalı.
    assert!(
        !mahfuz(&dir, &["decrypt", "a.txt.mahfuz", "-k", "k.key"])
            .status
            .success()
    );
    assert_eq!(fs::read_to_string(dir.join("a.txt")).unwrap(), "bir");
    fs::remove_dir_all(dir).unwrap();
}
