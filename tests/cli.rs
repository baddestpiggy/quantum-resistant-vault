use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

fn pqvault(dir: &PathBuf, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_pqvault"))
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap()
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pqvault-test-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn keygen_encrypt_decrypt() {
    let dir = temp_dir("e2e");
    fs::write(dir.join("secret.txt"), b"top secret notes").unwrap();

    assert!(pqvault(&dir, &["keygen", "alice"]).status.success());
    assert!(
        pqvault(&dir, &["encrypt", "secret.txt", "--to", "alice.pqpub"])
            .status
            .success()
    );
    fs::remove_file(dir.join("secret.txt")).unwrap();

    let inspect = pqvault(&dir, &["inspect", "secret.txt.vault"]);
    assert!(String::from_utf8_lossy(&inspect.stdout).contains("ML-KEM-768"));

    let out = pqvault(
        &dir,
        &[
            "decrypt",
            "secret.txt.vault",
            "--key",
            "alice.pqkey",
            "--explain",
        ],
    );
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("Tag verified"));
    assert_eq!(
        fs::read(dir.join("secret.txt")).unwrap(),
        b"top secret notes"
    );

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn refuses_to_overwrite_without_force() {
    let dir = temp_dir("overwrite");
    assert!(pqvault(&dir, &["keygen", "bob"]).status.success());
    let original = fs::read(dir.join("bob.pqkey")).unwrap();

    let again = pqvault(&dir, &["keygen", "bob"]);
    assert!(!again.status.success());
    assert_eq!(fs::read(dir.join("bob.pqkey")).unwrap(), original);

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn keygen_clash_leaves_no_half_pair() {
    let dir = temp_dir("clash");
    // e.g. a friend's public key already saved under the same name
    fs::write(dir.join("carol.pqpub"), b"someone else's key").unwrap();

    assert!(!pqvault(&dir, &["keygen", "carol"]).status.success());
    assert!(!dir.join("carol.pqkey").exists());

    fs::remove_dir_all(&dir).unwrap();
}

#[cfg(unix)]
#[test]
fn secret_key_is_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let dir = temp_dir("perms");
    assert!(pqvault(&dir, &["keygen", "dave"]).status.success());
    let mode = fs::metadata(dir.join("dave.pqkey"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);

    // A key made by an older version (world-readable) must be tightened on --force.
    let key = dir.join("dave.pqkey");
    fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(pqvault(&dir, &["keygen", "dave", "--force"])
        .status
        .success());
    let mode = fs::metadata(&key).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);

    fs::remove_dir_all(&dir).unwrap();
}

#[cfg(unix)]
#[test]
fn keygen_force_replaces_dangling_symlink() {
    let dir = temp_dir("symlink");
    std::os::unix::fs::symlink(dir.join("gone"), dir.join("frank.pqkey")).unwrap();

    assert!(pqvault(&dir, &["keygen", "frank", "--force"])
        .status
        .success());
    let meta = fs::symlink_metadata(dir.join("frank.pqkey")).unwrap();
    assert!(meta.file_type().is_file());

    fs::remove_dir_all(&dir).unwrap();
}

#[cfg(windows)]
#[test]
fn keygen_force_keeps_old_pair_if_public_key_is_in_use() {
    let dir = temp_dir("locked");
    assert!(pqvault(&dir, &["keygen", "erin"]).status.success());
    let old_key = fs::read(dir.join("erin.pqkey")).unwrap();
    // Another program holding the public key open without sharing blocks deletion.
    let lock = {
        use std::os::windows::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(dir.join("erin.pqpub"))
            .unwrap()
    };

    assert!(!pqvault(&dir, &["keygen", "erin", "--force"])
        .status
        .success());
    assert_eq!(fs::read(dir.join("erin.pqkey")).unwrap(), old_key);

    drop(lock);
    fs::remove_dir_all(&dir).unwrap();
}
