//! Проверки хранилища доверия локальных профилей.
//!
//! Эти тесты используют отдельный временный каталог вместо пользовательского
//! ~/.local/state/nook и не изменяют реальное хранилище доверия.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use nook::trust::{TrustOutcome, TrustStatus, TrustStore};

fn temporary_directory(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("nook-trust-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    path
}

fn profile_source(name: &str) -> String {
    format!(
        "name = \"{name}\"\n\
         image = \"alpine:3.20\"\n\
         runtime = \"crun\"\n\
         mode = \"session\"\n\
         [resources]\n\
         memory = \"1g\"\n"
    )
}

fn write_profile(path: &std::path::Path, source: &str) {
    fs::write(path, source).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn trust_store_tracks_canonical_path_and_exact_profile_hash() {
    let root = temporary_directory("canonical-hash");
    let store_dir = root.join("state");
    fs::create_dir(&store_dir).unwrap();
    fs::set_permissions(&store_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let profile_path = root.join(".nook.toml");
    let source = profile_source("local-app");
    write_profile(&profile_path, &source);
    let store = TrustStore::for_directory(&store_dir).unwrap();

    assert_eq!(
        store.check_profile(&profile_path, &source).unwrap(),
        TrustStatus::Untrusted
    );
    assert_eq!(
        store
            .trust_profile(&root.join(".").join(".nook.toml"))
            .unwrap(),
        TrustOutcome::Added
    );
    assert_eq!(
        store.check_profile(&profile_path, &source).unwrap(),
        TrustStatus::Trusted
    );
    assert_eq!(
        store.trust_profile(&profile_path).unwrap(),
        TrustOutcome::Unchanged
    );
    assert!(store.require_profile(&profile_path, &source).is_ok());

    let changed = format!("{source}\n# changed after trust");
    write_profile(&profile_path, &changed);
    assert_eq!(
        store.check_profile(&profile_path, &changed).unwrap(),
        TrustStatus::Changed
    );
    assert!(store.require_profile(&profile_path, &changed).is_err());
    assert_eq!(
        store.trust_profile(&profile_path).unwrap(),
        TrustOutcome::Updated
    );
    assert_eq!(
        store.check_profile(&profile_path, &changed).unwrap(),
        TrustStatus::Trusted
    );

    let other_dir = root.join("other");
    fs::create_dir(&other_dir).unwrap();
    let other_profile = other_dir.join(".nook.toml");
    write_profile(&other_profile, &changed);
    assert_eq!(
        store.check_profile(&other_profile, &changed).unwrap(),
        TrustStatus::Untrusted
    );

    fs::remove_dir_all(root).unwrap();
}

#[test]
fn local_profile_with_host_network_cannot_be_trusted() {
    let root = temporary_directory("host-network");
    let store_dir = root.join("state");
    fs::create_dir(&store_dir).unwrap();
    fs::set_permissions(&store_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let profile_path = root.join(".nook.toml");
    let source = format!(
        "{}\n[network]\nmode = \"host\"\n",
        profile_source("host-profile")
    );
    write_profile(&profile_path, &source);
    let store = TrustStore::for_directory(&store_dir).unwrap();

    assert!(store.trust_profile(&profile_path).is_err());

    fs::remove_dir_all(root).unwrap();
}

#[test]
fn trust_store_rejects_directory_accessible_to_other_users() {
    let root = temporary_directory("insecure-store");
    let store_dir = root.join("state");
    fs::create_dir(&store_dir).unwrap();
    fs::set_permissions(&store_dir, fs::Permissions::from_mode(0o755)).unwrap();

    assert!(TrustStore::for_directory(&store_dir).is_err());

    fs::remove_dir_all(root).unwrap();
}

#[test]
fn trust_store_rejects_symlinked_store_file() {
    let root = temporary_directory("symlink-store");
    let store_dir = root.join("state");
    fs::create_dir(&store_dir).unwrap();
    fs::set_permissions(&store_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let outside = root.join("outside.toml");
    fs::write(&outside, "version = 1\nprofiles = []\n").unwrap();
    std::os::unix::fs::symlink(&outside, store_dir.join("trusted.toml")).unwrap();
    let profile_path = root.join(".nook.toml");
    let source = profile_source("symlink-profile");
    write_profile(&profile_path, &source);
    let store = TrustStore::for_directory(&store_dir).unwrap();

    assert!(store.check_profile(&profile_path, &source).is_err());

    fs::remove_dir_all(root).unwrap();
}
