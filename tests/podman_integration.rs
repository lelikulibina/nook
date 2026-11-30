//! Проверки сценариев жизненного цикла.
//!
//! Чистые проверки аргументов и хэширования выполняются в обычном CI.
//! Сценарии, которым нужен rootless Podman или KVM, будут отмечены ignore.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::ffi::OsString;

use nook::lifecycle::{build_create_args, profile_hash};
use nook::mounts::Roots;
use nook::podman;
use nook::profile::{self, Scope};

fn args_as_strings(args: &[OsString]) -> Vec<String> {
    args.iter()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect()
}

fn persistent_profile(detach: bool) -> nook::profile::Profile {
    let detach = if detach { "true" } else { "false" };
    let text = format!(
        "name = \"persistent-app\"\n\
         image = \"persistent-app\"\n\
         command = [\"persistent-app\"]\n\
         runtime = \"crun\"\n\
         mode = \"persistent\"\n\
         detach = {detach}\n\
         [resources]\n\
         memory = \"1g\"\n"
    );
    profile::parse(&text, Scope::Global).unwrap()
}

fn roots(test_name: &str) -> (Roots, std::path::PathBuf) {
    let root =
        std::env::temp_dir().join(format!("nook-lifecycle-{}-{test_name}", std::process::id()));
    let home = root.join("home");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    let roots = Roots::new(&root, &home).unwrap();
    (roots, root)
}

#[test]
fn persistent_profile_hash_is_sha256_of_exact_source_bytes() {
    assert_eq!(
        profile_hash(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn persistent_create_args_replace_run_and_keep_interactive_flags() {
    let profile = persistent_profile(false);
    let (roots, directory) = roots("interactive-create");
    let hash = profile_hash(b"persistent source");
    let actual = args_as_strings(&build_create_args(&profile, &roots, &hash).unwrap());

    assert_eq!(actual.first().map(String::as_str), Some("create"));
    assert!(actual.contains(&"--interactive".to_owned()));
    assert!(actual.contains(&"--tty".to_owned()));
    assert!(!actual.contains(&"--rm".to_owned()));
    assert!(!actual.contains(&"--detach".to_owned()));

    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn detached_persistent_create_args_do_not_attach_or_detach_at_create_time() {
    let profile = persistent_profile(true);
    let (roots, directory) = roots("detached-create");
    let hash = profile_hash(b"persistent source");
    let actual = args_as_strings(&build_create_args(&profile, &roots, &hash).unwrap());

    assert_eq!(actual.first().map(String::as_str), Some("create"));
    assert!(!actual.contains(&"--interactive".to_owned()));
    assert!(!actual.contains(&"--tty".to_owned()));
    assert!(!actual.contains(&"--detach".to_owned()));
    assert!(!actual.contains(&"--rm".to_owned()));

    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn persistent_hash_label_is_inserted_immediately_before_image_not_name_or_command() {
    let profile = persistent_profile(false);
    let (roots, directory) = roots("hash-label-position");
    let hash = profile_hash(b"persistent source");
    let actual = args_as_strings(&build_create_args(&profile, &roots, &hash).unwrap());

    let image_index = actual.len() - 2;
    assert_eq!(
        actual.get(image_index).map(String::as_str),
        Some("persistent-app")
    );
    assert_eq!(
        actual.get(image_index - 1).map(String::as_str),
        Some(format!("--label=nook.profile-hash={hash}").as_str())
    );
    assert_eq!(actual.last().map(String::as_str), Some("persistent-app"));

    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn run_output_preserves_nonzero_exit_status_for_caller() {
    let output = podman::run_output(std::path::Path::new("/usr/bin/false"), &[]).unwrap();

    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stdout, Vec::<u8>::new());
}
