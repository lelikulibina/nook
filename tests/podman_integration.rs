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

use nook::lifecycle::{self, build_create_args, profile_hash};
use nook::mounts::Roots;
use nook::podman::{self, TRUSTED_DIRS, find_binary};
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

fn podman_binary() -> std::path::PathBuf {
    let dirs: Vec<_> = TRUSTED_DIRS.iter().map(std::path::Path::new).collect();
    find_binary("podman", &dirs).unwrap()
}

fn persistent_sleep_profile(name: &str) -> (nook::profile::Profile, String) {
    let source = format!(
        "name = \"{name}\"\\n\
         image = \"alpine:3.20\"\\n\
         command = [\"sleep\", \"60\"]\\n\
         runtime = \"crun\"\\n\
         mode = \"persistent\"\\n\
         detach = true\\n\
         [resources]\\n\
         memory = \"64m\"\\n"
    );
    let profile = profile::parse(&source, Scope::Global).unwrap();
    (profile, source)
}

fn session_sleep_profile(name: &str) -> (nook::profile::Profile, String) {
    let source = format!(
        "name = \"{name}\"\\n\
         image = \"alpine:3.20\"\\n\
         command = [\"sleep\", \"1\"]\\n\
         runtime = \"crun\"\\n\
         mode = \"session\"\\n\
         detach = true\\n\
         [resources]\\n\
         memory = \"64m\"\\n"
    );
    let profile = profile::parse(&source, Scope::Global).unwrap();
    (profile, source)
}

fn persistent_tmpfs_profile(name: &str) -> (nook::profile::Profile, String) {
    let command = "if [ -e /var/tmp/nook-persistent-marker ]; then test ! -e /tmp/nook-volatile-marker || exit 42; else touch /var/tmp/nook-persistent-marker; fi; touch /tmp/nook-volatile-marker";
    let source = format!(
        "name = \"{name}\"\\n\
         image = \"alpine:3.20\"\\n\
         command = [\"sh\", \"-c\", \"{command}\"]\\n\
         runtime = \"crun\"\\n\
         mode = \"persistent\"\\n\
         detach = true\\n\
         [resources]\\n\
         memory = \"64m\"\\n\
         [[tmpfs]]\\n\
         dst = \"/tmp\"\\n\
         size = \"16m\"\\n"
    );
    let profile = profile::parse(&source, Scope::Global).unwrap();
    (profile, source)
}

#[test]
#[ignore = "requires rootless Podman and a pre-pulled alpine:3.20 image"]
fn stop_refuses_to_modify_a_container_without_nook_ownership_label() {
    let name = format!("nook-foreign-{}", std::process::id());
    let podman = podman_binary();
    podman::run_capture(&podman, &["create", "--name", &name, "alpine:3.20", "true"]).unwrap();

    assert!(lifecycle::stop(&name).is_err());

    let exists = podman::run_output(
        &podman,
        &["container".into(), "exists".into(), name.clone().into()],
    )
    .unwrap();
    assert!(exists.status.success());
    podman::run_capture(&podman, &["rm", "--force", &name]).unwrap();
}

#[test]
#[ignore = "requires rootless Podman and a pre-pulled alpine:3.20 image"]
fn detached_persistent_run_is_idempotent_when_container_is_already_running() {
    let name = format!("nook-running-{}", std::process::id());
    let (profile, source) = persistent_sleep_profile(&name);
    let (roots, directory) = roots("persistent-idempotent");
    let podman = podman_binary();

    lifecycle::run(&profile, &source, &roots).unwrap();
    lifecycle::run(&profile, &source, &roots).unwrap();
    let override_command = vec!["true".to_owned()];
    assert!(
        lifecycle::run_with_command(&profile, &source, &roots, Some(&override_command)).is_err()
    );

    let changed_source = format!("{source}\\n# changed after creation");
    assert!(lifecycle::run(&profile, &changed_source, &roots).is_err());
    lifecycle::reset(&profile, &changed_source, &roots).unwrap();
    lifecycle::run(&profile, &changed_source, &roots).unwrap();

    lifecycle::stop(&name).unwrap();
    podman::run_capture(&podman, &["rm", "--force", &name]).unwrap();
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
#[ignore = "requires rootless Podman and a pre-pulled alpine:3.20 image"]
fn detached_session_container_is_removed_after_its_command_exits() {
    let name = format!("nook-session-{}", std::process::id());
    let (profile, source) = session_sleep_profile(&name);
    let (roots, directory) = roots("session-auto-remove");
    let podman = podman_binary();

    let override_command = vec!["true".to_owned()];
    lifecycle::run_with_command(&profile, &source, &roots, Some(&override_command)).unwrap();

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let output = podman::run_output(
            &podman,
            &["container".into(), "exists".into(), name.clone().into()],
        )
        .unwrap();
        match output.status.code() {
            Some(1) => break,
            Some(0) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Some(0) => panic!("session-контейнер не удалился после завершения команды"),
            other => panic!("неожиданный код container exists: {other:?}"),
        }
    }

    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
#[ignore = "requires rootless Podman and a pre-pulled alpine:3.20 image"]
fn persistent_rootfs_survives_restart_but_tmpfs_is_recreated() {
    let name = format!("nook-tmpfs-{}", std::process::id());
    let (profile, source) = persistent_tmpfs_profile(&name);
    let (roots, directory) = roots("persistent-tmpfs");
    let podman = podman_binary();

    lifecycle::run(&profile, &source, &roots).unwrap();
    let first_exit = podman::run_capture(&podman, &["wait", &name]).unwrap();
    assert_eq!(first_exit.trim(), "0");

    lifecycle::run(&profile, &source, &roots).unwrap();
    let second_exit = podman::run_capture(&podman, &["wait", &name]).unwrap();
    assert_eq!(second_exit.trim(), "0");

    podman::run_capture(&podman, &["rm", "--force", &name]).unwrap();
    std::fs::remove_dir_all(directory).unwrap();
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
