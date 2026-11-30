//! Тесты разбора версий (`nook::doctor`) и безопасного поиска бинарей (`nook::podman`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use nook::doctor::{Version, has_libkrun, parse_version};
use nook::error::Error;
use nook::podman::find_binary;

#[test]
fn parses_versions_from_typical_output() {
    assert_eq!(
        parse_version("podman version 5.6.2"),
        Some(Version::new(5, 6, 2))
    );
    assert_eq!(
        parse_version("crun version 1.30\ncommit: abc\n+SYSTEMD +LIBKRUN"),
        Some(Version::new(1, 30, 0))
    );
    assert_eq!(
        parse_version("podman version v5.6.0-dev"),
        Some(Version::new(5, 6, 0))
    );
    assert_eq!(parse_version("nothing here"), None);
    assert_eq!(parse_version(""), None);
}

#[test]
fn compares_versions_numerically() {
    // 1.9 < 1.30, а не наоборот, как при сравнении строк.
    assert!(Version::new(1, 9, 0) < Version::new(1, 30, 0));
    assert!(Version::new(5, 6, 2) >= Version::new(5, 6, 0));
}

#[test]
fn detects_libkrun_support() {
    assert!(has_libkrun("crun version 1.30\n+SYSTEMD +LIBKRUN +YAJL"));
    assert!(!has_libkrun("crun version 1.30\n+SYSTEMD +YAJL"));
}

/// Создаёт каталог с файлом `tool` и заданными правами.
fn dir_with_tool(name: &str, mode: u32) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("nook-doctor-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let tool = dir.join("tool");
    fs::write(&tool, "#!/bin/sh\n").unwrap();
    fs::set_permissions(&tool, fs::Permissions::from_mode(mode)).unwrap();
    dir
}

#[test]
fn find_binary_accepts_safe_executable() {
    let dir = dir_with_tool("ok", 0o755);
    assert_eq!(
        find_binary("tool", &[dir.as_path()]).unwrap(),
        dir.join("tool")
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn find_binary_rejects_unsafe_or_missing() {
    let writable = dir_with_tool("writable", 0o775);
    let not_exec = dir_with_tool("noexec", 0o644);
    let empty = std::env::temp_dir();

    for dir in [&writable, &not_exec] {
        assert!(matches!(
            find_binary("tool", &[dir.as_path()]),
            Err(Error::Tool { .. })
        ));
    }
    assert!(matches!(
        find_binary("nook-no-such-tool", &[empty.as_path()]),
        Err(Error::Tool { .. })
    ));

    fs::remove_dir_all(writable).unwrap();
    fs::remove_dir_all(not_exec).unwrap();
}
