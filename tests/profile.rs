//! Тесты разбора и проверки профилей (`nook::profile`).
//!
//! Проверяется: примеры из `examples/profiles/` валидны, значения по умолчанию
//! безопасны, опасные и противоречивые профили отклоняются.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::fs;
use std::path::Path;

use nook::error::Error;
use nook::profile::{self, LifeMode, Logs, NetworkMode, Scope};

/// Минимальный валидный профиль; `extra` дописывается в конец.
fn minimal(extra: &str) -> String {
    format!(
        "name = \"app\"\nimage = \"docker.io/library/alpine:3\"\nruntime = \"crun\"\n\
         [resources]\nmemory = \"4g\"\n{extra}"
    )
}

/// Минимальный профиль с дополнительными полями верхнего уровня.
fn minimal_with_top_level(extra: &str) -> String {
    minimal("").replace("[resources]", &format!("{extra}[resources]"))
}

fn assert_rejected(text: &str, scope: Scope, why: &str) {
    let result = profile::parse(text, scope);
    assert!(
        matches!(result, Err(Error::Profile { .. })),
        "должно быть отклонено ({why}), получено {result:?}\n{text}"
    );
}

#[test]
fn examples_parse_and_validate() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/profiles");
    let mut count = 0;
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let text = fs::read_to_string(&path).unwrap();
        profile::parse(&text, Scope::Global).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        count += 1;
    }
    assert!(
        count >= 3,
        "ожидалось не меньше трёх примеров, найдено {count}"
    );
}

#[test]
fn defaults_are_safe() {
    let p = profile::parse(&minimal(""), Scope::Local).unwrap();

    assert_eq!(p.mode, LifeMode::Session);
    assert_eq!(p.logs, Logs::Default);
    assert_eq!(p.network.mode, NetworkMode::None);
    assert!(p.interactive);
    assert_eq!(p.workdir, None);
    assert_eq!(p.security.cap_drop, Vec::<String>::new());
    assert_eq!(p.security.cap_add, Vec::<String>::new());
    assert!(p.security.no_new_privileges);
    assert_eq!(p.security.userns, None);
    assert_eq!(p.devices, Vec::<String>::new());
    assert_eq!(p.environments, std::collections::BTreeMap::new());
    assert_eq!(p.resources.memlock, None);
    assert_eq!(p.resources.shm_size, None);
    assert_eq!(p.stop_timeout, None);
    assert!(p.mounts.is_empty() && p.tmpfs.is_empty());
}

#[test]
fn parses_optional_memlock_shm_size_and_stop_timeout() {
    let text = minimal_with_top_level("stop_timeout = 45\n").replace(
        "memory = \"4g\"",
        "memory = \"4g\"\nmemlock = \"65536:131072\"\nshm_size = \"768m\"",
    );
    let p = profile::parse(&text, Scope::Global).unwrap();

    assert_eq!(p.resources.memlock.as_deref(), Some("65536:131072"));
    assert_eq!(
        p.resources.shm_size.map(profile::ByteSize::bytes),
        Some(768 << 20)
    );
    assert_eq!(p.stop_timeout, Some(45));

    let unlimited = minimal("memlock = \"-1:-1\"\n");
    let unlimited = profile::parse(&unlimited, Scope::Global).unwrap();
    assert_eq!(unlimited.resources.memlock.as_deref(), Some("-1:-1"));
}

#[test]
fn rejects_invalid_memlock_limits() {
    for value in ["-1", "1:", ":1", "1:2:3", "1:-2", "abc:123", "1 2:3"] {
        let text = minimal(&format!("memlock = {value:?}\n"));
        assert_rejected(&text, Scope::Global, "некорректный memlock");
    }
}

#[test]
fn parses_devices_and_environment_variables() {
    let text = concat!(
        "name = \"app\"\n",
        "image = \"docker.io/library/alpine:3\"\n",
        "runtime = \"crun\"\n",
        "devices = [\"/dev/kvm\", \"/dev/dri/renderD128\"]\n",
        "[resources]\n",
        "memory = \"4g\"\n",
        "[environments]\n",
        "RUST_LOG = \"debug\"\n",
        "CARGO_HOME = \"/cache/cargo\"\n",
    );
    let p = profile::parse(text, Scope::Global).unwrap();

    assert_eq!(
        p.devices,
        ["/dev/kvm".to_owned(), "/dev/dri/renderD128".to_owned()]
    );
    assert_eq!(
        p.environments.get("RUST_LOG").map(String::as_str),
        Some("debug")
    );
    assert_eq!(
        p.environments.get("CARGO_HOME").map(String::as_str),
        Some("/cache/cargo")
    );
}

#[test]
fn rejects_invalid_devices_and_environment_names() {
    for device in [
        "/dev",
        "/dev/../etc/passwd",
        "/dev//kvm",
        "/dev/kvm:container",
        "/etc/passwd",
    ] {
        let text = minimal_with_top_level(&format!("devices = [{device:?}]\n"));
        assert_rejected(&text, Scope::Global, "некорректный путь устройства");
    }

    for key in ["", "BAD-KEY", "1INVALID", "HAS SPACE"] {
        let text = minimal(&format!("[environments]\n{key:?} = \"value\"\n"));
        assert_rejected(
            &text,
            Scope::Global,
            "некорректное имя переменной окружения",
        );
    }

    let no_network = profile::parse(
        &minimal_with_top_level("devices = [\"/dev/kvm\"]\n"),
        Scope::Global,
    )
    .unwrap();
    assert_eq!(no_network.network.mode, NetworkMode::None);
    assert_eq!(no_network.devices, ["/dev/kvm".to_owned()]);
}

#[test]
fn parses_workdir_as_an_absolute_normalized_path() {
    let p = profile::parse(
        &minimal_with_top_level("workdir = \"/workspace/project\"\n"),
        Scope::Local,
    )
    .unwrap();
    assert_eq!(
        p.workdir.as_ref().map(profile::WorkdirPath::as_str),
        Some("/workspace/project")
    );
    let root = profile::parse(&minimal_with_top_level("workdir = \"/\"\n"), Scope::Local).unwrap();
    assert_eq!(
        root.workdir.as_ref().map(profile::WorkdirPath::as_str),
        Some("/")
    );
}

#[test]
fn rejects_invalid_workdir_paths() {
    for path in [
        "workspace",
        "/workspace/../tmp",
        "/workspace//project",
        "/workspace/",
    ] {
        let text = format!("workdir = {path:?}\n");
        assert_rejected(
            &minimal_with_top_level(&text),
            Scope::Local,
            "некорректный workdir",
        );
    }
}

#[test]
fn parses_sizes_with_suffixes() {
    let p = profile::parse(
        &minimal("[[tmpfs]]\ndst = \"/tmp\"\nsize = \"512m\"\n"),
        Scope::Local,
    )
    .unwrap();
    assert_eq!(p.resources.memory.bytes(), 4 << 30);
    assert_eq!(p.tmpfs[0].size.bytes(), 512 << 20);
}

#[test]
fn mount_is_read_only_and_not_relabelled_by_default() {
    let p = profile::parse(
        &minimal("[[mounts]]\nsrc = \"{pwd}\"\ndst = \"/work\"\n"),
        Scope::Local,
    )
    .unwrap();
    assert!(!p.mounts[0].rw);
    assert_eq!(p.mounts[0].relabel, profile::Relabel::None);
}

#[test]
fn rejects_invalid_profiles() {
    let tmpfs = |size: &str, dst: &str| format!("[[tmpfs]]\ndst = \"{dst}\"\nsize = \"{size}\"\n");
    let cases: Vec<(String, &str)> = vec![
        (
            minimal_with_top_level("detach = true\n"),
            "устаревшее поле detach",
        ),
        // Схема и значения.
        (
            format!("bogus = 1\n{}", minimal("")),
            "неизвестное поле верхнего уровня",
        ),
        (
            minimal("").replace("name = \"app\"", "name = \"App_1\""),
            "недопустимое имя",
        ),
        (
            format!("version = 2\n{}", minimal("")),
            "неподдерживаемая версия",
        ),
        (
            minimal("").replace("image = \"docker.io/library/alpine:3\"", "image = \"-v\""),
            "образ, похожий на опцию",
        ),
        (minimal("").replace("\"4g\"", "\"0\""), "нулевая память"),
        (minimal("[security]\nuserns = \"host\"\n"), "userns = host"),
        (
            minimal("[security]\ncap_add = [\"net admin\"]\n"),
            "некорректное имя capability",
        ),
        (
            minimal("[security]\nseccomp = \"unconfined\"\n"),
            "seccomp unconfined",
        ),
        // Пути и tmpfs.
        (
            minimal(&tmpfs("1g", "tmp")),
            "относительный путь в контейнере",
        ),
        (minimal(&tmpfs("1g", "/a,b")), "запятая в пути контейнера"),
        (minimal(&tmpfs("1g", "/a/../b")), "`..` в пути контейнера"),
        (minimal(&tmpfs("4g", "/tmp")), "tmpfs не меньше memory"),
        (
            minimal(&format!(
                "{}{}",
                tmpfs("2g", "/tmp"),
                tmpfs("2g", "/var/tmp")
            )),
            "сумма tmpfs не меньше memory",
        ),
        (
            minimal(&format!("{}{}", tmpfs("1g", "/tmp"), tmpfs("1g", "/tmp"))),
            "повтор dst",
        ),
        (
            minimal(&format!(
                "[[mounts]]\nsrc = \"{{pwd}}\"\ndst = \"/tmp\"\n{}",
                tmpfs("1g", "/tmp")
            )),
            "dst у mount и tmpfs совпадают",
        ),
        // Сеть.
        (
            minimal("[network]\nmode = \"pasta\"\n[[network.join]]\nname = \"n\"\n"),
            "join при pasta",
        ),
        (minimal("[network]\nmode = \"bridge\"\n"), "bridge без join"),
        (
            minimal("[network]\nmode = \"none\"\nports = [\"8080:80\"]\n"),
            "ports при none",
        ),
        (
            minimal("[network]\nmode = \"host\"\ndns = [\"9.9.9.9\"]\n"),
            "dns при host",
        ),
        (
            minimal("[network]\nmode = \"pasta\"\nports = [\"80:80,evil\"]\n"),
            "некорректный порт",
        ),
        (
            minimal("[network]\nmode = \"pasta\"\ndns = [\"not-an-ip\"]\n"),
            "dns не IP",
        ),
        (
            minimal(
                "[network]\nmode = \"bridge\"\n[[network.join]]\nname = \"n\"\n[[network.join]]\nname = \"n\"\n",
            ),
            "повтор сети",
        ),
        (
            minimal("[network]\nmode = \"slirp4netns\"\n"),
            "запрещённый режим сети",
        ),
    ];

    for (text, why) in &cases {
        assert_rejected(text, Scope::Global, why);
    }
}

#[test]
fn host_network_is_only_for_global_profiles() {
    let text = minimal("[network]\nmode = \"host\"\n");

    assert!(profile::parse(&text, Scope::Global).is_ok());
    assert_rejected(&text, Scope::Local, "host в локальном профиле");
}

#[test]
fn accepts_valid_network_settings() {
    let text = minimal(
        "[network]\nmode = \"pasta\"\ndns = [\"9.9.9.9\"]\nports = [\"127.0.0.1:8080:80\", \"8443:443/tcp\", \"53/udp\"]\n",
    );
    assert!(profile::parse(&text, Scope::Local).is_ok());
}

#[test]
fn load_with_source_returns_the_exact_text_that_was_validated() {
    let dir = std::env::temp_dir().join(format!("nook-profile-source-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let file = dir.join("app.toml");
    let source = minimal("# comment retained in source snapshot\n");
    fs::write(&file, &source).unwrap();

    let (profile, loaded_source) = profile::load_with_source(&file, Scope::Local).unwrap();

    assert_eq!(profile.name.as_str(), "app");
    assert_eq!(loaded_source, source);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn global_profile_must_not_be_writable_by_others() {
    use std::os::unix::fs::PermissionsExt;

    let dir = std::env::temp_dir().join(format!("nook-profile-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    let file = dir.join("app.toml");
    fs::write(&file, minimal("")).unwrap();

    fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(profile::load(&file, Scope::Global).is_ok());

    fs::set_permissions(&file, fs::Permissions::from_mode(0o664)).unwrap();
    assert!(matches!(
        profile::load(&file, Scope::Global),
        Err(Error::Profile { .. })
    ));
    // Локальные профили проверяются отдельно (доверие по хэшу), права не требуются.
    assert!(profile::load(&file, Scope::Local).is_ok());

    fs::remove_dir_all(dir).unwrap();
}
