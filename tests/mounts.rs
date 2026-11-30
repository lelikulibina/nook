//! Тесты безопасности путей монтирования (`nook::mounts`).
//!
//! Проверяется только то, где ошибка опасна: выход за пределы `{pwd}`/`{home}`,
//! обход через `..` и символические ссылки, deny-list, происхождение домашнего
//! каталога.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use nook::error::Error;
use nook::mounts::{Roots, build_args, home_from_passwd};
use nook::profile::{self, Scope};

/// Временная структура каталогов: `work/` (каталог запуска), `home/`, `outside/`.
struct Sandbox {
    root: PathBuf,
}

impl Sandbox {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!("nook-test-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for dir in [
            "work/sub",
            "home/proj",
            "home/.ssh",
            "home/.gnupg",
            "home/.config/nook",
            "home/.local/state/nook",
            "outside",
        ] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        Self { root }
    }

    fn work(&self) -> PathBuf {
        self.root.join("work")
    }

    fn home(&self) -> PathBuf {
        self.root.join("home")
    }

    fn roots(&self) -> Roots {
        Roots::new(&self.work(), &self.home()).unwrap()
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn canon(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap()
}

#[test]
fn accepts_pwd_home_and_their_subdirs() {
    let sb = Sandbox::new("accept");
    let roots = sb.roots();

    assert_eq!(roots.resolve_source("{pwd}").unwrap(), canon(&sb.work()));
    assert_eq!(roots.resolve_source("{pwd}/").unwrap(), canon(&sb.work()));
    assert_eq!(
        roots.resolve_source("{pwd}/sub").unwrap(),
        canon(&sb.work().join("sub"))
    );
    assert_eq!(
        roots.resolve_source("{home}/proj").unwrap(),
        canon(&sb.home().join("proj"))
    );
    // Обычный абсолютный путь вне запрещённых каталогов.
    let outside = sb.root.join("outside");
    assert_eq!(
        roots.resolve_source(outside.to_str().unwrap()).unwrap(),
        canon(&outside)
    );
}

#[test]
fn rejects_unsafe_sources() {
    let sb = Sandbox::new("reject");
    symlink(sb.root.join("outside"), sb.work().join("link")).unwrap();
    symlink(sb.home().join(".ssh"), sb.home().join("sshlink")).unwrap();
    let roots = sb.roots();
    let home_abs = sb.home().to_str().unwrap().to_owned();

    let cases = [
        // Выход за пределы базы.
        ("{pwd}/../outside", "`..` выводит за пределы {pwd}"),
        ("{pwd}/link", "символическая ссылка наружу"),
        ("{pwd}/missing", "путь не существует"),
        // Неверная запись подстановок.
        ("/abs/{pwd}", "подстановка не в начале"),
        ("{pwd}/sub{x}", "фигурные скобки в остатке"),
        ("{pwd}sub", "нет `/` после подстановки"),
        ("{foo}/x", "неизвестная подстановка"),
        ("relative/path", "относительный путь без подстановки"),
        ("./x", "относительный путь с точкой"),
        // {home} без подкаталога.
        ("{home}", "{home} целиком"),
        ("{home}/", "{home}/ целиком"),
        // Deny-list внутри домашнего каталога.
        ("{home}/.ssh", "~/.ssh"),
        ("{home}/.gnupg", "~/.gnupg"),
        ("{home}/.config/nook", "каталог профилей nook"),
        ("{home}/.local/state/nook", "хранилище доверия nook"),
        ("{home}/sshlink", "ссылка внутри home на ~/.ssh"),
        // Системный deny-list.
        ("/", "корень"),
        ("/etc", "/etc"),
        ("/proc", "/proc"),
        ("/dev", "/dev"),
        (home_abs.as_str(), "домашний каталог абсолютным путём"),
    ];

    for (src, why) in cases {
        let result = roots.resolve_source(src);
        assert!(
            matches!(result, Err(Error::Mount { .. })),
            "должно быть отклонено ({why}): `{src}`, получено {result:?}"
        );
    }
}

#[test]
fn rejects_pwd_equal_to_home_or_root() {
    let sb = Sandbox::new("pwd-eq");

    let pwd_is_home = Roots::new(&sb.home(), &sb.home()).unwrap();
    assert!(matches!(
        pwd_is_home.resolve_source("{pwd}"),
        Err(Error::Mount { .. })
    ));

    let pwd_is_root = Roots::new(Path::new("/"), &sb.home()).unwrap();
    assert!(matches!(
        pwd_is_root.resolve_source("{pwd}"),
        Err(Error::Mount { .. })
    ));
}

#[test]
fn home_comes_from_passwd_not_from_environment() {
    let passwd = "root:x:0:0:root:/root:/bin/bash\n\
                  broken line\n\
                  user:x:1000:1000:User:/home/u:/bin/sh\n";

    assert_eq!(
        home_from_passwd(passwd, 1000),
        Some(PathBuf::from("/home/u"))
    );
    assert_eq!(home_from_passwd(passwd, 0), Some(PathBuf::from("/root")));
    assert_eq!(home_from_passwd(passwd, 4242), None);
}


#[test]
fn builds_bind_and_tmpfs_arguments_with_safe_mount_flags() {
    let sb = Sandbox::new("arguments");
    fs::create_dir_all(sb.work().join("src")).unwrap();
    let roots = sb.roots();
    let profile = profile::parse(
        concat!(
            "name = \"mount-test\"\n",
            "image = \"alpine:3\"\n",
            "runtime = \"crun\"\n",
            "[resources]\n",
            "memory = \"4g\"\n",
            "[[mounts]]\n",
            "src = \"{pwd}/src\"\n",
            "dst = \"/work\"\n",
            "[[mounts]]\n",
            "src = \"{pwd}/work\"\n",
            "dst = \"/output\"\n",
            "rw = true\n",
            "relabel = \"private\"\n",
            "[[tmpfs]]\n",
            "dst = \"/tmp\"\n",
            "size = \"64m\"\n",
            "[[tmpfs]]\n",
            "dst = \"/exec\"\n",
            "size = \"128m\"\n",
            "exec = true\n",
        ),
        Scope::Global,
    )
    .unwrap();

    let args = build_args(&profile.mounts, &profile.tmpfs, &roots).unwrap();
    let actual: Vec<String> = args
        .iter()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    let first_source = sb.work().join("src");
    let second_source = sb.work();

    assert_eq!(
        actual,
        [
            "--volume".to_owned(),
            format!("{}:/work:ro,nosuid,nodev", first_source.display()),
            "--volume".to_owned(),
            format!("{}:/output:rw,nosuid,nodev,Z", second_source.display()),
            "--tmpfs".to_owned(),
            "/tmp:rw,size=67108864,nosuid,nodev,noexec".to_owned(),
            "--tmpfs".to_owned(),
            "/exec:rw,size=134217728,nosuid,nodev".to_owned(),
        ]
    );
}

#[test]
fn rejects_volume_delimiters_in_canonical_host_paths() {
    let sb = Sandbox::new("volume-delimiter");
    let comma_path = sb.work().join("with,comma");
    fs::create_dir_all(&comma_path).unwrap();
    let roots = sb.roots();
    let profile = profile::parse(
        &format!(
            "name = \"delimiter-test\"\nimage = \"alpine:3\"\nruntime = \"crun\"\n\
             [resources]\nmemory = \"4g\"\n\
             [[mounts]]\nsrc = \"{}\"\ndst = \"/data\"\n",
            comma_path.display()
        ),
        Scope::Global,
    )
    .unwrap();

    assert!(matches!(
        build_args(&profile.mounts, &profile.tmpfs, &roots),
        Err(Error::Mount { .. })
    ));
}
