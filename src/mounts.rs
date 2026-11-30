//! Безопасное разрешение путей монтирования.
//!
//! Что внутри: подстановки `{pwd}` и `{home}` в поле `src`, `canonicalize`,
//! проверка вложенности и deny-list. Результат — абсолютный канонический путь,
//! который можно безопасно передать в `podman`.
//!
//! Чего здесь быть не должно: запуска процессов и разбора профиля.
//!
//! Статус: реализовано разрешение путей (шаг 2a). Сборка аргументов
//! `--mount`/`--tmpfs` добавляется на шаге 2b вместе с моделью профиля.
//!
//! # Правила (кратко)
//!
//! 1. `{pwd}` — каталог запуска, `{home}` — домашний каталог пользователя.
//!    Подстановка допустима только в начале `src`, замена буквальная (без shell).
//! 2. `src` без подстановки обязан быть абсолютным путём.
//! 3. Для путей с подстановкой результат после `canonicalize` (раскрывает `..` и
//!    символические ссылки) обязан остаться внутри базового каталога.
//! 4. `{home}` без подкаталога запрещён.
//! 5. Deny-list действует на итоговый канонический путь.
//!
//! # Security
//!
//! Домашний каталог определяется по uid из `/etc/passwd`, а не из переменной
//! окружения `$HOME`: её может подменить кто угодно, кто запускает `nook`.

use std::ffi::OsString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::error::{Error, Result};
use crate::profile::{Mount, Relabel, Tmpfs};

/// Подстановка каталога запуска.
const PWD: &str = "{pwd}";
/// Подстановка домашнего каталога.
const HOME: &str = "{home}";

/// Системные каталоги, к которым запрещён доступ вместе со всем, что внутри.
///
/// Пути записаны в каноническом виде: сравнение идёт с результатом `canonicalize`.
const DENIED_SYSTEM_DIRS: &[&str] = &[
    "/etc",
    "/proc",
    "/sys",
    "/dev",
    "/run/user",
    "/run/podman",
    "/run/docker.sock",
    "/run/containerd",
];

/// Подкаталоги домашнего каталога, к которым запрещён доступ вместе со всем, что
/// внутри: ключи и каталоги самого `nook` (иначе контейнер мог бы переписать
/// профили и хранилище доверия).
const DENIED_HOME_SUBDIRS: &[&str] = &[".ssh", ".gnupg", ".config/nook", ".local/state/nook"];

/// Базовые каталоги для подстановок и список запрещённых путей.
///
/// Создаётся один раз при запуске ([`Roots::detect`]) и используется для
/// разрешения всех `src` профиля. В тестах собирается через [`Roots::new`].
#[derive(Debug, Clone)]
pub struct Roots {
    /// Канонический каталог запуска (`{pwd}`).
    pwd: PathBuf,
    /// Канонический домашний каталог (`{home}`).
    home: PathBuf,
    /// Каталоги, запрещённые вместе со всем содержимым.
    denied: Vec<PathBuf>,
}

impl Roots {
    /// Определяет каталог запуска и домашний каталог текущего пользователя.
    ///
    /// # Errors
    ///
    /// Если не удалось получить текущий каталог, найти пользователя в
    /// `/etc/passwd` или один из каталогов не существует.
    pub fn detect() -> Result<Self> {
        let pwd = std::env::current_dir()
            .map_err(|e| Error::io("не удалось определить текущий каталог", e))?;
        let home = home_dir_for_current_uid()?;
        Self::new(&pwd, &home)
    }

    /// Создаёт набор базовых каталогов из явных путей (канонизирует их).
    ///
    /// # Errors
    ///
    /// Если `pwd` или `home` не существуют или недоступны.
    pub fn new(pwd: &Path, home: &Path) -> Result<Self> {
        let pwd = canonical(pwd, "каталог запуска")?;
        let home = canonical(home, "домашний каталог")?;
        let denied = DENIED_SYSTEM_DIRS
            .iter()
            .map(PathBuf::from)
            .chain(DENIED_HOME_SUBDIRS.iter().map(|sub| home.join(sub)))
            // Запрещённый путь может быть символической ссылкой: сравнивать нужно
            // с тем, на что он указывает. Несуществующий путь оставляем как есть.
            .map(|path| fs::canonicalize(&path).unwrap_or(path))
            .collect();
        Ok(Self { pwd, home, denied })
    }

    /// Канонический каталог запуска.
    #[must_use]
    pub fn pwd(&self) -> &Path {
        &self.pwd
    }

    /// Канонический домашний каталог.
    #[must_use]
    pub fn home(&self) -> &Path {
        &self.home
    }

    /// Разрешает поле `src` монтирования в абсолютный канонический путь хоста.
    ///
    /// # Errors
    ///
    /// Возвращает [`Error::Mount`], если путь записан неверно, не существует,
    /// выходит за пределы `{pwd}`/`{home}` или запрещён deny-list'ом.
    pub fn resolve_source(&self, src: &str) -> Result<PathBuf> {
        let resolved = if let Some(rest) = src.strip_prefix(PWD) {
            resolve_under(src, &self.pwd, rest, PWD, false)?
        } else if let Some(rest) = src.strip_prefix(HOME) {
            resolve_under(src, &self.home, rest, HOME, true)?
        } else {
            resolve_absolute(src)?
        };
        self.check_denied(src, &resolved)?;
        Ok(resolved)
    }

    /// Проверяет итоговый путь по deny-list.
    ///
    /// `/` и домашний каталог запрещены только целиком (их подкаталоги разрешены);
    /// остальные записи запрещены вместе со всем, что внутри.
    fn check_denied(&self, src: &str, resolved: &Path) -> Result<()> {
        if resolved == Path::new("/") {
            return Err(Error::mount(src, "корневой каталог монтировать нельзя"));
        }
        if resolved == self.home {
            return Err(Error::mount(
                src,
                "домашний каталог целиком монтировать нельзя: укажите подкаталог",
            ));
        }
        if let Some(denied) = self.denied.iter().find(|d| resolved.starts_with(d)) {
            return Err(Error::mount(
                src,
                format!("путь находится в запрещённом каталоге {}", denied.display()),
            ));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Сборка аргументов Podman
// ---------------------------------------------------------------------------

/// Строит аргументы bind- и tmpfs-монтирований из профиля.
///
/// Источник каждого bind-монтирования сначала разрешается через Roots:
/// canonicalize раскрывает символические ссылки, после чего применяется deny-list.
/// Для bind используется --volume, поскольку Podman документирует для него
/// nosuid, nodev и noexec; structured --mount type=bind не предоставляет noexec.
/// Разделители двоеточие и запятая в host path отклоняются, чтобы путь не мог
/// изменить структуру аргумента --volume.
///
/// Bind всегда получает nosuid,nodev и ro/rw согласно профилю. SELinux relabel
/// по умолчанию не меняет метки; shared/private преобразуются в z/Z. Tmpfs
/// получает nosuid,nodev,noexec, а exec=true снимает только noexec.
///
/// # Errors
///
/// Error::Mount, если источник не существует, выходит за разрешённые пределы,
/// попадает в deny-list или содержит разделитель синтаксиса --volume.
///
/// # Security
///
/// Не заменять --volume на --mount type=bind без пересмотра noexec: отсутствие
/// этой опции ослабляет политику запуска исполняемых файлов с host bind mounts.
#[must_use]
pub fn build_args(mounts: &[Mount], tmpfs: &[Tmpfs], roots: &Roots) -> Result<Vec<OsString>> {
    let mut args = Vec::new();

    for mount in mounts {
        let source = roots.resolve_source(&mount.src)?;
        let bytes = source.as_os_str().as_bytes();
        if bytes.contains(&b':') || bytes.contains(&b',') {
            return Err(Error::mount(
                &mount.src,
                "путь содержит ':' или ',', разделители аргумента --volume; переименуйте каталог",
            ));
        }

        let mut options = vec![
            if mount.rw { "rw" } else { "ro" },
            "nosuid",
            "nodev",
        ];
        match mount.relabel {
            Relabel::None => {}
            Relabel::Shared => options.push("z"),
            Relabel::Private => options.push("Z"),
        }

        // Не преобразуем путь в String: OsString сохраняет байты Unix-пути.
        let mut value = OsString::from(source.as_os_str());
        value.push(":");
        value.push(mount.dst.as_str());
        value.push(":");
        value.push(options.join(","));
        args.push("--volume".into());
        args.push(value);
    }

    for mount in tmpfs {
        let mut options = format!("rw,size={},nosuid,nodev", mount.size.bytes());
        if !mount.exec {
            options.push_str(",noexec");
        }
        args.push("--tmpfs".into());
        args.push(format!("{}:{options}", mount.dst.as_str()).into());
    }

    Ok(args)
}

/// Разрешает путь вида `{pwd}...` или `{home}...` внутри базового каталога.
///
/// `require_subdir` — запретить пустой остаток (нужно для `{home}`).
fn resolve_under(
    src: &str,
    base: &Path,
    rest: &str,
    name: &str,
    require_subdir: bool,
) -> Result<PathBuf> {
    if rest.contains(['{', '}']) {
        return Err(Error::mount(
            src,
            "подстановки допустимы только в начале пути",
        ));
    }
    let sub = if rest.is_empty() {
        ""
    } else if let Some(stripped) = rest.strip_prefix('/') {
        stripped.trim_start_matches('/')
    } else {
        return Err(Error::mount(
            src,
            format!("после {name} ожидается `/` и подкаталог"),
        ));
    };
    if require_subdir && sub.is_empty() {
        return Err(Error::mount(
            src,
            format!("{name} без подкаталога запрещён: укажите конкретный подкаталог"),
        ));
    }
    let resolved = canonical_src(&base.join(sub), src)?;
    // Контроль вложенности делается после `canonicalize`: он раскрывает `..` и
    // символические ссылки, поэтому выйти за пределы базы через них нельзя.
    if !resolved.starts_with(base) {
        return Err(Error::mount(
            src,
            format!("после раскрытия `..` и ссылок путь выходит за пределы {name}"),
        ));
    }
    Ok(resolved)
}

/// Разрешает обычный абсолютный путь без подстановок.
fn resolve_absolute(src: &str) -> Result<PathBuf> {
    if src.contains(['{', '}']) {
        return Err(Error::mount(
            src,
            "подстановки допустимы только {pwd} и {home} в начале пути",
        ));
    }
    let path = Path::new(src);
    if !path.is_absolute() {
        return Err(Error::mount(
            src,
            "относительный путь без подстановки запрещён: используйте {pwd}/... или абсолютный путь",
        ));
    }
    canonical_src(path, src)
}

/// `canonicalize` для поля `src` с понятной ошибкой.
fn canonical_src(path: &Path, src: &str) -> Result<PathBuf> {
    fs::canonicalize(path)
        .map_err(|e| Error::mount(src, format!("путь не существует или недоступен ({e})")))
}

/// `canonicalize` для базового каталога.
fn canonical(path: &Path, what: &str) -> Result<PathBuf> {
    fs::canonicalize(path).map_err(|e| Error::io(format!("{what} `{}`", path.display()), e))
}

/// Домашний каталог текущего пользователя по uid из `/etc/passwd`.
///
/// uid берётся из владельца `/proc/self`, переменная `$HOME` не используется.
///
/// # Errors
///
/// Если `/proc/self` или `/etc/passwd` недоступны или пользователя нет в файле
/// (пользователи, существующие только в NSS/LDAP, не поддерживаются).
pub fn home_dir_for_current_uid() -> Result<PathBuf> {
    let uid = fs::metadata("/proc/self")
        .map_err(|e| Error::io("не удалось определить uid процесса (/proc/self)", e))?
        .uid();
    let passwd = fs::read_to_string("/etc/passwd")
        .map_err(|e| Error::io("не удалось прочитать /etc/passwd", e))?;
    home_from_passwd(&passwd, uid).ok_or_else(|| {
        Error::mount(
            HOME,
            format!("пользователь с uid {uid} не найден в /etc/passwd"),
        )
    })
}

/// Находит домашний каталог пользователя `uid` в содержимом `/etc/passwd`.
///
/// Строки неверного формата пропускаются.
#[must_use]
pub fn home_from_passwd(passwd: &str, uid: u32) -> Option<PathBuf> {
    passwd.lines().find_map(|line| {
        // Формат: имя:пароль:uid:gid:описание:домашний каталог:оболочка
        let mut fields = line.split(':');
        let line_uid: u32 = fields.nth(2)?.parse().ok()?;
        let home = fields.nth(2)?;
        (line_uid == uid && !home.is_empty()).then(|| PathBuf::from(home))
    })
}
