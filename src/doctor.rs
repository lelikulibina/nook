//! Проверка окружения (`nook doctor`): бинари, версии, KVM, rootless-режим.
//!
//! Что внутри: разбор версий, сравнение с минимумами, набор проверок и их
//! текстовый отчёт. Чего здесь быть не должно: изменения системы — только чтение.
//!
//! Статус: базовые проверки (шаг 3). Проверка сетей для `bridge` и подкоманда
//! `doctor --deep` добавляются вместе с моделью профиля и `cli`.
//!
//! Минимальные версии в [`Requirements`] — стартовые ориентиры; их нужно сверить
//! с целевым дистрибутивом (см. `docs/open-questions.md`, пункт 9).

use std::fmt;
use std::fs::OpenOptions;
use std::path::{Path, PathBuf};

use crate::podman::{TRUSTED_DIRS, find_binary, run_capture};

/// Версия вида `major.minor.patch`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version {
    /// Старший номер.
    pub major: u32,
    /// Средний номер.
    pub minor: u32,
    /// Номер исправления (0, если не указан).
    pub patch: u32,
}

impl Version {
    /// Создаёт версию из трёх номеров.
    #[must_use]
    pub const fn new(major: u32, minor: u32, patch: u32) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// Минимально допустимые версии.
#[derive(Debug, Clone, Copy)]
pub struct Requirements {
    /// Минимальная версия `podman`.
    pub podman: Version,
    /// Минимальная версия `crun`/`krun`.
    pub crun: Version,
}

impl Default for Requirements {
    fn default() -> Self {
        Self {
            podman: Version::new(5, 6, 0),
            crun: Version::new(1, 30, 0),
        }
    }
}

/// Находит первую версию в тексте вывода `--version`.
///
/// Понимает `podman version 5.6.2`, `crun version 1.30`, `v5.6.0-dev`.
/// Суффиксы (`-rc1`, `+LIBKRUN`) отбрасываются.
#[must_use]
pub fn parse_version(text: &str) -> Option<Version> {
    text.split_whitespace().find_map(|word| {
        let word = word.trim_start_matches('v');
        let numeric: String = word
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '.')
            .collect();
        let mut parts = numeric.split('.');
        let major = parts.next()?.parse().ok()?;
        let minor = parts.next()?.parse().ok()?;
        let patch = parts.next().map_or(Some(0), |p| p.parse().ok())?;
        Some(Version::new(major, minor, patch))
    })
}

/// Есть ли в выводе `crun --version` поддержка libkrun.
#[must_use]
pub fn has_libkrun(version_output: &str) -> bool {
    version_output.contains("+LIBKRUN")
}

/// Результат одной проверки.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Всё в порядке.
    Ok,
    /// Работать можно, но есть замечание.
    Warn,
    /// Запуск невозможен.
    Fail,
}

/// Одна строка отчёта `doctor`.
#[derive(Debug, Clone)]
pub struct Check {
    /// Что проверялось.
    pub name: String,
    /// Результат.
    pub status: Status,
    /// Пояснение и что сделать.
    pub detail: String,
}

impl Check {
    fn new(name: &str, status: Status, detail: impl Into<String>) -> Self {
        Self {
            name: name.to_owned(),
            status,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for Check {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mark = match self.status {
            Status::Ok => "ok  ",
            Status::Warn => "warn",
            Status::Fail => "FAIL",
        };
        write!(f, "[{mark}] {}: {}", self.name, self.detail)
    }
}

/// Выполняет все проверки окружения.
#[must_use]
pub fn run_checks(req: &Requirements) -> Vec<Check> {
    let dirs: Vec<&Path> = TRUSTED_DIRS.iter().map(Path::new).collect();
    let mut checks = Vec::new();

    let podman = find_binary("podman", &dirs);
    match &podman {
        Ok(path) => checks.push(check_version("podman", path, req.podman)),
        Err(e) => checks.push(Check::new("podman", Status::Fail, e.to_string())),
    }
    checks.push(check_krun(&dirs, req.crun));
    checks.push(check_kvm());
    if let Ok(path) = &podman {
        checks.push(check_rootless(path));
    }
    checks.push(check_selinux());
    checks
}

/// Есть ли среди проверок провал.
#[must_use]
pub fn has_failures(checks: &[Check]) -> bool {
    checks.iter().any(|c| c.status == Status::Fail)
}

fn check_version(name: &str, path: &Path, min: Version) -> Check {
    match run_capture(path, &["--version"]) {
        Ok(out) => match parse_version(&out) {
            Some(v) if v >= min => {
                Check::new(name, Status::Ok, format!("версия {v} (нужна ≥ {min})"))
            }
            Some(v) => Check::new(
                name,
                Status::Fail,
                format!("версия {v}, нужна ≥ {min}: обновите"),
            ),
            None => Check::new(
                name,
                Status::Fail,
                format!("не удалось разобрать версию: {}", out.trim()),
            ),
        },
        Err(e) => Check::new(name, Status::Fail, e.to_string()),
    }
}

/// krun — это либо отдельный бинарь `krun`, либо `crun` с `+LIBKRUN`.
fn check_krun(dirs: &[&Path], min: Version) -> Check {
    let name = "krun";
    if let Ok(path) = find_binary("krun", dirs) {
        return check_version(name, &path, min);
    }
    let Ok(crun) = find_binary("crun", dirs) else {
        return Check::new(
            name,
            Status::Fail,
            "не найдены ни `krun`, ни `crun` (пакет crun-krun)",
        );
    };
    match run_capture(&crun, &["--version"]) {
        Ok(out) if has_libkrun(&out) => check_version(name, &crun, min),
        Ok(_) => Check::new(
            name,
            Status::Fail,
            "crun собран без libkrun (нет +LIBKRUN): нужен пакет с krun",
        ),
        Err(e) => Check::new(name, Status::Fail, e.to_string()),
    }
}

fn check_kvm() -> Check {
    let kvm = PathBuf::from("/dev/kvm");
    // Реальное открытие, а не проверка прав: так видны и права, и отсутствие KVM.
    match OpenOptions::new().read(true).write(true).open(&kvm) {
        Ok(_) => Check::new("/dev/kvm", Status::Ok, "доступен на чтение и запись"),
        Err(e) => Check::new(
            "/dev/kvm",
            Status::Fail,
            format!("{e} (нужна группа kvm и поддержка виртуализации)"),
        ),
    }
}

fn check_rootless(podman: &Path) -> Check {
    // Шаблон Go: поля `.Host.Security.Rootless` и `.Host.CgroupsVersion` (проверить по версии podman).
    let fmt = "{{.Host.Security.Rootless}} {{.Host.CgroupsVersion}}";
    match run_capture(podman, &["info", "--format", fmt]) {
        Ok(out) => {
            let mut parts = out.split_whitespace();
            let rootless = parts.next() == Some("true");
            let cgroups = parts.next().unwrap_or("?");
            match (rootless, cgroups) {
                (true, "v2") => Check::new("rootless podman", Status::Ok, "rootless, cgroups v2"),
                (true, other) => Check::new(
                    "rootless podman",
                    Status::Warn,
                    format!("cgroups {other}, ожидалась v2"),
                ),
                (false, _) => Check::new(
                    "rootless podman",
                    Status::Fail,
                    "podman работает не в rootless-режиме",
                ),
            }
        }
        Err(e) => Check::new("rootless podman", Status::Fail, e.to_string()),
    }
}

fn check_selinux() -> Check {
    match std::fs::read_to_string("/sys/fs/selinux/enforce") {
        Ok(v) if v.trim() == "1" => Check::new(
            "SELinux",
            Status::Warn,
            "enforcing: для bind-монтирований может понадобиться `relabel` (осторожно: меняет метки на хосте)",
        ),
        _ => Check::new("SELinux", Status::Ok, "не в режиме enforcing"),
    }
}
