//! Модель профиля (TOML), загрузка и проверки схемы.
//!
//! Что внутри: структуры профиля, newtype ([`ProfileName`], [`ByteSize`],
//! [`ContainerPath`]), чтение файла с проверкой прав и [`Profile::validate`].
//!
//! Чего здесь быть не должно: проверки путей хоста (это `mounts`, она требует
//! файловой системы) и сборки аргументов `podman` (это `command`).
//!
//! # Принципы
//!
//! * Любое неизвестное поле — ошибка (`deny_unknown_fields`): опечатка не должна
//!   молча отключать защиту.
//! * Значения по умолчанию: сеть `none`, интерактивный запуск, capabilities
//!   образа без автоматического сброса, монтирования только на чтение.
//! * Строки, которые попадут в аргументы `podman` (образ, пути в контейнере,
//!   имена), проверяются на символы, которые позволили бы внедрить лишние опции
//!   (запятая в `--mount`, ведущий `-` в имени образа).
//!
//! Формат и примеры: `docs/profiles.md`, `examples/profiles/`.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::error::{Error, Result};
use crate::{mounts, network};

/// Поддерживаемая версия схемы профиля.
pub const SUPPORTED_VERSION: u32 = 1;

// ---------------------------------------------------------------------------
// Типы значений
// ---------------------------------------------------------------------------

/// Откуда загружен профиль: от этого зависят допустимые возможности.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// Глобальный профиль из `~/.config/nook/profiles/` (доверенный).
    Global,
    /// Локальный профиль проекта (`.nook.toml`): права ограничены, например нельзя `host`-сеть.
    Local,
}

/// Имя профиля, оно же имя контейнера и DNS-имя в сети.
///
/// Метка RFC 1123: `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct ProfileName(String);

impl ProfileName {
    /// Имя как строка.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ProfileName {
    type Error = String;

    fn try_from(value: String) -> std::result::Result<Self, String> {
        let bytes = value.as_bytes();
        let edge_ok =
            |b: Option<&u8>| b.is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
        let valid = value.len() <= 63
            && edge_ok(bytes.first())
            && edge_ok(bytes.last())
            && bytes
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-');
        if valid {
            Ok(Self(value))
        } else {
            Err(format!(
                "недопустимое имя `{value}`: до 63 символов, строчные латинские буквы, цифры и `-`, \
                 начало и конец — буква или цифра"
            ))
        }
    }
}

/// Размер в байтах (`8g`, `512m`, `1024k`, `100000`).
///
/// Множители кратны 1024. Дробные значения не поддерживаются.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct ByteSize(u64);

impl ByteSize {
    /// Размер в байтах.
    #[must_use]
    pub const fn bytes(self) -> u64 {
        self.0
    }
}

impl TryFrom<String> for ByteSize {
    type Error = String;

    fn try_from(value: String) -> std::result::Result<Self, String> {
        let text = value.trim().to_ascii_lowercase();
        let digits_end = text
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(text.len());
        let (digits, suffix) = text.split_at(digits_end);
        let number: u64 = digits.parse().map_err(|_| {
            format!("недопустимый размер `{value}`: ожидалось целое число с суффиксом k, m, g, t")
        })?;
        let shift = match suffix {
            "" | "b" => 0,
            "k" | "kb" => 10,
            "m" | "mb" => 20,
            "g" | "gb" => 30,
            "t" | "tb" => 40,
            _ => {
                return Err(format!(
                    "недопустимый суффикс размера в `{value}`: допустимы k, m, g, t"
                ));
            }
        };
        number
            .checked_mul(1u64 << shift)
            .map(Self)
            .ok_or_else(|| format!("размер `{value}` слишком велик"))
    }
}

/// Абсолютный нормализованный путь внутри контейнера.
///
/// Запрещены `.`/`..`, пустые сегменты, запятая и двоеточие (они разделяют
/// опции в `--mount`/`--tmpfs`) и управляющие символы.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct ContainerPath(String);

impl ContainerPath {
    /// Путь как строка.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ContainerPath {
    type Error = String;

    fn try_from(value: String) -> std::result::Result<Self, String> {
        let bad = |why: &str| Err(format!("недопустимый путь в контейнере `{value}`: {why}"));
        let Some(rest) = value.strip_prefix('/') else {
            return bad("путь должен быть абсолютным");
        };
        if value
            .chars()
            .any(|c| c.is_control() || c == ',' || c == ':')
        {
            return bad("запрещены запятая, двоеточие и управляющие символы");
        }
        if rest.is_empty() {
            return bad("корень `/` использовать нельзя");
        }
        if rest
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        {
            return bad("путь должен быть нормализован (без `.`, `..`, `//` и завершающего `/`)");
        }
        Ok(Self(value))
    }
}

/// Абсолютный нормализованный путь рабочей директории внутри контейнера.
///
/// Корень `/` допустим: в отличие от mount destination он может быть WORKDIR.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct WorkdirPath(String);
impl WorkdirPath {
    /// Путь как строка.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl TryFrom<String> for WorkdirPath {
    type Error = String;
    fn try_from(value: String) -> std::result::Result<Self, String> {
        let bad = |why: &str| Err(format!("недопустимый workdir `{value}`: {why}"));
        let Some(rest) = value.strip_prefix('/') else {
            return bad("путь должен быть абсолютным");
        };
        if value.chars().any(char::is_control) {
            return bad("управляющие символы запрещены");
        }
        if !rest.is_empty()
            && rest
                .split('/')
                .any(|part| part.is_empty() || part == "." || part == "..")
        {
            return bad("путь должен быть нормализован (без `.`, `..`, `//` и завершающего `/`)");
        }
        Ok(Self(value))
    }
}

// ---------------------------------------------------------------------------
// Перечисления
// ---------------------------------------------------------------------------

/// OCI-рантайм контейнера. Автоматического отката с одного на другой нет.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Runtime {
    /// Изоляция на уровне KVM (libkrun).
    Krun,
    /// Обычный `crun`.
    Crun,
}

/// Режим жизни контейнера.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LifeMode {
    /// `run --rm`: контейнер удаляется при выходе (по умолчанию).
    #[default]
    Session,
    /// `create` один раз, затем `start -ai`: контейнер переиспользуется.
    Persistent,
}

/// Журнал контейнера.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Logs {
    /// Поведение podman по умолчанию (журнал пишется на диск).
    #[default]
    Default,
    /// `--log-driver=none`: журнал не пишется.
    None,
}

/// Режим сети.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkMode {
    /// Без сети (по умолчанию).
    #[default]
    None,
    /// `pasta` с изоляцией хоста.
    Pasta,
    /// Сеть хоста. Только для глобальных профилей.
    Host,
    /// Подключение к уже созданным сетям podman (`[[network.join]]`).
    Bridge,
}

/// Что делать с SELinux-метками смонтированного каталога.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Relabel {
    /// Не менять метки (по умолчанию).
    #[default]
    None,
    /// Общая метка (`z`): каталог можно использовать из нескольких контейнеров.
    Shared,
    /// Приватная метка (`Z`). Меняет метки реальных файлов на хосте.
    Private,
}

// ---------------------------------------------------------------------------
// Структуры профиля
// ---------------------------------------------------------------------------

/// Профиль контейнера.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    /// Версия схемы; если не указана, подразумевается текущая.
    pub version: Option<u32>,
    /// Имя профиля (и контейнера).
    pub name: ProfileName,
    /// Образ (лучше с `@sha256:`-дайджестом).
    pub image: String,
    /// OCI-рантайм.
    pub runtime: Runtime,
    /// Режим жизни.
    #[serde(default)]
    pub mode: LifeMode,
    /// Передать управление контейнеру (`-it`); по умолчанию `true`.
    #[serde(default = "default_interactive")]
    pub interactive: bool,
    /// Рабочая директория внутри контейнера (`--workdir`). Если не задана,
    /// используется WORKDIR, указанный в образе.
    #[serde(default)]
    pub workdir: Option<WorkdirPath>,
    /// Журнал контейнера.
    #[serde(default)]
    pub logs: Logs,
    /// Тайм-аут остановки контейнера в секундах (`--stop-timeout`).
    #[serde(default)]
    pub stop_timeout: Option<u32>,
    /// Замена `ENTRYPOINT` образа (один исполняемый путь).
    pub entrypoint: Option<String>,
    /// Аргументы после образа (иначе `CMD` образа).
    pub command: Option<Vec<String>>,
    /// Ресурсы.
    pub resources: Resources,
    /// Сеть.
    #[serde(default)]
    pub network: Network,
    /// Bind-монтирования.
    #[serde(default)]
    pub mounts: Vec<Mount>,
    /// Монтирования tmpfs.
    #[serde(default)]
    pub tmpfs: Vec<Tmpfs>,
    /// Устройства хоста, пробрасываемые через повторяющиеся аргументы `--device`.
    #[serde(default)]
    pub devices: Vec<String>,
    /// Переменные окружения контейнера; порядок аргументов детерминирован.
    #[serde(default)]
    pub environments: BTreeMap<String, String>,
    /// Параметры безопасности.
    #[serde(default)]
    pub security: Security,
}

fn default_interactive() -> bool {
    true
}

/// Лимиты ресурсов.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resources {
    /// Лимит памяти (включает tmpfs).
    pub memory: ByteSize,
    /// Число процессоров (может быть дробным).
    pub cpus: Option<f64>,
    /// Лимит числа процессов.
    pub pids_limit: Option<u32>,
    /// Мягкий и жёсткий лимиты заблокированной памяти (`--ulimit memlock`).
    #[serde(default)]
    pub memlock: Option<String>,
    /// Размер `/dev/shm` (`--shm-size`).
    #[serde(default)]
    pub shm_size: Option<String>,
}

/// Настройки сети.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Network {
    /// Режим (по умолчанию `none`).
    #[serde(default)]
    pub mode: NetworkMode,
    /// DNS-серверы (только `pasta` и `bridge`).
    #[serde(default)]
    pub dns: Vec<String>,
    /// Публикуемые порты в формате podman `[ip:][хост:]контейнер[/proto]` (только `pasta` и `bridge`).
    #[serde(default)]
    pub ports: Vec<String>,
    /// Сети podman для режима `bridge`.
    #[serde(default)]
    pub join: Vec<Join>,
}

/// Подключение к существующей сети podman.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Join {
    /// Имя сети (создаётся заранее `podman network create`).
    pub name: String,
    /// Дополнительные DNS-имена контейнера в этой сети.
    #[serde(default)]
    pub aliases: Vec<String>,
    /// Фиксированный IP-адрес в этой сети.
    pub ip: Option<String>,
}

/// Bind-монтирование.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mount {
    /// Путь на хосте: абсолютный либо с подстановкой `{pwd}`/`{home}` в начале.
    pub src: String,
    /// Путь в контейнере.
    pub dst: ContainerPath,
    /// Разрешить запись (по умолчанию только чтение).
    #[serde(default)]
    pub rw: bool,
    /// SELinux-метки (по умолчанию не менять).
    #[serde(default)]
    pub relabel: Relabel,
}

/// Монтирование tmpfs.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tmpfs {
    /// Путь в контейнере.
    pub dst: ContainerPath,
    /// Размер.
    pub size: ByteSize,
    /// Разрешить запуск программ (по умолчанию `noexec`).
    #[serde(default)]
    pub exec: bool,
}

/// Параметры безопасности.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Security {
    /// Отбрасываемые capabilities (по умолчанию пусто: capabilities образа сохраняются).
    pub cap_drop: Vec<String>,
    /// Добавляемые capabilities (ослабляет защиту, выводится в `show`).
    pub cap_add: Vec<String>,
    /// `no-new-privileges` (по умолчанию включено).
    pub no_new_privileges: bool,
    /// Корневая ФС только для чтения.
    pub read_only_rootfs: bool,
    /// Режим user namespace: `keep-id`, `auto`, `nomap` или `private`.
    /// Если не задан, Podman использует собственное поведение по умолчанию.
    pub userns: Option<String>,
    /// `default` или абсолютный путь к профилю seccomp.
    pub seccomp: String,
}

impl Default for Security {
    fn default() -> Self {
        Self {
            cap_drop: Vec::new(),
            cap_add: Vec::new(),
            no_new_privileges: true,
            read_only_rootfs: false,
            userns: None,
            seccomp: "default".to_owned(),
        }
    }
}

// ---------------------------------------------------------------------------
// Разбор и загрузка
// ---------------------------------------------------------------------------

/// Разбирает и проверяет профиль из текста TOML.
///
/// # Errors
///
/// [`Error::Profile`] при синтаксической ошибке, неизвестном поле или нарушении
/// правил схемы.
pub fn parse(text: &str, scope: Scope) -> Result<Profile> {
    let profile: Profile =
        toml::from_str(text).map_err(|e| Error::profile("(разбор TOML)", e.to_string()))?;
    profile.validate(scope)?;
    Ok(profile)
}

/// Читает и проверяет профиль из файла.
///
/// Для [`Scope::Global`] дополнительно проверяется, что файл и его каталог не
/// доступны на запись группе и остальным.
///
/// # Errors
///
/// [`Error::Io`], если файл не прочитан, и [`Error::Profile`] при ошибках
/// разбора, проверки схемы или прав.
pub fn load(path: &Path, scope: Scope) -> Result<Profile> {
    load_with_source(path, scope).map(|(profile, _)| profile)
}

/// Читает профиль и возвращает тот же исходный текст, который был проверен.
///
/// Нужен жизненному циклу persistent-контейнера: хэш метки должен относиться
/// к тем самым байтам, из которых построена конфигурация, иначе изменение файла
/// между двумя чтениями создаст ложное соответствие.
///
/// # Errors
///
/// Те же ошибки, что и у load: чтение, права доступа, разбор и проверка схемы.
///
/// # Security
///
/// Для глобального профиля выполняются те же проверки владельца и прав, что и
/// в load. Исходный текст возвращается без нормализации, поэтому хэш
/// отражает точное содержимое файла, включая комментарии и пробелы.
pub fn load_with_source(path: &Path, scope: Scope) -> Result<(Profile, String)> {
    let what = path.display().to_string();
    if scope == Scope::Global {
        check_not_writable_by_others(path).map_err(|reason| Error::profile(&what, reason))?;
        if let Some(dir) = path.parent() {
            check_not_writable_by_others(dir).map_err(|reason| Error::profile(&what, reason))?;
        }
    }
    let text = fs::read_to_string(path)
        .map_err(|e| Error::io(format!("не удалось прочитать профиль {what}"), e))?;
    let profile = parse(&text, scope).map_err(|e| match e {
        Error::Profile { reason, .. } => Error::profile(&what, reason),
        other => other,
    })?;
    Ok((profile, text))
}

/// Каталог глобальных профилей: `~/.config/nook/profiles`.
///
/// # Errors
///
/// Если не удалось определить домашний каталог (см. [`mounts::home_dir_for_current_uid`]).
pub fn profiles_dir() -> Result<PathBuf> {
    Ok(mounts::home_dir_for_current_uid()?.join(".config/nook/profiles"))
}

/// Проверяет, что путь не доступен на запись группе и остальным и принадлежит root или вам.
pub(crate) fn check_not_writable_by_others(path: &Path) -> std::result::Result<(), String> {
    let meta =
        fs::metadata(path).map_err(|e| format!("не удалось прочитать {}: {e}", path.display()))?;
    if meta.permissions().mode() & 0o022 != 0 {
        return Err(format!(
            "{} доступен на запись группе или остальным: выполните `chmod go-w`",
            path.display()
        ));
    }
    let own_uid = fs::metadata("/proc/self")
        .map_err(|e| format!("/proc/self: {e}"))?
        .uid();
    if meta.uid() != 0 && meta.uid() != own_uid {
        return Err(format!(
            "{} принадлежит другому пользователю",
            path.display()
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Проверки схемы
// ---------------------------------------------------------------------------

impl Profile {
    /// Проверяет профиль по правилам схемы (без обращения к файловой системе).
    ///
    /// # Errors
    ///
    /// [`Error::Profile`] с описанием первого найденного нарушения.
    pub fn validate(&self, scope: Scope) -> Result<()> {
        self.validate_basics()?;
        self.validate_resources_and_mounts()?;
        self.validate_security()?;
        self.validate_devices_and_environments()?;
        network::validate(&self.network, scope).map_err(|reason| self.invalid(reason))
    }

    fn invalid(&self, reason: impl Into<String>) -> Error {
        Error::profile(self.name.as_str(), reason)
    }

    fn validate_basics(&self) -> Result<()> {
        if let Some(version) = self.version {
            if version != SUPPORTED_VERSION {
                return Err(self.invalid(format!(
                    "версия схемы {version} не поддерживается (поддерживается {SUPPORTED_VERSION})"
                )));
            }
        }
        // Ведущий `-` превратил бы образ в опцию podman.
        if self.image.is_empty()
            || self.image.starts_with('-')
            || self
                .image
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(self.invalid(format!(
                "недопустимый образ `{}`: без пробелов, управляющих символов и ведущего `-`",
                self.image
            )));
        }
        if let Some(entrypoint) = &self.entrypoint {
            if entrypoint.is_empty() || entrypoint.contains('\0') {
                return Err(self.invalid("entrypoint не должен быть пустым"));
            }
        }
        if let Some(command) = &self.command {
            if command.iter().any(|arg| arg.contains('\0')) {
                return Err(self.invalid("command содержит нулевой байт"));
            }
        }
        Ok(())
    }

    fn validate_resources_and_mounts(&self) -> Result<()> {
        let memory = self.resources.memory.bytes();
        if memory == 0 {
            return Err(self.invalid("resources.memory должен быть больше нуля"));
        }
        if let Some(cpus) = self.resources.cpus {
            if !(cpus.is_finite() && cpus > 0.0) {
                return Err(self.invalid("resources.cpus должен быть положительным числом"));
            }
        }
        if self.resources.pids_limit == Some(0) {
            return Err(self.invalid("resources.pids_limit должен быть больше нуля"));
        }
        if let Some(memlock) = &self.resources.memlock {
            let valid_limit = |limit: &str| {
                limit == "-1"
                    || (!limit.is_empty()
                        && limit.bytes().all(|byte| byte.is_ascii_digit())
                        && limit.parse::<u64>().is_ok())
            };
            let valid = memlock.split_once(":").is_some_and(|(soft, hard)| {
                !hard.contains(":") && valid_limit(soft) && valid_limit(hard)
            });
            if !valid {
                return Err(self.invalid(
                    "resources.memlock должен иметь формат SOFT:HARD, где каждый лимит — неотрицательное целое число или -1",
                ));
            }
        }

        if let Some(shm_size) = &self.resources.shm_size {
            if shm_size.trim() != shm_size {
                return Err(self.invalid("resources.shm_size не должен содержать пробелы по краям"));
            }
            ByteSize::try_from(shm_size.clone()).map_err(|error| {
                self.invalid(format!("resources.shm_size: {error}"))
            })?;
        }

        // В krun tmpfs занимает RAM гостя, поэтому сумма должна помещаться в память.
        let mut tmpfs_total: u64 = 0;
        for tmpfs in &self.tmpfs {
            if tmpfs.size.bytes() == 0 {
                return Err(self.invalid(format!(
                    "tmpfs {}: размер должен быть больше нуля",
                    tmpfs.dst.as_str()
                )));
            }
            tmpfs_total = tmpfs_total.saturating_add(tmpfs.size.bytes());
        }
        if tmpfs_total >= memory {
            return Err(self.invalid(format!(
                "сумма размеров tmpfs ({tmpfs_total} байт) должна быть меньше resources.memory ({memory} байт)"
            )));
        }

        let mut seen: Vec<&str> = Vec::new();
        let destinations = self
            .mounts
            .iter()
            .map(|m| m.dst.as_str())
            .chain(self.tmpfs.iter().map(|t| t.dst.as_str()));
        for dst in destinations {
            if seen.contains(&dst) {
                return Err(self.invalid(format!("путь в контейнере `{dst}` указан несколько раз")));
            }
            seen.push(dst);
        }
        for mount in &self.mounts {
            if mount.src.is_empty() || mount.src.contains('\0') {
                return Err(self.invalid("mounts.src не должен быть пустым"));
            }
        }
        Ok(())
    }

    fn validate_devices_and_environments(&self) -> Result<()> {
        for device in &self.devices {
            let Some(relative) = device.strip_prefix("/dev/") else {
                return Err(self.invalid(format!(
                    "devices: путь `{device}` должен находиться внутри /dev"
                )));
            };
            if relative.is_empty()
                || device
                    .chars()
                    .any(|c| c.is_control() || c == ':' || c == ',')
                || relative
                    .split('/')
                    .any(|part| part.is_empty() || part == "." || part == "..")
            {
                return Err(self.invalid(format!(
                    "devices: недопустимый путь `{device}` (ожидается нормализованный путь внутри /dev без двоеточия, запятой и управляющих символов)"
                )));
            }
        }

        for (key, value) in &self.environments {
            let mut bytes = key.bytes();
            let first_valid = bytes
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_');
            if !first_valid
                || !bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
                || value.contains('\0')
            {
                return Err(self.invalid(format!(
                    "environments: недопустимая переменная `{key}`; имя должно соответствовать [A-Za-z_][A-Za-z0-9_]*, значение не должно содержать NUL"
                )));
            }
        }
        Ok(())
    }

    fn validate_security(&self) -> Result<()> {
        let sec = &self.security;
        for cap in sec.cap_drop.iter().chain(&sec.cap_add) {
            let valid = !cap.is_empty()
                && cap
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
            if !valid {
                return Err(self.invalid(format!(
                    "недопустимое имя capability `{cap}` (например, NET_ADMIN или ALL)"
                )));
            }
        }
        if let Some(userns) = sec.userns.as_deref() {
            if !["keep-id", "auto", "nomap", "private"].contains(&userns) {
                return Err(self.invalid(format!(
                    "security.userns `{userns}` не поддерживается (keep-id, auto, nomap, private)"
                )));
            }
        }
        let seccomp_ok = sec.seccomp == "default"
            || (Path::new(&sec.seccomp).is_absolute() && !sec.seccomp.contains(['\0', ',']));
        if !seccomp_ok {
            return Err(self.invalid(
                "security.seccomp: допустимы `default` или абсолютный путь к профилю (`unconfined` не поддерживается)",
            ));
        }
        Ok(())
    }
}
