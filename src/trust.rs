//! Доверие к локальным профилям проекта.
//!
//! Что внутри: канонизация пути .nook.toml, вычисление SHA-256 исходного текста,
//! безопасное хранение доверенных пар «абсолютный путь + хэш» и проверка этих
//! пар перед запуском.
//!
//! Чего здесь быть не должно: автоматического доверия при первом запуске,
//! разрешения host-сети для локального профиля или доступа контейнера к самому
//! хранилищу доверия.
//!
//! # Модель безопасности
//!
//! * Доверие привязано одновременно к каноническому пути и точным байтам файла.
//! * Изменение любого байта переводит запись в состояние Changed; для повторного
//!   доверия пользователь должен явно вызвать nook trust.
//! * Хранилище находится в ~/.local/state/nook, принадлежит текущему uid и
//!   недоступно группе и остальным.
//! * Запись выполняется через lock-файл и атомарную замену; символьные ссылки
//!   на профиль, каталог или файл хранилища отклоняются.

use std::collections::HashSet;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::lifecycle::profile_hash;
use crate::mounts;
use crate::profile::{self, Scope};

const STORE_FILE: &str = "trusted.toml";
const MAX_STORE_BYTES: u64 = 1024 * 1024;

/// Результат проверки доверия к локальному профилю.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustStatus {
    /// Путь и содержимое совпадают с явно подтверждённой записью.
    Trusted,
    /// Для этого пути ещё нет записи в хранилище.
    Untrusted,
    /// Путь известен, но содержимое изменилось после подтверждения.
    Changed,
}

/// Результат явного подтверждения локального профиля.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustOutcome {
    /// Профиль добавлен в хранилище впервые.
    Added,
    /// Существующая запись обновлена после изменения содержимого.
    Updated,
    /// Путь и содержимое уже были подтверждены.
    Unchanged,
}

/// Хранилище доверия в одном защищённом каталоге.
///
/// Публичный конструктор с явным каталогом нужен интеграционным тестам и
/// позволяет проверять формат/права без изменения пользовательского состояния.
/// Для приложения используется только `default_store`.
#[derive(Debug, Clone)]
pub struct TrustStore {
    path: PathBuf,
}

impl TrustStore {
    /// Открывает хранилище в уже существующем приватном каталоге.
    ///
    /// Каталог должен принадлежать текущему пользователю, не быть symlink и
    /// иметь права без доступа группы и остальных (обычно 0700).
    ///
    /// # Errors
    ///
    /// Если каталог отсутствует, является ссылкой, принадлежит другому uid
    /// или доступен другим пользователям.
    pub fn for_directory(directory: &Path) -> Result<Self> {
        let metadata = fs::symlink_metadata(directory)
            .map_err(|e| Error::io("не удалось проверить каталог хранилища доверия", e))?;
        if metadata.file_type().is_symlink() {
            return Err(Error::tool(
                "nook trust",
                "каталог хранилища доверия не может быть символической ссылкой",
            ));
        }
        let directory = directory
            .canonicalize()
            .map_err(|e| Error::io("не удалось канонизировать каталог доверия", e))?;
        validate_directory(&directory, current_uid()?, true)?;
        Ok(Self {
            path: directory.join(STORE_FILE),
        })
    }

    /// Создаёт или открывает стандартное пользовательское хранилище.
    ///
    /// Каталог создаётся с правами 0700 внутри ~/.local/state/nook.
    ///
    /// # Errors
    ///
    /// Если домашний каталог или один из его компонентов небезопасен,
    /// недоступен либо принадлежит другому пользователю.
    pub fn default_store() -> Result<Self> {
        let directory = default_directory(true)?.ok_or_else(|| {
            Error::tool("nook trust", "не удалось создать каталог хранилища доверия")
        })?;
        Self::for_directory(&directory)
    }

    /// Открывает стандартное хранилище, только если оно уже существует.
    fn existing_default() -> Result<Option<Self>> {
        default_directory(false)?
            .map(|directory| Self::for_directory(&directory))
            .transpose()
    }

    /// Явно подтверждает текущую версию локального профиля.
    ///
    /// Профиль должен называться .nook.toml, проходить схему `Scope::Local` и не
    /// быть доступным на запись группе/остальным. Существующая запись обновляется
    /// только по прямому вызову этой функции.
    ///
    /// # Errors
    ///
    /// Если путь не является обычным .nook.toml, профиль не проходит локальную
    /// схему, права файла небезопасны или хранилище недоступно.
    pub fn trust_profile(&self, profile_path: &Path) -> Result<TrustOutcome> {
        let canonical = canonical_profile_path(profile_path)?;
        profile::check_not_writable_by_others(&canonical)
            .map_err(|reason| Error::profile(canonical.display().to_string(), reason))?;
        let (_, source) = profile::load_with_source(&canonical, Scope::Local)?;
        let path = canonical
            .to_str()
            .ok_or_else(|| Error::profile(canonical.display().to_string(), "путь не UTF-8"))?
            .to_owned();
        let hash = profile_hash(source.as_bytes());

        let _lock = self.acquire_lock()?;
        let mut store = self.read_store()?;
        let outcome = match store.profiles.iter_mut().find(|entry| entry.path == path) {
            Some(entry) if entry.sha256 == hash => TrustOutcome::Unchanged,
            Some(entry) => {
                entry.sha256 = hash;
                TrustOutcome::Updated
            }
            None => {
                store.profiles.push(TrustedProfile { path, sha256: hash });
                TrustOutcome::Added
            }
        };
        if outcome != TrustOutcome::Unchanged {
            self.write_store(&store)?;
        }
        Ok(outcome)
    }

    /// Сверяет путь и исходный текст с ранее подтверждённой записью.
    ///
    /// source должен быть тем же текстом, из которого вызывающий код загрузил
    /// профиль. Благодаря этому выполняемая конфигурация и проверяемый хэш
    /// относятся к одному снимку файла.
    ///
    /// # Errors
    ///
    /// Если профиль или хранилище имеют небезопасные права, повреждён формат
    /// хранилища либо путь не является обычным .nook.toml.
    pub fn check_profile(&self, profile_path: &Path, source: &str) -> Result<TrustStatus> {
        let canonical = canonical_profile_path(profile_path)?;
        profile::check_not_writable_by_others(&canonical)
            .map_err(|reason| Error::profile(canonical.display().to_string(), reason))?;
        let path = canonical
            .to_str()
            .ok_or_else(|| Error::profile(canonical.display().to_string(), "путь не UTF-8"))?;
        let hash = profile_hash(source.as_bytes());
        let store = self.read_store()?;
        Ok(
            match store.profiles.iter().find(|entry| entry.path == path) {
                Some(entry) if entry.sha256 == hash => TrustStatus::Trusted,
                Some(_) => TrustStatus::Changed,
                None => TrustStatus::Untrusted,
            },
        )
    }

    /// Отклоняет запуск локального профиля, если он не подтверждён или изменён.
    ///
    /// # Errors
    ///
    /// Возвращает понятную ошибку с командой повторного подтверждения.
    pub fn require_profile(&self, profile_path: &Path, source: &str) -> Result<()> {
        match self.check_profile(profile_path, source)? {
            TrustStatus::Trusted => Ok(()),
            TrustStatus::Untrusted => Err(Error::tool(
                "nook run",
                format!(
                    "локальный профиль {} ещё не доверен; сначала выполните nook trust {}",
                    profile_path.display(),
                    profile_path.display()
                ),
            )),
            TrustStatus::Changed => Err(Error::tool(
                "nook run",
                format!(
                    "локальный профиль {} изменился после подтверждения; проверьте его и повторите nook trust {}",
                    profile_path.display(),
                    profile_path.display()
                ),
            )),
        }
    }

    /// Читает и проверяет файл хранилища.
    fn read_store(&self) -> Result<StoreFile> {
        let metadata = match fs::symlink_metadata(&self.path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(StoreFile::empty());
            }
            Err(error) => return Err(Error::io("не удалось проверить хранилище доверия", error)),
        };
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(Error::tool(
                "nook trust",
                "файл хранилища доверия должен быть обычным файлом, не symlink",
            ));
        }
        if metadata.uid() != current_uid()? || metadata.permissions().mode() & 0o077 != 0 {
            return Err(Error::tool(
                "nook trust",
                "trusted.toml должен принадлежать текущему пользователю и иметь права 0600",
            ));
        }
        if metadata.len() > MAX_STORE_BYTES {
            return Err(Error::tool(
                "nook trust",
                "trusted.toml превышает допустимый размер 1 MiB",
            ));
        }
        let text = fs::read_to_string(&self.path)
            .map_err(|e| Error::io("не удалось прочитать хранилище доверия", e))?;
        let store: StoreFile = toml::from_str(&text)
            .map_err(|e| Error::tool("nook trust", format!("повреждён trusted.toml: {e}")))?;
        validate_store(&store)?;
        Ok(store)
    }

    /// Атомарно записывает новое состояние хранилища.
    fn write_store(&self, store: &StoreFile) -> Result<()> {
        let content = toml::to_string_pretty(store).map_err(|e| {
            Error::tool(
                "nook trust",
                format!("не удалось сериализовать trusted.toml: {e}"),
            )
        })?;
        let directory = self.path.parent().ok_or_else(|| {
            Error::tool(
                "nook trust",
                "у файла хранилища отсутствует родительский каталог",
            )
        })?;
        let temporary = directory.join(format!(".trusted.toml.tmp-{}", std::process::id()));
        match fs::symlink_metadata(&temporary) {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
                return Err(Error::tool(
                    "nook trust",
                    "временный файл хранилища занят небезопасным объектом",
                ));
            }
            Ok(_) => fs::remove_file(&temporary)
                .map_err(|e| Error::io("не удалось удалить старый временный файл доверия", e))?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(Error::io(
                    "не удалось проверить временный файл доверия",
                    error,
                ));
            }
        }

        let mut options = OpenOptions::new();
        options.write(true).create_new(true).mode(0o600);
        let mut file = options
            .open(&temporary)
            .map_err(|e| Error::io("не удалось создать временный файл доверия", e))?;
        let write_result = (|| {
            file.write_all(content.as_bytes())
                .map_err(|e| Error::io("не удалось записать временный файл доверия", e))?;
            file.sync_all()
                .map_err(|e| Error::io("не удалось синхронизировать временный файл доверия", e))?;
            fs::rename(&temporary, &self.path)
                .map_err(|e| Error::io("не удалось атомарно обновить trusted.toml", e))?;
            File::open(directory)
                .and_then(|directory_file| directory_file.sync_all())
                .map_err(|e| Error::io("не удалось синхронизировать каталог доверия", e))?;
            Ok(())
        })();
        if write_result.is_err() {
            drop(fs::remove_file(&temporary));
        }
        write_result
    }

    /// Захватывает эксклюзивный lock на время обновления списка доверия.
    fn acquire_lock(&self) -> Result<LockGuard> {
        let lock_path = self.path.with_extension("toml.lock");
        let mut options = OpenOptions::new();
        options.write(true).create_new(true).mode(0o600);
        let file = options.open(&lock_path).map_err(|error| {
            if error.kind() == std::io::ErrorKind::AlreadyExists {
                Error::tool(
                    "nook trust",
                    "хранилище уже обновляется; если предыдущий процесс завершился аварийно, удалите trusted.toml.lock",
                )
            } else {
                Error::io("не удалось захватить блокировку хранилища доверия", error)
            }
        })?;
        if let Err(error) = file.sync_all() {
            drop(file);
            drop(fs::remove_file(&lock_path));
            return Err(Error::io(
                "не удалось синхронизировать lock-файл доверия",
                error,
            ));
        }
        Ok(LockGuard { path: lock_path })
    }
}

/// Удаляет lock-файл при штатном завершении операции.
struct LockGuard {
    path: PathBuf,
}

impl Drop for LockGuard {
    fn drop(&mut self) {
        drop(fs::remove_file(&self.path));
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StoreFile {
    version: u32,
    #[serde(default)]
    profiles: Vec<TrustedProfile>,
}

impl StoreFile {
    fn empty() -> Self {
        Self {
            version: 1,
            profiles: Vec::new(),
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TrustedProfile {
    path: String,
    sha256: String,
}

/// Проверяет версию, уникальность путей и формат хэшей перед использованием.
fn validate_store(store: &StoreFile) -> Result<()> {
    if store.version != 1 {
        return Err(Error::tool(
            "nook trust",
            format!("версия trusted.toml {} не поддерживается", store.version),
        ));
    }
    let mut paths = HashSet::new();
    for entry in &store.profiles {
        let path = Path::new(&entry.path);
        if !path.is_absolute()
            || path.file_name().and_then(|name| name.to_str()) != Some(".nook.toml")
        {
            return Err(Error::tool(
                "nook trust",
                "trusted.toml содержит некорректный путь профиля",
            ));
        }
        if !valid_hash(&entry.sha256) {
            return Err(Error::tool(
                "nook trust",
                "trusted.toml содержит некорректный SHA-256",
            ));
        }
        if !paths.insert(entry.path.as_str()) {
            return Err(Error::tool(
                "nook trust",
                "trusted.toml содержит повторяющийся путь профиля",
            ));
        }
    }
    Ok(())
}

/// Проверяет, что хэш имеет точный формат SHA-256 в нижнем регистре.
fn valid_hash(hash: &str) -> bool {
    hash.len() == 64
        && hash
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Проверяет обычный файл профиля и возвращает его канонический путь.
fn canonical_profile_path(path: &Path) -> Result<PathBuf> {
    let metadata = fs::symlink_metadata(path).map_err(|e| {
        Error::io(
            format!("не удалось проверить профиль {}", path.display()),
            e,
        )
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(Error::profile(
            path.display().to_string(),
            "локальный профиль должен быть обычным файлом, не symlink",
        ));
    }
    let canonical = path.canonicalize().map_err(|e| {
        Error::io(
            format!("не удалось канонизировать профиль {}", path.display()),
            e,
        )
    })?;
    if canonical.file_name().and_then(|name| name.to_str()) != Some(".nook.toml") {
        return Err(Error::profile(
            canonical.display().to_string(),
            "локальный профиль должен называться .nook.toml",
        ));
    }
    Ok(canonical)
}

/// Создаёт/проверяет ~/.local/state/nook; None означает, что каталог ещё отсутствует.
fn default_directory(create: bool) -> Result<Option<PathBuf>> {
    let home = mounts::home_dir_for_current_uid()?
        .canonicalize()
        .map_err(|e| Error::io("не удалось канонизировать домашний каталог", e))?;
    let uid = current_uid()?;
    validate_directory(&home, uid, false)?;

    let mut directory = home.clone();
    for (index, component) in [".local", "state", "nook"].iter().enumerate() {
        directory.push(component);
        match fs::symlink_metadata(&directory) {
            Ok(_) => validate_directory(&directory, uid, index == 2)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && create => {
                let mut builder = DirBuilder::new();
                builder.mode(0o700);
                builder.create(&directory).map_err(|e| {
                    Error::io(format!("не удалось создать {}", directory.display()), e)
                })?;
                validate_directory(&directory, uid, index == 2)?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(Error::io("не удалось проверить каталог доверия", error)),
        }
    }
    let canonical = directory
        .canonicalize()
        .map_err(|e| Error::io("не удалось канонизировать каталог доверия", e))?;
    if !canonical.starts_with(&home) {
        return Err(Error::tool(
            "nook trust",
            "каталог доверия должен находиться внутри домашнего каталога",
        ));
    }
    Ok(Some(canonical))
}

/// Проверяет владельца, тип и режим каталога.
fn validate_directory(path: &Path, uid: u32, private: bool) -> Result<()> {
    let metadata = fs::symlink_metadata(path).map_err(|e| {
        Error::io(
            format!("не удалось проверить каталог {}", path.display()),
            e,
        )
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(Error::tool(
            "nook trust",
            format!(
                "{} должен быть обычным каталогом, не symlink",
                path.display()
            ),
        ));
    }
    if metadata.uid() != uid || metadata.permissions().mode() & 0o022 != 0 {
        return Err(Error::tool(
            "nook trust",
            format!(
                "{} должен принадлежать текущему пользователю и не быть доступен на запись другим",
                path.display()
            ),
        ));
    }
    if private && metadata.permissions().mode() & 0o077 != 0 {
        return Err(Error::tool(
            "nook trust",
            format!("{} должен иметь права 0700", path.display()),
        ));
    }
    if metadata.permissions().mode() & 0o300 != 0o300 {
        return Err(Error::tool(
            "nook trust",
            format!(
                "{} должен быть доступен владельцу на чтение/запись/поиск",
                path.display()
            ),
        ));
    }
    Ok(())
}

/// Возвращает uid текущего процесса, не доверяя переменным окружения.
fn current_uid() -> Result<u32> {
    fs::metadata("/proc/self")
        .map(|metadata| metadata.uid())
        .map_err(|e| Error::io("не удалось определить uid процесса", e))
}

/// Открывает стандартное хранилище, если оно существует; иначе профиль не доверен.
///
/// # Errors
///
/// Если существующее хранилище повреждено, имеет небезопасные права или не
/// удаётся проверить путь/права локального профиля.
pub fn check_profile(profile_path: &Path, source: &str) -> Result<TrustStatus> {
    match TrustStore::existing_default()? {
        Some(store) => store.check_profile(profile_path, source),
        None => Ok(TrustStatus::Untrusted),
    }
}

/// Явно подтверждает локальный профиль в стандартном пользовательском хранилище.
///
/// # Errors
///
/// Если профиль не проходит локальную схему, имеет небезопасные права или
/// хранилище нельзя безопасно создать/обновить.
pub fn trust_profile(profile_path: &Path) -> Result<TrustOutcome> {
    TrustStore::default_store()?.trust_profile(profile_path)
}

/// Требует подтверждения локального профиля перед запуском.
///
/// # Errors
///
/// Если профиль не подтверждён, изменился после подтверждения или хранилище
/// доверия повреждено/недоступно.
pub fn require_profile(profile_path: &Path, source: &str) -> Result<()> {
    match check_profile(profile_path, source)? {
        TrustStatus::Trusted => Ok(()),
        TrustStatus::Untrusted => Err(Error::tool(
            "nook run",
            format!(
                "локальный профиль {} ещё не доверен; сначала выполните nook trust {}",
                profile_path.display(),
                profile_path.display()
            ),
        )),
        TrustStatus::Changed => Err(Error::tool(
            "nook run",
            format!(
                "локальный профиль {} изменился после подтверждения; проверьте его и повторите nook trust {}",
                profile_path.display(),
                profile_path.display()
            ),
        )),
    }
}
