//! Единый тип ошибок `nook`.
//!
//! Что внутри: перечисление [`Error`] и псевдоним [`Result`]. Каждое сообщение
//! написано для пользователя и подсказывает, что исправить.
//!
//! Чего здесь быть не должно: логики проверок; здесь только описание ошибок.
//!
//! Реализовано средствами `std` (без `thiserror`), чтобы не тянуть зависимость
//! ради одного перечисления. Новые варианты добавляются по мере появления модулей.

use std::fmt;
use std::io;

/// Результат операций `nook`.
pub type Result<T> = std::result::Result<T, Error>;

/// Ошибка `nook`.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// Ошибка ввода-вывода с пояснением, что именно делали.
    Io {
        /// Что делала программа в момент ошибки.
        context: String,
        /// Исходная ошибка ОС.
        source: io::Error,
    },
    /// Путь монтирования отклонён политикой безопасности или записан неверно.
    Mount {
        /// Значение поля `src` из профиля.
        src: String,
        /// Почему путь отклонён и что исправить.
        reason: String,
    },
    /// Профиль не разобран или не прошёл проверки схемы.
    Profile {
        /// Имя профиля или путь к файлу.
        what: String,
        /// Что не так и что исправить.
        reason: String,
    },
    /// Внешняя программа (`podman`, `crun`, ...) не найдена, небезопасна или завершилась с ошибкой.
    Tool {
        /// Имя программы.
        name: String,
        /// Что пошло не так и что исправить.
        reason: String,
    },
}

impl Error {
    /// Создаёт ошибку профиля.
    pub(crate) fn profile(what: impl Into<String>, reason: impl Into<String>) -> Self {
        Self::Profile {
            what: what.into(),
            reason: reason.into(),
        }
    }

    /// Создаёт ошибку внешней программы.
    pub(crate) fn tool(name: impl Into<String>, reason: impl Into<String>) -> Self {
        Self::Tool {
            name: name.into(),
            reason: reason.into(),
        }
    }

    /// Создаёт ошибку ввода-вывода с пояснением.
    pub(crate) fn io(context: impl Into<String>, source: io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }

    /// Создаёт ошибку пути монтирования.
    pub(crate) fn mount(src: impl Into<String>, reason: impl Into<String>) -> Self {
        Self::Mount {
            src: src.into(),
            reason: reason.into(),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { context, source } => write!(f, "{context}: {source}"),
            Self::Mount { src, reason } => write!(f, "монтирование `{src}`: {reason}"),
            Self::Profile { what, reason } => write!(f, "профиль `{what}`: {reason}"),
            Self::Tool { name, reason } => write!(f, "{name}: {reason}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Mount { .. } | Self::Profile { .. } | Self::Tool { .. } => None,
        }
    }
}
