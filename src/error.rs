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
}

#[allow(dead_code)] // конструкторы начинают использоваться с шага 2a
impl Error {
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
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Mount { .. } => None,
        }
    }
}
