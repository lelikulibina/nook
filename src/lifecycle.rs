//! Жизненный цикл контейнеров Podman.
//!
//! Что внутри: подготовка команд для persistent-контейнеров, проверка
//! принадлежности контейнера nook и координация create/start/stop/reset.
//! Сборка параметров контейнера делегируется модулю command, запуск процессов —
//! модулю podman.
//!
//! Чего здесь быть не должно: разбора TOML, построения сетевых или mount-флагов,
//! прямого вызова shell и обхода проверок владельца контейнера.
//!
//! # Инварианты безопасности
//!
//! * Контейнер с тем же именем, но без метки managed-by=nook, считается чужим.
//!   Его нельзя перезаписывать, останавливать или удалять.
//! * Для persistent проверяется SHA-256 исходного текста профиля. Изменение
//!   любого байта требует явного reset.
//! * Вызовы Podman получают отдельные аргументы, никогда не shell-строку.
//!
//! # Ограничения
//!
//! На первом подшаге реализованы чистые функции хэширования и подготовки argv
//! для create. Управление процессами добавляется следующим подшагом.

use std::ffi::{OsStr, OsString};

use sha2::{Digest, Sha256};

use crate::command;
use crate::error::{Error, Result};
use crate::mounts::Roots;
use crate::profile::{LifeMode, Profile};

/// Вычисляет SHA-256 точных байтов исходного файла профиля.
///
/// Хэш используется только для обнаружения изменения конфигурации persistent
/// контейнера; он не является подписью и не доказывает доверенность профиля.
///
/// # Пример
///
/// Для одинакового содержимого результат всегда одинаков:
/// `profile_hash(b"abc")` возвращает SHA-256 строки `abc`.
#[must_use]
pub fn profile_hash(source: &[u8]) -> String {
    format!("{:x}", Sha256::digest(source))
}

/// Строит аргументы podman create для persistent-профиля.
///
/// Основа берётся из общего сборщика команды, чтобы параметры безопасности,
/// ресурсов, сети и монтирований совпадали с run. Отличия жизненного цикла:
/// подкоманда меняется на create, --rm и --detach не передаются. Для
/// интерактивного persistent-контейнера сохраняются --interactive/--tty
/// (они понадобятся при start -ai); при detach = true эти флаги не нужны.
///
/// # Errors
///
/// Возвращает ошибку для session-профиля или если сборщик вернул неожиданную
/// первую команду вместо run.
///
/// # Security
///
/// Не принимает произвольные флаги Podman: все параметры получены из
/// проверенного Profile и безопасного сборщика command.
pub fn build_create_args(profile: &Profile, roots: &Roots) -> Result<Vec<OsString>> {
    if profile.mode != LifeMode::Persistent {
        return Err(Error::profile(
            profile.name.as_str(),
            "podman create предназначен только для mode = \"persistent\"",
        ));
    }

    let mut args = command::build_run_args(profile, roots)?;
    let Some(first) = args.first_mut() else {
        return Err(Error::tool("podman", "сборщик команды вернул пустой argv"));
    };
    if first != OsStr::new("run") {
        return Err(Error::tool(
            "podman",
            "сборщик команды вернул неожиданную подкоманду вместо run",
        ));
    }
    *first = "create".into();

    args.retain(|arg| arg != OsStr::new("--rm") && arg != OsStr::new("--detach"));
    if profile.detach {
        args.retain(|arg| arg != OsStr::new("--interactive") && arg != OsStr::new("--tty"));
    }
    Ok(args)
}
