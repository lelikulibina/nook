//! Сборка полного списка аргументов podman из профиля.
//!
//! Что внутри: `build_run_args` собирает полную команду podman run без запуска
//! процесса. Базовый hardening задаётся здесь; аргументы монтирований и сети
//! делегируются профильным модулям.
//!
//! Чего здесь быть не должно: запуска процессов, чтения профилей и разбора CLI.
//! Для разрешения host-путей вызывающий код заранее создаёт Roots и передаёт
//! их явно — побочные эффекты остаются на границе команды.
//!
//! # Инварианты безопасности
//!
//! * Каждый аргумент — отдельный `OsString`; shell и склейка командных строк
//!   никогда не используются.
//! * Все флаги формируются из типизированных полей Profile; произвольная строка
//!   параметров Podman из профиля не принимается.
//! * --rm используется только для session; persistent-контейнеры создаёт
//!   lifecycle, используя те же конфигурационные аргументы.
//! * logs = default не добавляет флаг и сохраняет поведение Podman.
//!
//! # Ограничения
//!
//! Модуль строит только argv для run. Разделение persistent на create и start,
//! проверка меток и управление detach/exec принадлежат lifecycle и CLI.

use std::ffi::OsString;

use crate::error::Result;
use crate::mounts::{self, Roots};
use crate::network;
use crate::profile::{LifeMode, Logs, Profile};
use crate::runtime;

/// Строит полный argv команды podman run из профиля.
///
/// Первый элемент — подкоманда run; далее идут параметры контейнера, образ и
/// необязательная команда из профиля. Roots нужен для безопасного разрешения
/// bind-источников; сеть и остальные параметры строятся без побочных эффектов.
///
/// # Errors
///
/// Возвращает ошибку, если bind-источник не прошёл канонизацию и политику
/// безопасности в Roots.
///
/// # Security
///
/// Функция не принимает произвольные аргументы Podman из профиля. Команда
/// добавляется только как отдельные аргументы после имени образа.
///
/// # Пример
///
/// Результат можно передать в `Command::args` без промежуточной shell-строки.
pub fn build_run_args(profile: &Profile, roots: &Roots) -> Result<Vec<OsString>> {
    let mut args: Vec<OsString> = vec!["run".into()];

    if profile.mode == LifeMode::Session {
        args.push("--rm".into());
    }
    args.push("--name".into());
    args.push(profile.name.as_str().into());

    args.extend(runtime::build_args(profile.runtime, profile.network.mode));
    args.push("--label=managed-by=nook".into());
    if let Some(workdir) = &profile.workdir {
        args.push("--workdir".into());
        args.push(workdir.as_str().into());
    }

    for cap in &profile.security.cap_drop {
        args.push(format!("--cap-drop={cap}").into());
    }
    for cap in &profile.security.cap_add {
        args.push(format!("--cap-add={cap}").into());
    }
    if profile.security.no_new_privileges {
        args.push("--security-opt=no-new-privileges".into());
    }
    if profile.security.seccomp != "default" {
        args.push(format!("--security-opt=seccomp={}", profile.security.seccomp).into());
    }
    if let Some(userns) = &profile.security.userns {
        args.push(format!("--userns={userns}").into());
    }
    if profile.security.read_only_rootfs {
        args.push("--read-only".into());
    }

    args.push(format!("--memory={}", profile.resources.memory.bytes()).into());
    if let Some(cpus) = profile.resources.cpus {
        args.push(format!("--cpus={cpus}").into());
    }
    if let Some(pids) = profile.resources.pids_limit {
        args.push(format!("--pids-limit={pids}").into());
    }
    if let Some(memlock) = &profile.resources.memlock {
        args.push("--ulimit".into());
        args.push(format!("memlock={memlock}").into());
    }
    if let Some(shm_size) = profile.resources.shm_size {
        args.push(format!("--shm-size={}", shm_size.bytes()).into());
    }
    if let Some(stop_timeout) = profile.stop_timeout {
        args.push(format!("--stop-timeout={stop_timeout}").into());
    }

    if profile.interactive {
        args.push("--interactive".into());
        args.push("--tty".into());
    } else {
        args.push("--detach".into());
    }
    if profile.logs == Logs::None {
        args.push("--log-driver=none".into());
    }
    if let Some(entrypoint) = &profile.entrypoint {
        args.push("--entrypoint".into());
        args.push(entrypoint.into());
    }

    for device in &profile.devices {
        args.push("--device".into());
        args.push(device.into());
    }
    for (key, value) in &profile.environments {
        args.push(format!("--env={key}={value}").into());
    }

    args.extend(mounts::build_args(&profile.mounts, &profile.tmpfs, roots)?);
    args.extend(network::build_args(&profile.network));
    args.push(profile.image.clone().into());
    if let Some(command) = &profile.command {
        args.extend(command.iter().map(OsString::from));
    }

    Ok(args)
}
