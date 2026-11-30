//! Разбор командной строки и обработчики пользовательских подкоманд.
//!
//! Что внутри: определения clap-аргументов и тонкие обработчики show и doctor.
//! Бизнес-логика остаётся в профильных модулях: здесь только связываются
//! загрузка профиля, сборка argv и вывод результата.
//!
//! Чего здесь быть не должно: запуска Podman напрямую, проверок схемы профиля,
//! разрешения путей или самостоятельной реализации жизненного цикла.
//!
//! # Инварианты безопасности
//!
//! * Имя глобального профиля проверяется как `ProfileName` до построения пути:
//!   пользовательский аргумент не может содержать сегменты каталогов.
//! * `show` только печатает команду. Она не запускает Podman и не меняет состояние.
//! * `doctor` только читает состояние окружения.
//! * Аргументы экранируются по отдельности только для отображения копируемой
//!   команды; shell не запускается.
//!
//! # Объём
//!
//! На этом этапе доступны `nook show <profile>` и `nook doctor`. Команды запуска
//! и управления контейнерами подключаются в фазе жизненного цикла после
//! реализации `lifecycle`.

use std::ffi::OsStr;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use crate::command;
use crate::doctor::{self, Requirements};
use crate::error::{Error, Result};
use crate::mounts::Roots;
use crate::profile::{self, LifeMode, Logs, NetworkMode, ProfileName, Scope};

/// Аргументы командной строки nook.
#[derive(Debug, Parser)]
#[command(
    name = "nook",
    version,
    about = "Безопасный запуск Podman-контейнеров из профилей"
)]
struct Cli {
    /// Подкоманда.
    #[command(subcommand)]
    command: Commands,
}

/// Поддерживаемые на текущем этапе подкоманды.
#[derive(Debug, Subcommand)]
enum Commands {
    /// Показывает итоговую команду Podman без её выполнения.
    Show {
        /// Имя профиля из ~/.config/nook/profiles/<имя>.toml.
        #[arg(value_name = "PROFILE")]
        profile: String,
    },
    /// Проверяет наличие и базовую конфигурацию окружения.
    Doctor,
}

/// Разбирает CLI и выполняет выбранную подкоманду.
///
/// Для ошибок show печатает понятное сообщение в stderr и возвращает код 1.
/// Ошибки синтаксиса аргументов обрабатывает `clap` (код 2). Doctor возвращает
/// ненулевой код, если хотя бы одна обязательная проверка завершилась провалом.
///
/// # Пример
///
/// Бинарная точка входа вызывает только `nook::cli::run()`.
pub fn run() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Commands::Show { profile } => report(show(&profile)),
        Commands::Doctor => run_doctor(),
    }
}

/// Загружает глобальный профиль, собирает и печатает итоговый argv.
///
/// Файл профиля ищется только по проверенному имени в каталоге глобальных
/// профилей. Поддержка локального .nook.toml намеренно отложена до этапа
/// доверия к проектным профилям.
///
/// # Errors
///
/// Возвращает ошибку, если имя недопустимо, профиль недоступен или не прошёл
/// проверку, либо не удалось безопасно разрешить host-пути монтирований.
///
/// # Security
///
/// Не принимает произвольный путь от пользователя: это не позволяет подменить
/// область доверия и обойти ограничения локального профиля.
fn show(profile_name: &str) -> Result<()> {
    let name = ProfileName::try_from(profile_name.to_owned()).map_err(|reason| Error::Profile {
        what: profile_name.to_owned(),
        reason,
    })?;
    let path = profile::profiles_dir()?.join(format!("{}.toml", name.as_str()));
    let profile = profile::load(&path, Scope::Global)?;
    let roots = Roots::detect()?;
    let args = command::build_run_args(&profile, &roots)?;

    // Печатаем копируемую shell-команду, но никогда не передаём её shell.
    // Каждый аргумент экранируется отдельно, включая пробелы и одинарные кавычки.
    let mut display = vec!["podman".to_owned()];
    display.extend(
        args.iter()
            .map(|argument| display_argument(argument.as_os_str())),
    );
    println!("{}", display.join(" "));

    if profile.mode == LifeMode::Persistent {
        eprintln!(
            "примечание: для persistent-профиля показаны параметры контейнера; команды create/start сформирует lifecycle"
        );
    }
    if profile.network.mode == NetworkMode::Host {
        eprintln!("предупреждение: сеть host снимает сетевую изоляцию контейнера");
    }
    if profile.detach && profile.logs == Logs::None {
        eprintln!("предупреждение: detach вместе с logs = \"none\" не сохраняет вывод контейнера");
    }
    Ok(())
}

/// Выполняет проверки окружения и печатает построчный отчёт.
///
/// Код завершения 1 означает, что хотя бы одна обязательная проверка не прошла;
/// предупреждения сами по себе не считаются ошибкой.
fn run_doctor() -> ExitCode {
    let checks = doctor::run_checks(&Requirements::default());
    for check in &checks {
        println!("{check}");
    }
    if doctor::has_failures(&checks) {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

/// Печатает ошибку обработчика в stderr и преобразует её в код завершения.
fn report(result: Result<()>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("nook: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Преобразует аргумент в безопасное представление для диагностической команды.
///
/// UTF-8 значения заключаются в одинарные кавычки с POSIX-экранированием.
/// Нечитаемый как UTF-8 аргумент показывается через Debug: такой вывод нельзя
/// без потерь скопировать в shell, но он сохраняет видимое представление пути.
fn display_argument(argument: &OsStr) -> String {
    match argument.to_str() {
        Some(value) => format!("'{}'", value.replace('\'', "'\\''")),
        None => format!("{argument:?}"),
    }
}
