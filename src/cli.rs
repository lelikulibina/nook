//! Разбор командной строки и обработчики пользовательских подкоманд.
//!
//! Что внутри: определения clap-аргументов и тонкие обработчики show, doctor,
//! run, list, stop, clean и reset. Бизнес-логика остаётся в профильных модулях:
//! здесь только связываются загрузка профиля, сборка argv и вывод результата.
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
//! Поддерживаются `nook show`, `nook doctor`, `nook run`, `nook list`,
//! `nook stop`, `nook clean` и `nook reset`. Локальные профили проекта
//! подключаются отдельно, после реализации проверки доверия.

use std::ffi::{OsStr, OsString};
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use crate::command;
use crate::doctor::{self, Requirements};
use crate::error::{Error, Result};
use crate::lifecycle;
use crate::mounts::Roots;
use crate::profile::{self, LifeMode, Logs, NetworkMode, Profile, ProfileName, Scope};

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
    /// Запускает контейнер по профилю.
    Run {
        /// Имя глобального профиля.
        #[arg(value_name = "PROFILE")]
        profile: String,
        /// Команда и аргументы, заменяющие CMD профиля (после --).
        #[arg(last = true, value_name = "COMMAND")]
        command: Vec<String>,
    },
    /// Показывает контейнеры, принадлежащие nook.
    List,
    /// Останавливает принадлежащий nook контейнер.
    Stop {
        /// Имя контейнера.
        #[arg(value_name = "NAME")]
        name: String,
    },
    /// Удаляет остановленные контейнеры nook.
    Clean,
    /// Пересоздаёт persistent-контейнер по текущему профилю.
    Reset {
        /// Имя глобального профиля.
        #[arg(value_name = "PROFILE")]
        profile: String,
    },
}

/// Разбирает CLI и выполняет выбранную подкоманду.
///
/// Ошибки обработчиков печатаются в stderr и возвращают код 1. Ошибки синтаксиса
/// аргументов обрабатывает `clap` (код 2). Doctor возвращает ненулевой код, если
/// хотя бы одна обязательная проверка завершилась провалом.
///
/// # Пример
///
/// Бинарная точка входа вызывает только `nook::cli::run()`.
pub fn run() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Commands::Show { profile } => report(show(&profile)),
        Commands::Doctor => run_doctor(),
        Commands::Run { profile, command } => report(run_profile(&profile, &command)),
        Commands::List => run_list(),
        Commands::Stop { name } => report(lifecycle::stop(&name)),
        Commands::Clean => run_clean(),
        Commands::Reset { profile } => report(reset_profile(&profile)),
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
    let (profile, source) = load_global_profile(profile_name)?;
    let roots = Roots::detect()?;
    if profile.mode == LifeMode::Persistent {
        let hash = lifecycle::profile_hash(source.as_bytes());
        let create_args = lifecycle::build_create_args(&profile, &roots, &hash)?;
        print_command(&create_args);

        let start_args = if profile.detach {
            vec![OsString::from("start"), profile.name.as_str().into()]
        } else {
            vec![
                OsString::from("start"),
                OsString::from("-ai"),
                profile.name.as_str().into(),
            ]
        };
        print_command(&start_args);
        eprintln!(
            "примечание: это план для нового persistent-контейнера; nook run сначала проверит метки существующего контейнера"
        );
    } else {
        let args = command::build_run_args(&profile, &roots)?;
        print_command(&args);
    }

    if profile.network.mode == NetworkMode::Host {
        eprintln!("предупреждение: сеть host снимает сетевую изоляцию контейнера");
    }
    if profile.detach && profile.logs == Logs::None {
        eprintln!("предупреждение: detach вместе с logs = \"none\" не сохраняет вывод контейнера");
    }
    Ok(())
}

/// Загружает глобальный профиль и сохраняет точный текст, из которого он разобран.
///
/// Имя проверяется до построения пути, поэтому пользовательский аргумент не
/// может выйти за пределы каталога профилей.
fn load_global_profile(profile_name: &str) -> Result<(Profile, String)> {
    let name = ProfileName::try_from(profile_name.to_owned()).map_err(|reason| Error::Profile {
        what: profile_name.to_owned(),
        reason,
    })?;
    let path = profile::profiles_dir()?.join(format!("{}.toml", name.as_str()));
    profile::load_with_source(&path, Scope::Global)
}

/// Запускает профиль, используя один и тот же снимок исходного текста для хэша.
///
/// Для persistent это исключает гонку между загрузкой профиля и вычислением
/// метки конфигурации.
fn run_profile(profile_name: &str, command: &[String]) -> Result<()> {
    let (profile, source) = load_global_profile(profile_name)?;
    let roots = Roots::detect()?;
    let command_override = (!command.is_empty()).then_some(command);
    lifecycle::run_with_command(&profile, &source, &roots, command_override)
}

/// Пересоздаёт persistent-контейнер по актуальному глобальному профилю.
fn reset_profile(profile_name: &str) -> Result<()> {
    let (profile, source) = load_global_profile(profile_name)?;
    let roots = Roots::detect()?;
    lifecycle::reset(&profile, &source, &roots)?;
    println!("контейнер {} пересоздан", profile.name.as_str());
    Ok(())
}

/// Печатает список контейнеров nook, включая понятное сообщение для пустого списка.
fn run_list() -> ExitCode {
    match lifecycle::list() {
        Ok(output) if output.trim().is_empty() => {
            println!("контейнеров nook нет");
            ExitCode::SUCCESS
        }
        Ok(output) => {
            print!("{output}");
            ExitCode::SUCCESS
        }
        Err(error) => report(Err(error)),
    }
}

/// Печатает результат очистки остановленных контейнеров nook.
fn run_clean() -> ExitCode {
    match lifecycle::clean() {
        Ok(output) if output.trim().is_empty() => {
            println!("остановленных контейнеров nook нет");
            ExitCode::SUCCESS
        }
        Ok(output) => {
            print!("{output}");
            ExitCode::SUCCESS
        }
        Err(error) => report(Err(error)),
    }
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

/// Печатает Podman-команду с POSIX-экранированием каждого аргумента.
fn print_command(args: &[OsString]) {
    let mut display = vec!["podman".to_owned()];
    display.extend(
        args.iter()
            .map(|argument| display_argument(argument.as_os_str())),
    );
    println!("{}", display.join(" "));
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
