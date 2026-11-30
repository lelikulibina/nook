//! Разбор командной строки и обработчики пользовательских подкоманд.
//!
//! Что внутри: определения clap-аргументов и тонкие обработчики show, doctor,
//! run, list, stop, clean, reset и trust. Бизнес-логика остаётся в профильных
//! модулях: здесь только связываются загрузка профиля, проверка доверия,
//! сборка argv и вывод результата.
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
//! Поддерживаются глобальные профили по имени и локальный .nook.toml из cwd.
//! Для локального запуска требуется явное подтверждение через `nook trust`.
//! Управление контейнерами доступно через `run`, `list`, `stop`, `clean`
//! и `reset`; `show` печатает план без выполнения.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use crate::command;
use crate::doctor::{self, Requirements};
use crate::error::{Error, Result};
use crate::lifecycle;
use crate::mounts::Roots;
use crate::profile::{self, LifeMode, Logs, NetworkMode, Profile, ProfileName, Scope};
use crate::trust::{self, TrustOutcome, TrustStatus};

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
        /// Имя глобального профиля; без аргумента используется .nook.toml.
        #[arg(value_name = "PROFILE")]
        profile: Option<String>,
    },
    /// Проверяет наличие и базовую конфигурацию окружения.
    Doctor,
    /// Запускает контейнер по профилю.
    Run {
        /// Имя глобального профиля; без аргумента используется .nook.toml.
        #[arg(value_name = "PROFILE")]
        profile: Option<String>,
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
        /// Имя глобального профиля; без аргумента используется .nook.toml.
        #[arg(value_name = "PROFILE")]
        profile: Option<String>,
    },
    /// Явно подтверждает локальный профиль проекта.
    Trust {
        /// Путь к файлу .nook.toml.
        #[arg(value_name = "PATH")]
        path: PathBuf,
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
        Commands::Show { profile } => report(show(profile.as_deref())),
        Commands::Doctor => run_doctor(),
        Commands::Run { profile, command } => report(run_profile(profile.as_deref(), &command)),
        Commands::List => run_list(),
        Commands::Stop { name } => report(lifecycle::stop(&name)),
        Commands::Clean => run_clean(),
        Commands::Reset { profile } => report(reset_profile(profile.as_deref())),
        Commands::Trust { path } => report(run_trust(&path)),
    }
}

/// Загружает глобальный или локальный профиль и печатает план команд.
///
/// Локальный .nook.toml разрешается только в текущем каталоге. Его состояние
/// доверия отображается предупреждением, но для show подтверждение не требуется.
///
/// # Errors
///
/// Возвращает ошибку, если имя недопустимо, профиль недоступен или не прошёл
/// проверку, либо не удалось безопасно разрешить host-пути монтирований.
///
/// # Security
///
/// Для локального профиля используется только фиксированное имя .nook.toml в
/// cwd; его ограничения `Scope::Local` применяются до построения Podman argv.
fn show(profile_name: Option<&str>) -> Result<()> {
    let (profile, source, scope, path) = load_selected_profile(profile_name)?;
    let roots = Roots::detect()?;
    if profile.mode == LifeMode::Persistent {
        let hash = lifecycle::profile_hash(source.as_bytes());
        let create_args = lifecycle::build_create_args(&profile, &roots, &hash)?;
        print_command(&create_args);

        let start_args = if !profile.interactive {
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

    if matches!(scope, Scope::Local) {
        match trust::check_profile(&path, &source)? {
            TrustStatus::Trusted => {}
            TrustStatus::Untrusted => eprintln!(
                "предупреждение: локальный профиль ещё не доверен; выполните nook trust {}",
                path.display()
            ),
            TrustStatus::Changed => eprintln!(
                "предупреждение: локальный профиль изменился после подтверждения; проверьте его и выполните nook trust {}",
                path.display()
            ),
        }
    }
    if profile.network.mode == NetworkMode::Host {
        eprintln!("предупреждение: сеть host снимает сетевую изоляцию контейнера");
    }
    if !profile.interactive && profile.logs == Logs::None {
        eprintln!(
            "предупреждение: interactive = false вместе с logs = \"none\" не сохраняет вывод контейнера"
        );
    }
    Ok(())
}

/// Загружает глобальный профиль и сохраняет точный текст, из которого он разобран.
///
/// Имя проверяется до построения пути, поэтому пользовательский аргумент не
/// может выйти за пределы каталога профилей.
fn load_global_profile(profile_name: &str) -> Result<(Profile, String, PathBuf)> {
    let name = ProfileName::try_from(profile_name.to_owned()).map_err(|reason| Error::Profile {
        what: profile_name.to_owned(),
        reason,
    })?;
    let path = profile::profiles_dir()?.join(format!("{}.toml", name.as_str()));
    let (profile, source) = profile::load_with_source(&path, Scope::Global)?;
    Ok((profile, source, path))
}

/// Загружает глобальный профиль по имени или локальный .nook.toml из cwd.
fn load_selected_profile(profile_name: Option<&str>) -> Result<(Profile, String, Scope, PathBuf)> {
    if let Some(name) = profile_name {
        let (profile, source, path) = load_global_profile(name)?;
        Ok((profile, source, Scope::Global, path))
    } else {
        let path = std::env::current_dir()
            .map_err(|e| Error::io("не удалось определить текущий каталог", e))?
            .join(".nook.toml");
        let (profile, source) = profile::load_with_source(&path, Scope::Local)?;
        Ok((profile, source, Scope::Local, path))
    }
}
fn run_profile(profile_name: Option<&str>, command: &[String]) -> Result<()> {
    let (profile, source, scope, path) = load_selected_profile(profile_name)?;
    if matches!(scope, Scope::Local) {
        trust::require_profile(&path, &source)?;
    }
    let roots = Roots::detect()?;
    let command_override = (!command.is_empty()).then_some(command);
    lifecycle::run_with_command(&profile, &source, &roots, command_override)
}

/// Пересоздаёт persistent-контейнер по актуальному профилю.
fn reset_profile(profile_name: Option<&str>) -> Result<()> {
    let (profile, source, scope, path) = load_selected_profile(profile_name)?;
    if matches!(scope, Scope::Local) {
        trust::require_profile(&path, &source)?;
    }
    let roots = Roots::detect()?;
    lifecycle::reset(&profile, &source, &roots)?;
    println!("контейнер {} пересоздан", profile.name.as_str());
    Ok(())
}

/// Явно подтверждает локальный профиль и сообщает, была ли запись новой.
fn run_trust(path: &Path) -> Result<()> {
    let outcome = trust::trust_profile(path)?;
    match outcome {
        TrustOutcome::Added => println!("профиль {} добавлен в доверенные", path.display()),
        TrustOutcome::Updated => {
            println!(
                "доверие к профилю {} обновлено после изменения",
                path.display()
            );
        }
        TrustOutcome::Unchanged => {
            println!("профиль {} уже доверен без изменений", path.display());
        }
    }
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

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use super::{Cli, Commands};
    use clap::Parser;
    use std::path::PathBuf;

    #[test]
    fn run_without_profile_selects_local_project_profile() {
        let cli = Cli::try_parse_from(["nook", "run"]).unwrap();
        let Commands::Run { profile, command } = cli.command else {
            panic!("ожидалась подкоманда run");
        };

        assert_eq!(profile, None);
        assert_eq!(command, Vec::<String>::new());
    }

    #[test]
    fn run_captures_every_argument_after_double_dash() {
        let cli =
            Cli::try_parse_from(["nook", "run", "demo", "--", "sh", "-c", "printf hello"]).unwrap();
        let Commands::Run { profile, command } = cli.command else {
            panic!("ожидалась подкоманда run");
        };

        assert_eq!(profile.as_deref(), Some("demo"));
        assert_eq!(
            command,
            vec!["sh".to_owned(), "-c".to_owned(), "printf hello".to_owned()]
        );
    }

    #[test]
    fn run_without_profile_can_still_receive_command_after_double_dash() {
        let cli = Cli::try_parse_from(["nook", "run", "--", "sh", "-c", "echo ok"]).unwrap();
        let Commands::Run { profile, command } = cli.command else {
            panic!("ожидалась подкоманда run");
        };

        assert_eq!(profile, None);
        assert_eq!(
            command,
            vec!["sh".to_owned(), "-c".to_owned(), "echo ok".to_owned()]
        );
    }

    #[test]
    fn show_and_reset_without_profile_select_local_project_profile() {
        let show = Cli::try_parse_from(["nook", "show"]).unwrap();
        assert!(matches!(show.command, Commands::Show { profile: None }));

        let reset = Cli::try_parse_from(["nook", "reset"]).unwrap();
        assert!(matches!(reset.command, Commands::Reset { profile: None }));
    }

    #[test]
    fn trust_requires_a_path_argument() {
        let cli = Cli::try_parse_from(["nook", "trust", ".nook.toml"]).unwrap();
        let Commands::Trust { path } = cli.command else {
            panic!("ожидалась подкоманда trust");
        };

        assert_eq!(path, PathBuf::from(".nook.toml"));
    }
}
