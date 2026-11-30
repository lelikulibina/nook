//! Жизненный цикл контейнеров Podman.
//!
//! Что внутри: session/persistent запуск, проверка принадлежности контейнера
//! nook, сверка SHA-256 конфигурации, а также list/stop/clean/reset.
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
//! * Для persistent проверяется SHA-256 точных байтов исходного текста профиля.
//!   Изменение любого байта требует явного reset.
//! * Вызовы Podman получают отдельные аргументы, никогда не shell-строку.
//! * clean использует только label-фильтр managed-by=nook и не трогает образы,
//!   сети или контейнеры других приложений.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::command;
use crate::error::{Error, Result};
use crate::mounts::Roots;
use crate::podman::{self, TRUSTED_DIRS, find_binary};
use crate::profile::{LifeMode, Profile, ProfileName};

/// Вычисляет SHA-256 точных байтов исходного файла профиля.
///
/// Хэш используется только для обнаружения изменения конфигурации persistent
/// контейнера; он не является подписью и не доказывает доверенность профиля.
///
/// # Пример
///
/// Для одинакового содержимого результат всегда одинаков: функция возвращает
/// SHA-256 строки abc для входных байтов abc.
#[must_use]
pub fn profile_hash(source: &[u8]) -> String {
    format!("{:x}", Sha256::digest(source))
}

/// Строит аргументы команды создания для persistent-профиля.
///
/// Основа берётся из общего сборщика команды, чтобы параметры безопасности,
/// ресурсов, сети и монтирований совпадали с обычным запуском. Отличия:
/// подкоманда меняется на create, флаги удаления и фонового запуска не передаются. Для
/// интерактивного persistent-контейнера сохраняются interactive/tty
/// (они понадобятся при start -ai); при interactive = false эти флаги не нужны.
///
/// # Errors
///
/// Возвращает ошибку для session-профиля или если сборщик вернул неожиданную
/// первую команду вместо run.
///
/// # Security
///
/// Не принимает произвольные флаги Podman: все параметры получены из
/// проверенного профиля и безопасного сборщика command.
pub fn build_create_args(profile: &Profile, roots: &Roots, hash: &str) -> Result<Vec<OsString>> {
    if profile.mode != LifeMode::Persistent {
        return Err(Error::profile(
            profile.name.as_str(),
            "podman create предназначен только для mode = \"persistent\"",
        ));
    }
    if hash.len() != 64
        || !hash
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(Error::profile(
            profile.name.as_str(),
            "хэш persistent-профиля должен быть 64 строчными шестнадцатеричными символами",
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
    if !profile.interactive {
        args.retain(|arg| arg != OsStr::new("--interactive") && arg != OsStr::new("--tty"));
    }

    // Образ расположен непосредственно перед необязательными CMD-аргументами.
    // Не ищем его по значению: оно может совпадать с именем контейнера,
    // entrypoint или одним из аргументов команды.
    let command_len = profile.command.as_ref().map_or(0, Vec::len);
    let Some(image_index) = args.len().checked_sub(command_len + 1) else {
        return Err(Error::tool(
            "podman",
            "не удалось определить позицию образа",
        ));
    };
    let image_arg = args.get(image_index).map(OsString::as_os_str);
    if image_arg != Some(OsStr::new(&profile.image)) {
        return Err(Error::tool(
            "podman",
            "аргумент образа не совпадает с проверенным профилем",
        ));
    }
    args.insert(
        image_index,
        format!("--label=nook.profile-hash={hash}").into(),
    );
    Ok(args)
}
/// Запускает контейнер в соответствии с режимом жизни профиля.
///
/// Для интерактивного session-запуска процесс nook заменяется Podman через
/// exec; при `interactive = false` функция возвращается после создания контейнера.
/// Persistent
/// сначала создаётся при отсутствии, а при повторном запуске проверяются метки.
///
/// # Errors
///
/// Ошибки поиска Podman, запуска процессов, проверки меток и изменения профиля.
/// Если интерактивный exec успешен, функция не возвращается.
///
/// # Security
///
/// Перед повторным использованием persistent-контейнера проверяются метки
/// managed-by и nook.profile-hash. Контейнер с чужой или отсутствующей меткой
/// не запускается и не удаляется.
pub fn run(profile: &Profile, source: &str, roots: &Roots) -> Result<()> {
    run_with_command(profile, source, roots, None)
}

/// Запускает профиль с необязательной заменой CMD из командной строки.
///
/// Для session замена действует только на текущий запуск. Для persistent её
/// можно передать только при первом create: у уже существующего контейнера
/// команда зафиксирована, поэтому override отклоняется с подсказкой reset.
///
/// # Errors
///
/// Те же ошибки, что и у run, а также отказ при попытке изменить команду уже
/// созданного persistent-контейнера.
pub fn run_with_command(
    profile: &Profile,
    source: &str,
    roots: &Roots,
    command_override: Option<&[String]>,
) -> Result<()> {
    let podman = podman_binary()?;
    match profile.mode {
        LifeMode::Session => {
            let mut effective = profile.clone();
            if let Some(command) = command_override.filter(|command| !command.is_empty()) {
                effective.command = Some(command.to_vec());
            }
            let args = command::build_run_args(&effective, roots)?;
            if !effective.interactive {
                let output = podman::run_output(&podman, &args)?;
                print_success_output(&podman, &output)?;
                Ok(())
            } else {
                Err(podman::exec_replace(&podman, &args))
            }
        }
        LifeMode::Persistent => {
            let hash = profile_hash(source.as_bytes());
            let already_exists = container_exists(&podman, profile.name.as_str())?;
            if already_exists {
                verify_managed(&podman, profile.name.as_str())?;
                if command_override.is_some_and(|command| !command.is_empty()) {
                    return Err(Error::tool(
                        "podman",
                        format!(
                            "команда persistent-контейнера уже зафиксирована; выполните nook reset {}",
                            profile.name.as_str()
                        ),
                    ));
                }
                verify_profile_hash(&podman, profile.name.as_str(), &hash)?;
                if container_running(&podman, profile.name.as_str())? {
                    if !profile.interactive {
                        println!("контейнер {} уже запущен", profile.name.as_str());
                        return Ok(());
                    }
                    let args = vec![OsString::from("attach"), profile.name.as_str().into()];
                    return Err(podman::exec_replace(&podman, &args));
                }
            } else {
                let mut effective = profile.clone();
                if let Some(command) = command_override.filter(|command| !command.is_empty()) {
                    effective.command = Some(command.to_vec());
                }
                create_persistent(&podman, &effective, roots, &hash)?;
            }

            if !profile.interactive {
                let output = podman::run_capture(&podman, &["start", profile.name.as_str()])?;
                print!("{output}");
                Ok(())
            } else {
                let args = vec![
                    OsString::from("start"),
                    OsString::from("-ai"),
                    profile.name.as_str().into(),
                ];
                Err(podman::exec_replace(&podman, &args))
            }
        }
    }
}
/// Выводит контейнеры, принадлежащие nook, вместе со статусом.
///
/// # Errors
///
/// Если Podman не найден или команда ps завершилась с ошибкой.
pub fn list() -> Result<String> {
    let podman = podman_binary()?;
    podman::run_capture(
        &podman,
        &[
            "ps",
            "--all",
            "--filter",
            "label=managed-by=nook",
            "--format",
            "{{.Names}} {{.Status}}",
        ],
    )
}

/// Останавливает контейнер только после проверки метки принадлежности.
///
/// # Errors
///
/// Если контейнер отсутствует, не принадлежит nook или Podman не смог его
/// остановить. Чужой контейнер никогда не передаётся команде stop.
pub fn stop(name: &str) -> Result<()> {
    let name = validated_name(name)?;
    let podman = podman_binary()?;
    if !container_exists(&podman, name.as_str())? {
        return Err(Error::tool(
            "podman",
            format!("контейнер «{}» не найден", name.as_str()),
        ));
    }
    verify_managed(&podman, name.as_str())?;
    podman::run_capture(&podman, &["stop", name.as_str()])?;
    Ok(())
}

/// Удаляет только остановленные контейнеры с меткой managed-by=nook.
///
/// Podman применяет фильтр на стороне хранилища: команда не перечисляет и не
/// удаляет контейнеры по именам, полученным из недоверенного вывода.
///
/// # Errors
///
/// Если Podman не найден или prune завершился с ошибкой.
pub fn clean() -> Result<String> {
    let podman = podman_binary()?;
    podman::run_capture(
        &podman,
        &[
            "container",
            "prune",
            "--filter",
            "label=managed-by=nook",
            "--force",
        ],
    )
}

/// Удаляет и заново создаёт persistent-контейнер, не запуская его.
///
/// Если контейнер с таким именем существует, перед rm проверяется метка
/// managed-by=nook. Хэш профиля намеренно не сверяется: reset как раз является
/// явным подтверждением пересоздания после изменения конфигурации.
///
/// # Errors
///
/// Если профиль не persistent, существующий контейнер чужой или Podman не
/// смог удалить/создать контейнер.
pub fn reset(profile: &Profile, source: &str, roots: &Roots) -> Result<()> {
    if profile.mode != LifeMode::Persistent {
        return Err(Error::profile(
            profile.name.as_str(),
            "nook reset применим только к mode = \"persistent\"",
        ));
    }
    let podman = podman_binary()?;
    let name = profile.name.as_str();
    if container_exists(&podman, name)? {
        verify_managed(&podman, name)?;
        podman::run_capture(&podman, &["rm", "--force", name])?;
    }
    let hash = profile_hash(source.as_bytes());
    create_persistent(&podman, profile, roots, &hash)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Внутренние операции Podman
// ---------------------------------------------------------------------------

/// Ищет Podman только в каталогах, которым доверяет podman-модуль.
fn podman_binary() -> Result<PathBuf> {
    let dirs: Vec<&Path> = TRUSTED_DIRS.iter().map(Path::new).collect();
    find_binary("podman", &dirs)
}

/// Разбирает специальный код возврата container exists.
///
/// Код 1 означает «контейнер отсутствует»; прочие ненулевые коды — ошибка
/// самого Podman или его хранилища.
fn container_exists(program: &Path, name: &str) -> Result<bool> {
    let args = vec![
        OsString::from("container"),
        OsString::from("exists"),
        name.into(),
    ];
    let output = podman::run_output(program, &args)?;
    match output.status.code() {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        _ => Err(Error::tool(
            "podman",
            format!(
                "container exists завершился с кодом {}: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            ),
        )),
    }
}

/// Проверяет состояние работающего контейнера через одно поле inspect.
fn container_running(program: &Path, name: &str) -> Result<bool> {
    let value = podman::run_capture(
        program,
        &[
            "container",
            "inspect",
            "--format",
            "{{.State.Running}}",
            name,
        ],
    )?;
    match value.trim() {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(Error::tool(
            "podman",
            format!("не удалось определить состояние контейнера «{name}»: {other}"),
        )),
    }
}

/// Проверяет метку managed-by и отклоняет чужой контейнер.
fn verify_managed(program: &Path, name: &str) -> Result<()> {
    let value = inspect_label(program, name, "managed-by")?;
    if value.trim() != "nook" {
        return Err(Error::tool(
            "podman",
            format!(
                "контейнер «{name}» не принадлежит nook (managed-by = «{}»); он не будет изменён",
                value.trim()
            ),
        ));
    }
    Ok(())
}

/// Проверяет, что persistent-контейнер создан из текущего текста профиля.
fn verify_profile_hash(program: &Path, name: &str, expected: &str) -> Result<()> {
    let actual = inspect_label(program, name, "nook.profile-hash")?;
    if actual.trim() != expected {
        return Err(Error::tool(
            "podman",
            format!(
                "конфигурация persistent-контейнера «{name}» изменилась; выполните nook reset {name}"
            ),
        ));
    }
    Ok(())
}

/// Читает одну метку через безопасный Go-template, не разбирая общий вывод inspect.
fn inspect_label(program: &Path, name: &str, key: &str) -> Result<String> {
    let template = format!("{{{{ index .Config.Labels \"{key}\" }}}}");
    podman::run_capture(
        program,
        &["container", "inspect", "--format", &template, name],
    )
}

/// Создаёт persistent-контейнер и добавляет хэш перед аргументом образа.
fn create_persistent(program: &Path, profile: &Profile, roots: &Roots, hash: &str) -> Result<()> {
    let args = build_create_args(profile, roots, hash)?;
    let output = podman::run_output(program, &args)?;
    ensure_success(program, &output)
}
/// Проверяет код завершения и возвращает понятную ошибку при неудаче.
fn ensure_success(program: &Path, output: &std::process::Output) -> Result<()> {
    if output.status.success() {
        Ok(())
    } else {
        Err(Error::tool(
            program.display().to_string(),
            format!(
                "завершилась с кодом {}: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            ),
        ))
    }
}

/// Печатает stdout успешной команды, обычно идентификатор созданного контейнера.
fn print_success_output(program: &Path, output: &std::process::Output) -> Result<()> {
    ensure_success(program, output)?;
    print!("{}", String::from_utf8_lossy(&output.stdout));
    Ok(())
}

/// Проверяет имя контейнера теми же правилами, что и имя профиля.
fn validated_name(name: &str) -> Result<ProfileName> {
    ProfileName::try_from(name.to_owned()).map_err(|reason| Error::profile(name, reason))
}
