//! Поиск внешних программ, запуск процессов и `exec` без shell.
//!
//! Что внутри: поиск бинаря в доверенных каталогах с проверкой владельца и прав,
//! запуск с захватом вывода, замена процесса через `exec`, очистка окружения.
//!
//! Чего здесь быть не должно: правил политики безопасности профиля (они в
//! `profile`, `mounts`, `network`).
//!
//! # Security
//!
//! * Бинарь ищется только в [`TRUSTED_DIRS`] по абсолютным путям, `$PATH` не
//!   используется: подмена `$PATH` не подсовывает чужую программу.
//! * Файл должен принадлежать root или текущему пользователю и не быть
//!   доступным на запись группе и остальным.
//! * Дочерний процесс получает только окружение из [`ENV_ALLOWLIST`] и
//!   фиксированный `PATH`. Shell не используется нигде.

use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use crate::error::{Error, Result};

/// Каталоги, в которых ищутся внешние программы (по порядку).
pub const TRUSTED_DIRS: &[&str] = &["/usr/bin", "/usr/local/bin", "/bin", "/usr/libexec/podman"];

/// Переменные окружения, которые передаются дочерним процессам.
///
/// Нужны rootless-podman для поиска сокетов и конфигурации; остальное отбрасывается.
pub const ENV_ALLOWLIST: &[&str] = &[
    "HOME",
    "XDG_RUNTIME_DIR",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "TERM",
    "LANG",
];

/// Фиксированный `PATH` для дочерних процессов (podman сам ищет `conmon`, `crun`).
const CHILD_PATH: &str = "/usr/bin:/bin";

/// Ищет программу `name` в каталогах `dirs` и проверяет её безопасность.
///
/// # Errors
///
/// [`Error::Tool`], если файл не найден ни в одном каталоге либо найденный файл
/// не исполняемый, принадлежит другому пользователю или доступен на запись
/// группе или остальным.
pub fn find_binary(name: &str, dirs: &[&Path]) -> Result<PathBuf> {
    let candidate = dirs
        .iter()
        .map(|dir| dir.join(name))
        .find(|path| path.is_file());
    let Some(path) = candidate else {
        let searched: Vec<_> = dirs.iter().map(|d| d.display().to_string()).collect();
        return Err(Error::tool(
            name,
            format!("не найден в доверенных каталогах: {}", searched.join(", ")),
        ));
    };
    check_binary_safe(name, &path)?;
    Ok(path)
}

/// Проверяет владельца и права файла программы.
fn check_binary_safe(name: &str, path: &Path) -> Result<()> {
    let meta = fs::metadata(path).map_err(|e| {
        Error::tool(
            name,
            format!("не удалось прочитать {}: {e}", path.display()),
        )
    })?;
    let mode = meta.permissions().mode();
    if mode & 0o111 == 0 {
        return Err(Error::tool(
            name,
            format!("{} не является исполняемым", path.display()),
        ));
    }
    if mode & 0o022 != 0 {
        return Err(Error::tool(
            name,
            format!(
                "{} доступен на запись группе или остальным (права {:o})",
                path.display(),
                mode & 0o777
            ),
        ));
    }
    let current_uid = fs::metadata("/proc/self")
        .map_err(|e| Error::io("/proc/self", e))?
        .uid();
    if meta.uid() != 0 && meta.uid() != current_uid {
        return Err(Error::tool(
            name,
            format!(
                "{} принадлежит пользователю {}, ожидался root или вы",
                path.display(),
                meta.uid()
            ),
        ));
    }
    Ok(())
}

/// Создаёт команду с очищенным окружением (см. [`ENV_ALLOWLIST`]).
fn clean_command(program: &Path) -> Command {
    let mut cmd = Command::new(program);
    cmd.env_clear();
    cmd.env("PATH", CHILD_PATH);
    for key in ENV_ALLOWLIST {
        if let Some(value) = std::env::var_os(key) {
            cmd.env(key, value);
        }
    }
    cmd
}

/// Запускает программу и возвращает её стандартный вывод.
///
/// # Errors
///
/// [`Error::Tool`], если программа не запустилась или завершилась с ненулевым
/// кодом (в сообщение попадает её stderr).
pub fn run_capture(program: &Path, args: &[&str]) -> Result<String> {
    let args: Vec<OsString> = args.iter().map(OsString::from).collect();
    let output = run_output(program, &args)?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(Error::tool(
            program.display().to_string(),
            format!("завершилась с кодом {}: {}", output.status, stderr.trim()),
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Запускает программу и возвращает полный результат, не интерпретируя код выхода.
///
/// Нужен операциям Podman, где ненулевой код является частью протокола
/// (например, container exists возвращает 1, когда контейнер отсутствует).
///
/// # Errors
///
/// Возвращает `Error::Tool` только если процесс не удалось запустить.
/// Ненулевой код выхода, stdout и stderr остаются в Output для вызывающего кода.
pub fn run_output(program: &Path, args: &[OsString]) -> Result<Output> {
    let name = program.display().to_string();
    clean_command(program)
        .args(args)
        .output()
        .map_err(|e| Error::tool(&name, format!("не удалось запустить: {e}")))
}

/// Заменяет текущий процесс программой `program` (без shell).
///
/// При успехе не возвращается. Если вернулась, значит замена не удалась, и
/// функция отдаёт ошибку.
#[must_use]
pub fn exec_replace(program: &Path, args: &[OsString]) -> Error {
    let source = clean_command(program).args(args).exec();
    Error::io(
        format!("не удалось выполнить {}", program.display()),
        source,
    )
}
