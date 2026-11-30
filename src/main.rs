//! Точка входа бинаря `nook`.
//!
//! Здесь нет логики: разбор командной строки и подкоманды живут в
//! [`nook::cli`]. Пока `cli` не реализован (см. `docs/PROGRESS.md`), бинарь
//! сообщает об этом и завершается с кодом 2.

use std::process::ExitCode;

fn main() -> ExitCode {
    eprintln!("nook: командная строка ещё не реализована, см. docs/PROGRESS.md");
    ExitCode::from(2)
}
