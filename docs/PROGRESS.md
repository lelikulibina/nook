# Журнал прогресса

Источник правды о состоянии разработки. Обновляется после каждого шага и коммитится вместе с кодом.
План и правила: [`AGENTS.md`](../AGENTS.md). Ветка работы: `dev-gpt`.

## Как продолжить после обрыва сессии

1. `git clone https://github.com/lelikulibina/nook && cd nook && git checkout dev-gpt`
2. Прочитать эту страницу и `AGENTS.md` (раздел «Протокол работы и возобновления»).
3. Взять первый шаг со статусом `todo` (или `blocked`, если блокер снят) из таблицы ниже.
4. Проверки: `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test && RUSTDOCFLAGS="-D warnings" cargo doc --no-deps`.

Коммиты шагов имеют префикс `step <ID>:`; `git log --oneline` показывает, что сделано.

## Шаги

| ID | Шаг | Статус | Примечание |
|---|---|---|---|
| 0 | Каркас: `Cargo.toml` без зависимостей, файлы `src/` с `//!`, `error.rs`, `AGENTS.md`, `README.md`, `docs/` | done | fmt, clippy, test, doc зелёные |
| 2a | `mounts.rs`: `{pwd}`/`{home}`, `canonicalize`, проверка вложенности, deny-list; `tests/mounts.rs` | done | 4 теста (принятие, 21 отклоняемый случай, pwd == home или `/`, разбор passwd); fmt, clippy, test, doc зелёные |
| 1 | `profile.rs`: модель профиля, загрузка, проверки схемы (+ правила сети в `network.rs`); `tests/profile.rs`; примеры в `examples/profiles/` | done | 8 тестов: примеры, безопасные значения по умолчанию, 22 отклоняемых профиля, `host` только в глобальных, права файла; fmt, clippy, test, doc зелёные |
| 2b | `mounts.rs` (аргументы `--volume`/`--tmpfs`), `network.rs` (аргументы `--network`/`-p`/`--dns`), `command.rs`, `cli.rs` + `nook show`/`doctor`; `tests/command.rs` | done | `clap` подключён; сборка аргументов и CLI реализованы; CI `c1f7f6f` — fmt, clippy, test, doc зелёные |
| 3 | `podman.rs`, `doctor.rs` (версии, KVM, `podman info`); `tests/doctor.rs` | done | 5 тестов (версии, `+LIBKRUN`, безопасный поиск бинарей). `run_checks` на реальном podman не запускался (его нет в среде разработки); подкоманда `nook doctor` подключается на шаге 2b вместе с `cli` |
| 4 | `lifecycle.rs`: `session`/`persistent`, `list`/`stop`/`clean`/`reset`; `tests/podman_integration.rs` | todo | зависит от шага 2b; интеграционные тесты нужен rootless podman |
| 5 | `trust.rs`; `tests/trust.rs` | todo | нужен `sha2` |
| 6 | Проверка krun и сети на реальной системе | todo | ручная работа, результат в `docs/open-questions.md` |
| 7 | Документация (`docs/profiles.md`), примеры, CI | todo | |

## Сборка с зависимостями

В среде разработки `index.crates.io` стоит в `no_proxy`, и cargo обходит прокси. Перед
`cargo add/fetch/build` нужно выполнить: `export no_proxy="localhost,127.0.0.1" NO_PROXY="localhost,127.0.0.1"`.

## Блокер (снят)

В первой сессии разработки `cargo` не мог скачивать крейты
(сетевой доступ для установки пакетов выключен в настройках аккаунта; `index.crates.io`
не резолвится). Поэтому всё, что требует `serde`, `toml`, `clap`, `sha2`, не собиралось и
не проверялось. Для продолжения шагов 1, 2b, 5 нужен доступ к crates.io (или заранее
подготовленный `vendor/`).

## Текущее состояние

Последние завершённые шаги: **0**, **2a**, **1**, **3**, **2b**. Следующий: **4** (`lifecycle`), затем **5** (`trust`).
