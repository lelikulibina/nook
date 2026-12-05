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
| 2b | `mounts.rs` (аргументы `--volume`/`--tmpfs`), `network.rs` (аргументы `--network`/`-p`/`--dns`), `command.rs`, `cli.rs` + `nook show`/`doctor`; `tests/command.rs` | done | `clap` подключён; сборка аргументов и CLI реализованы; CI `46377714241` — fmt, clippy, test, doc зелёные |
| 3 | `podman.rs`, `doctor.rs` (версии, KVM, `podman info`); `tests/doctor.rs` | done | 5 тестов (версии, `+LIBKRUN`, безопасный поиск бинарей). `run_checks` на реальном podman не запускался (его нет в среде разработки); подкоманда `nook doctor` подключена на шаге 2b |
| 4 | `lifecycle.rs`: `session`/`persistent`, `list`/`stop`/`clean`/`reset`; `tests/podman_integration.rs` | done | CLI, метки владения и SHA-256 реализованы; сценарии session auto-remove, persistent idempotency/tmpfs/hash drift и foreign-container guard добавлены как `#[ignore]`; CI `46377714241` зелёный, запуск требует rootless Podman и отложен до шага 6 |
| 5 | `trust.rs`; `tests/trust.rs` | done | `nook trust`, локальный `.nook.toml` для `show`/`run`/`reset`; путь + SHA-256, повторное подтверждение при изменении; CI `46380141035` — fmt, clippy, test, doc зелёные |
| 6 | Проверка krun и сети на реальной системе | blocked | Пользовательская проверка выявила необходимость `--annotation=krun.use_passt=1` для `krun` с `pasta` и `bridge`; nook добавляет её автоматически, матричный тест покрывает 8 сочетаний runtime/network. Остальные проверки krun/KVM и TSI ещё не зафиксированы. CI проверил rootless Podman + crun и все 9 интеграционных сценариев; runner использует Podman 4.9.3, ниже минимума 5.6. Подробности — `docs/open-questions.md` |
| 7 | Документация (`docs/profiles.md`), примеры, CI | todo | |
| Доп. | `security.userns` без неявного значения, `devices`, `environments`, `runtime` module | done | CI `47549395682`: `cargo fmt --check`, Clippy, `cargo test` и `cargo doc` завершились успешно |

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

Последние завершённые шаги: **0**, **2a**, **1**, **3**, **2b**, **4**, **5**. Текущий: **6** заблокирован до проверки krun/KVM и сетевой изоляции на целевой системе с поддерживаемой версией Podman. Шаг **7** не начинать до снятия блокера. Дополнительные настройки профиля (`security.userns`, `devices`, `environments`, `resources.memlock`, `resources.shm_size`, `stop_timeout`) реализованы; CI проверяет форматирование, Clippy, тесты и документацию.
