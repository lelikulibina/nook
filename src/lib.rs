//! `nook` — лаунчер podman-контейнеров из TOML-профилей.
//!
//! Это тонкая обёртка над `podman`: читает профиль, проверяет его, строит
//! аргументы `podman run/create` и запускает их без shell. Вся ценность — в
//! безопасной проверке профиля и путей, детерминированной сборке аргументов и
//! понятном жизненном цикле контейнера.
//!
//! # Архитектура
//!
//! Один crate: библиотека (этот файл) плюс тонкий бинарь `nook` (`main.rs`).
//!
//! | Модуль | Назначение |
//! |---|---|
//! | [`error`] | единый тип ошибок |
//! | [`profile`] | модель профиля, загрузка, проверки схемы |
//! | [`mounts`] | `{pwd}`/`{home}`, `canonicalize`, deny-list, аргументы монтирований |
//! | [`network`] | правила режимов сети и аргументы сети |
//! | [`runtime`] | аргументы OCI-runtime и его сетевые аннотации |
//! | [`command`] | сборка полного списка аргументов `podman` (чистая функция) |
//! | [`lifecycle`] | режимы `session` и `persistent`, `list`/`stop`/`clean`/`reset` |
//! | [`doctor`] | проверка окружения: бинари, версии, KVM, `podman info` |
//! | [`trust`] | доверие к локальным профилям проекта |
//! | [`podman`] | поиск `podman`, запуск процессов, `exec` без shell |
//! | [`cli`] | разбор командной строки и обработчики подкоманд |
//!
//! # Направление зависимостей
//!
//! ```text
//! main → cli → lifecycle → command → mounts
//!                   │           └──→ network
//!                   │           └──→ profile
//!                   ├──→ podman
//!                   └──→ trust → profile
//! doctor → podman
//! ```
//!
//! Нижние модули (`profile`, `mounts`, `network`) ничего не знают о процессах и
//! `cli`. Всё, что запускает процессы, находится в `podman`.
//!
//! # Куда вносить изменение
//!
//! | Задача | Где менять |
//! |---|---|
//! | Новое поле профиля | `profile` → `command` → `docs/profiles.md` → пример в `examples/` → тест |
//! | Новый режим сети | `network` → `docs/profiles.md` → тест `tests/command.rs` |
//! | Новое правило для путей | `mounts` → кейс в `tests/mounts.rs` |
//! | Новая проверка окружения | `doctor` |
//! | Новая подкоманда | `cli`, при необходимости `lifecycle` |
//! | Новый режим жизни контейнера | `profile` → `lifecycle` → `command` |
//!
//! Подробный план разработки и текущее состояние: `AGENTS.md` и `docs/PROGRESS.md`.

pub mod cli;
pub mod command;
pub mod doctor;
pub mod error;
pub mod lifecycle;
pub mod mounts;
pub mod network;
pub mod runtime;
pub mod podman;
pub mod profile;
pub mod trust;
