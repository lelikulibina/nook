# nook

Лаунчер podman-контейнеров из TOML-профилей с упором на безопасность и изоляцию через `krun`.

```
nook run <profile>      # запустить контейнер из профиля
nook show <profile>     # показать итоговую команду podman
nook doctor             # проверить окружение
```

Сокращённый вызов настраивается alias'ом: `alias rnk='nook run'`, затем `rnk <profile>`.

**Статус:** в разработке. Текущее состояние и план: [`docs/PROGRESS.md`](docs/PROGRESS.md),
[`AGENTS.md`](AGENTS.md).

## Разработка

```
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
cargo test -- --ignored   # интеграционные тесты, нужен rootless podman
```

Обзор архитектуры и таблица «куда вносить изменение» — в документации `src/lib.rs`
(`cargo doc --open`).
