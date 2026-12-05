//! Сборка аргументов, специфичных для OCI-runtime.
//!
//! Здесь находятся только параметры выбора runtime и его интеграции с сетью.
//! Остальные аргументы контейнера собираются в `command`.

use std::ffi::OsString;

use crate::profile::{NetworkMode, Runtime};

/// Формирует аргументы выбранного OCI-runtime и его специфичные настройки.
///
/// Для `krun` с сетями `pasta` и `bridge` автоматически включает passt
/// аннотацией `krun.use_passt=1`.
#[must_use]
pub fn build_args(runtime: Runtime, network: NetworkMode) -> Vec<OsString> {
    let runtime_name = match runtime {
        Runtime::Crun => "crun",
        Runtime::Krun => "krun",
    };
    let mut args = vec![format!("--runtime={runtime_name}").into()];

    if runtime == Runtime::Krun && matches!(network, NetworkMode::Pasta | NetworkMode::Bridge) {
        args.push("--annotation=krun.use_passt=1".into());
    }

    args
}
