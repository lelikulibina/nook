//! Правила режимов сети (`none`, `pasta`, `host`, `bridge`).
//!
//! Что внутри: проверка совместимости режима и полей ([`validate`]). Сборка
//! аргументов `--network`, `-p`, `--dns` добавляется на шаге 2b.
//!
//! Чего здесь быть не должно: проверки существования сетей podman (это `doctor`)
//! и создания сетей (вне объёма проекта: сети создаёт пользователь).
//!
//! # Правила
//!
//! * `bridge` требует хотя бы одну запись `[[network.join]]`; в остальных режимах
//!   `join` запрещён.
//! * `ports` и `dns` допустимы только для `pasta` и `bridge`.
//! * `host` разрешён только глобальным профилям ([`Scope::Global`]).
//! * Имена сетей в `join` не повторяются.

use std::ffi::OsString;
use std::net::IpAddr;

use crate::profile::{Join, Network, NetworkMode, Scope};

/// Проверяет настройки сети. Возвращает описание первого нарушения.
///
/// # Errors
///
/// Строка с объяснением, что исправить в секции `[network]`.
pub fn validate(net: &Network, scope: Scope) -> Result<(), String> {
    match net.mode {
        NetworkMode::Bridge => {
            if net.join.is_empty() {
                return Err(
                    "network.mode = \"bridge\" требует хотя бы одну запись [[network.join]]".into(),
                );
            }
            validate_joins(&net.join)?;
        }
        _ if !net.join.is_empty() => {
            return Err("[[network.join]] допустим только при network.mode = \"bridge\"".into());
        }
        _ => {}
    }

    if matches!(net.mode, NetworkMode::None | NetworkMode::Host)
        && !(net.ports.is_empty() && net.dns.is_empty())
    {
        return Err(
            "network.ports и network.dns допустимы только для режимов pasta и bridge".into(),
        );
    }
    if net.mode == NetworkMode::Host && scope != Scope::Global {
        return Err("network.mode = \"host\" разрешён только в глобальных профилях (~/.config/nook/profiles)".into());
    }

    for dns in &net.dns {
        dns.parse::<IpAddr>()
            .map_err(|_| format!("network.dns: `{dns}` не IP-адрес"))?;
    }
    net.ports.iter().try_for_each(|port| validate_port(port))
}

/// Строит аргументы Podman для уже проверенной конфигурации сети.
///
/// Для `pasta` не задаются дополнительные флаги: Podman сам включает
/// `--no-map-gw` и отключает автоматический проброс портов, если он не настроен.
#[must_use]
pub fn build_args(net: &Network) -> Vec<OsString> {
    let mut args = Vec::new();
    match net.mode {
        NetworkMode::None => args.push("--network=none".into()),
        NetworkMode::Pasta => args.push("--network=pasta".into()),
        NetworkMode::Host => args.push("--network=host".into()),
        NetworkMode::Bridge => match net.join.as_slice() {
            [join] => {
                let mut value = join.name.clone();
                if let Some(ip) = &join.ip {
                    value.push_str(":ip=");
                    value.push_str(ip);
                }
                args.push("--network".into());
                args.push(value.into());

                // --network-alias повторяем для каждого alias. Эта форма безопасна
                // для нескольких имён, поскольку профиль подключается ровно к одной сети.
                for alias in &join.aliases {
                    args.push("--network-alias".into());
                    args.push(alias.into());
                }
            }
            joins => {
                for join in joins {
                    let mut value = join.name.clone();
                    let mut options = Vec::new();
                    if let Some(alias) = join.aliases.first() {
                        options.push(format!("alias={alias}"));
                    }
                    if let Some(ip) = &join.ip {
                        options.push(format!("ip={ip}"));
                    }
                    if !options.is_empty() {
                        value.push(':');
                        value.push_str(&options.join(","));
                    }
                    args.push("--network".into());
                    args.push(value.into());
                }
            }
        },
    }
    for dns in &net.dns {
        args.push(format!("--dns={dns}").into());
    }
    for port in &net.ports {
        args.push("-p".into());
        args.push(port.into());
    }
    args
}

/// Имя сети или alias: как имена podman (латиница, цифры, `_`, `.`, `-`, начало — буква или цифра).
fn is_podman_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphanumeric())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

fn validate_joins(joins: &[Join]) -> Result<(), String> {
    let mut seen: Vec<&str> = Vec::new();
    for join in joins {
        if joins.len() > 1 && join.aliases.len() > 1 {
            return Err(format!(
                "network.join {}: при подключении нескольких сетей допускается не более одного alias на сеть",
                join.name
            ));
        }
        if !is_podman_name(&join.name) {
            return Err(format!(
                "network.join: недопустимое имя сети `{}`",
                join.name
            ));
        }
        if seen.contains(&join.name.as_str()) {
            return Err(format!(
                "network.join: сеть `{}` указана несколько раз",
                join.name
            ));
        }
        seen.push(&join.name);
        if let Some(alias) = join.aliases.iter().find(|a| !is_podman_name(a)) {
            return Err(format!(
                "network.join `{}`: недопустимый alias `{alias}`",
                join.name
            ));
        }
        if let Some(ip) = &join.ip {
            ip.parse::<IpAddr>()
                .map_err(|_| format!("network.join `{}`: ip `{ip}` не IP-адрес", join.name))?;
        }
    }
    Ok(())
}

/// Формат порта: `[ipv4:][хост:]контейнер[/tcp|udp|sctp]`.
///
/// IPv6 и диапазоны портов пока не поддерживаются (сообщение об ошибке это говорит).
fn validate_port(spec: &str) -> Result<(), String> {
    let bad = |why: &str| Err(format!("network.ports: `{spec}`: {why}"));
    let (addr_part, proto) = match spec.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (spec, None),
    };
    if proto.is_some_and(|p| !["tcp", "udp", "sctp"].contains(&p)) {
        return bad("протокол должен быть tcp, udp или sctp");
    }
    let segments: Vec<&str> = addr_part.split(':').collect();
    let (ip, ports) = match segments.as_slice() {
        [container] => (None, vec![*container]),
        [host, container] => (None, vec![*host, *container]),
        [ip, host, container] => (Some(*ip), vec![*host, *container]),
        _ => {
            return bad(
                "ожидался формат [ip:][хост:]контейнер[/proto] (IPv6 и диапазоны не поддерживаются)",
            );
        }
    };
    if let Some(ip) = ip {
        if ip.parse::<std::net::Ipv4Addr>().is_err() {
            return bad("ip должен быть адресом IPv4");
        }
    }
    if ports
        .iter()
        .any(|p| !matches!(p.parse::<u16>(), Ok(n) if n > 0))
    {
        return bad("порты должны быть числами от 1 до 65535");
    }
    Ok(())
}
