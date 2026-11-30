//! Тесты детерминированной сборки аргументов Podman.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::ffi::OsString;

use nook::network;
use nook::profile::{self, Scope};

fn args_as_strings(args: &[OsString]) -> Vec<String> {
    args.iter()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect()
}

fn profile_with(network: &str) -> nook::profile::Profile {
    let text = format!(
        "name = \"app\"\nimage = \"alpine:3\"\nruntime = \"crun\"\n\
         [resources]\nmemory = \"4g\"\n{network}"
    );
    profile::parse(&text, Scope::Global).unwrap()
}

#[test]
fn network_none_is_explicitly_disabled() {
    let profile = profile_with("");
    assert_eq!(
        args_as_strings(&network::build_args(&profile.network)),
        ["--network=none"]
    );
}

#[test]
fn pasta_keeps_host_gateway_unmapped_and_adds_dns_and_ports() {
    let profile = profile_with(concat!(
        "[network]\n",
        "mode = \"pasta\"\n",
        "dns = [\"9.9.9.9\"]\n",
        "ports = [\"127.0.0.1:8080:80\"]\n",
    ));
    assert_eq!(
        args_as_strings(&network::build_args(&profile.network)),
        [
            "--network=pasta",
            "--dns=9.9.9.9",
            "-p",
            "127.0.0.1:8080:80"
        ]
    );
}

#[test]
fn bridge_joins_each_network_with_its_own_options() {
    let profile = profile_with(concat!(
        "[network]\n",
        "mode = \"bridge\"\n",
        "[[network.join]]\n",
        "name = \"build-net\"\n",
        "aliases = [\"builder\"]\n",
        "ip = \"10.77.10.5\"\n",
    ));
    assert_eq!(
        args_as_strings(&network::build_args(&profile.network)),
        ["--network", "build-net:alias=builder,ip=10.77.10.5"]
    );
}

#[test]
fn host_network_is_explicit() {
    let profile = profile_with("[network]\nmode = \"host\"\n");
    assert_eq!(
        args_as_strings(&network::build_args(&profile.network)),
        ["--network=host"]
    );
}
