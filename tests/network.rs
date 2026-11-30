//! Проверки преобразования декларативной сети в аргументы Podman.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::ffi::OsString;

use nook::network;
use nook::profile::{self, Scope};

fn parse_network(section: &str) -> profile::Profile {
    let source = format!(
        "name = \"network-test\"\n\
         image = \"alpine:3.20\"\n\
         runtime = \"crun\"\n\
         mode = \"session\"\n\
         [resources]\n\
         memory = \"64m\"\n\
         {section}"
    );
    profile::parse(&source, Scope::Global).unwrap()
}

fn strings(args: Vec<OsString>) -> Vec<String> {
    args.into_iter()
        .map(|argument| argument.into_string().unwrap())
        .collect()
}

#[test]
fn single_network_join_keeps_multiple_aliases_as_repeatable_flags() {
    let profile = parse_network(
        "[network]\n\
         mode = \"bridge\"\n\
         [[network.join]]\n\
         name = \"frontend\"\n\
         aliases = [\"web\", \"api\"]\n\
         ip = \"10.89.0.10\"\n",
    );

    assert_eq!(
        strings(network::build_args(&profile.network)),
        vec![
            "--network",
            "frontend:ip=10.89.0.10",
            "--network-alias",
            "web",
            "--network-alias",
            "api",
        ]
    );
}

#[test]
fn multiple_network_joins_keep_each_alias_scoped_to_its_network() {
    let profile = parse_network(
        "[network]\n\
         mode = \"bridge\"\n\
         [[network.join]]\n\
         name = \"frontend\"\n\
         aliases = [\"web\"]\n\
         [[network.join]]\n\
         name = \"backend\"\n\
         aliases = [\"api\"]\n",
    );

    assert_eq!(
        strings(network::build_args(&profile.network)),
        vec![
            "--network",
            "frontend:alias=web",
            "--network",
            "backend:alias=api",
        ]
    );
}

#[test]
fn multiple_aliases_on_one_of_several_networks_are_rejected() {
    let source = "[network]\n\
                  mode = \"bridge\"\n\
                  [[network.join]]\n\
                  name = \"frontend\"\n\
                  aliases = [\"web\", \"api\"]\n\
                  [[network.join]]\n\
                  name = \"backend\"\n";
    let source = format!(
        "name = \"network-test\"\n\
         image = \"alpine:3.20\"\n\
         runtime = \"crun\"\n\
         mode = \"session\"\n\
         [resources]\n\
         memory = \"64m\"\n\
         {source}"
    );

    assert!(profile::parse(&source, Scope::Global).is_err());
}
