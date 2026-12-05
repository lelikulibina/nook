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
        [
            "--network",
            "build-net:ip=10.77.10.5",
            "--network-alias",
            "builder",
        ]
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

#[test]
fn builds_complete_session_command_with_hardening_resources_and_overrides() {
    use nook::command::build_run_args;
    use nook::mounts::Roots;

    let root = std::env::temp_dir().join(format!("nook-command-{}", std::process::id()));
    let work = root.join("work");
    let home = root.join("home");
    std::fs::create_dir_all(&work).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    let roots = Roots::new(&work, &home).unwrap();
    let profile = profile::parse(
        concat!(
            "name = \"build-app\"\n",
            "image = \"alpine:3\"\n",
            "runtime = \"crun\"\n",
            "workdir = \"/workspace\"\n",
            "entrypoint = \"/bin/sh\"\n",
            "command = [\"-c\", \"make test\"]\n",
            "stop_timeout = 45\n",
            "[resources]\n",
            "memory = \"2g\"\n",
            "cpus = 2\n",
            "pids_limit = 512\n",
            "memlock = \"65536:131072\"\n",
            "shm_size = \"768m\"\n",
            "[security]\n",
            "[security]\n",
            "read_only_rootfs = true\n",
            "[network]\n",
            "mode = \"pasta\"\n",
            "[[tmpfs]]\n",
            "dst = \"/tmp\"\n",
            "size = \"64m\"\n",
        ),
        Scope::Global,
    )
    .unwrap();

    let actual = args_as_strings(&build_run_args(&profile, &roots).unwrap());
    assert_eq!(
        actual,
        [
            "run",
            "--rm",
            "--name",
            "build-app",
            "--runtime=crun",
            "--label=managed-by=nook",
            "--workdir",
            "/workspace",
            "--security-opt=no-new-privileges",
            "--read-only",
            "--memory=2147483648",
            "--cpus=2",
            "--pids-limit=512",
            "--ulimit",
            "memlock=65536:131072",
            "--shm-size=768m",
            "--stop-timeout=45",
            "--interactive",
            "--tty",
            "--entrypoint",
            "/bin/sh",
            "--tmpfs",
            "/tmp:rw,size=67108864,nosuid,nodev,noexec",
            "--network=pasta",
            "alpine:3",
            "-c",
            "make test",
        ]
    );
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn adds_each_device_and_environment_as_a_separate_podman_argument() {
    use nook::command::build_run_args;
    use nook::mounts::Roots;

    let root = std::env::temp_dir().join(format!("nook-command-devices-{}", std::process::id()));
    let work = root.join("work");
    let home = root.join("home");
    std::fs::create_dir_all(&work).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    let roots = Roots::new(&work, &home).unwrap();
    let profile = profile::parse(
        concat!(
            "name = \"device-app\"\n",
            "image = \"alpine:3\"\n",
            "runtime = \"crun\"\n",
            "devices = [\"/dev/kvm\", \"/dev/dri/renderD128\"]\n",
            "[resources]\n",
            "memory = \"2g\"\n",
            "[network]\n",
            "mode = \"none\"\n",
            "[environments]\n",
            "RUST_LOG = \"debug\"\n",
            "CARGO_HOME = \"/cache/cargo\"\n",
        ),
        Scope::Global,
    )
    .unwrap();

    let args = args_as_strings(&build_run_args(&profile, &roots).unwrap());
    let device = args.iter().position(|arg| arg == "--device").unwrap();
    assert_eq!(
        &args[device..device + 4],
        ["--device", "/dev/kvm", "--device", "/dev/dri/renderD128"]
    );
    assert!(args.contains(&"--network=none".to_owned()));
    assert!(args.contains(&"--env=RUST_LOG=debug".to_owned()));
    assert!(args.contains(&"--env=CARGO_HOME=/cache/cargo".to_owned()));

    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn runtime_module_builds_runtime_and_network_specific_arguments() {
    use nook::profile::{NetworkMode, Runtime};
    use nook::runtime::build_args;

    assert_eq!(
        args_as_strings(&build_args(Runtime::Krun, NetworkMode::Pasta)),
        ["--runtime=krun", "--annotation=krun.use_passt=1"]
    );
    assert_eq!(
        args_as_strings(&build_args(Runtime::Krun, NetworkMode::None)),
        ["--runtime=krun"]
    );
    assert_eq!(
        args_as_strings(&build_args(Runtime::Crun, NetworkMode::Bridge)),
        ["--runtime=crun"]
    );
}

#[test]
fn explicit_userns_is_forwarded_but_absence_is_not() {
    use nook::command::build_run_args;
    use nook::mounts::Roots;

    let root = std::env::temp_dir().join(format!("nook-userns-{}", std::process::id()));
    let work = root.join("work");
    let home = root.join("home");
    std::fs::create_dir_all(&work).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    let roots = Roots::new(&work, &home).unwrap();
    let profile = profile::parse(
        concat!(
            "name = \"userns-app\"\n",
            "image = \"alpine:3\"\n",
            "runtime = \"crun\"\n",
            "[resources]\n",
            "memory = \"2g\"\n",
            "[security]\n",
            "userns = \"keep-id\"\n",
        ),
        Scope::Global,
    )
    .unwrap();

    let args = args_as_strings(&build_run_args(&profile, &roots).unwrap());
    assert!(args.contains(&"--userns=keep-id".to_owned()));
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn logs_none_and_noninteractive_mode_are_explicit_but_default_logs_are_not() {
    use nook::command::build_run_args;
    use nook::mounts::Roots;

    let root = std::env::temp_dir().join(format!("nook-command-logs-{}", std::process::id()));
    let work = root.join("work");
    let home = root.join("home");
    std::fs::create_dir_all(&work).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    let roots = Roots::new(&work, &home).unwrap();
    let profile = profile::parse(
        concat!(
            "name = \"quiet-app\"\n",
            "image = \"alpine:3\"\n",
            "runtime = \"krun\"\n",
            "mode = \"persistent\"\n",
            "interactive = false\n",
            "logs = \"none\"\n",
            "[resources]\n",
            "memory = \"1g\"\n",
        ),
        Scope::Global,
    )
    .unwrap();
    let actual = args_as_strings(&build_run_args(&profile, &roots).unwrap());
    assert!(actual.contains(&"--detach".to_owned()));
    assert!(actual.contains(&"--log-driver=none".to_owned()));
    assert!(!actual.contains(&"--interactive".to_owned()));
    assert!(!actual.contains(&"--tty".to_owned()));
    assert!(!actual.contains(&"--rm".to_owned()));
    assert!(!actual.contains(&"--ulimit".to_owned()));
    assert!(!actual.iter().any(|arg| arg.starts_with("--shm-size=")));
    assert!(!actual.iter().any(|arg| arg.starts_with("--stop-timeout=")));
    std::fs::remove_dir_all(root).unwrap();
}

fn profile_with_runtime_and_network(runtime: &str, network: &str) -> nook::profile::Profile {
    let text = format!(
        concat!(
            "name = \"app\"\n",
            "image = \"alpine:3\"\n",
            "runtime = \"{}\"\n",
            "[resources]\n",
            "memory = \"4g\"\n",
            "[network]\n",
            "{}"
        ),
        runtime, network,
    );
    profile::parse(&text, Scope::Global).unwrap()
}

#[test]
fn krun_uses_passt_annotation_only_for_pasta_and_bridge_networks() {
    use nook::command::build_run_args;
    use nook::mounts::Roots;

    let root = std::env::temp_dir().join(format!("nook-runtime-network-{}", std::process::id()));
    let work = root.join("work");
    let home = root.join("home");
    std::fs::create_dir_all(&work).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    let roots = Roots::new(&work, &home).unwrap();

    let cases = [
        ("crun", "mode = \"none\"\n", false),
        ("crun", "mode = \"pasta\"\n", false),
        (
            "crun",
            "mode = \"bridge\"\n[[network.join]]\nname = \"test-net\"\n",
            false,
        ),
        ("crun", "mode = \"host\"\n", false),
        ("krun", "mode = \"none\"\n", false),
        ("krun", "mode = \"pasta\"\n", true),
        (
            "krun",
            "mode = \"bridge\"\n[[network.join]]\nname = \"test-net\"\n",
            true,
        ),
        ("krun", "mode = \"host\"\n", false),
    ];

    for (runtime, network, needs_annotation) in cases {
        let profile = profile_with_runtime_and_network(runtime, network);
        let args = args_as_strings(&build_run_args(&profile, &roots).unwrap());
        assert!(args.contains(&format!("--runtime={runtime}")));
        assert_eq!(
            args.contains(&"--annotation=krun.use_passt=1".to_owned()),
            needs_annotation,
            "runtime={runtime}, network={network}"
        );
    }

    std::fs::remove_dir_all(root).unwrap();
}
