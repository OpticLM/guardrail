#![cfg(windows)]

use std::ffi::{OsStr, OsString};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};
use std::{env, fs, process};

use guardrail_core::FsAccess::{
    ExecuteAllow, ExecuteDeny, ReadAllow, ReadDeny, WriteAllow, WriteDeny,
};
use guardrail_core::{
    Backend, Error, FsAccess, FsRight, NetworkPolicy, SandboxCommand, SandboxConfig, StdioMode,
};
use guardrail_windows::ProcessContainerBackend;

const PROBE: &str = env!("CARGO_BIN_EXE_guardrail-windows-probe");

#[test]
fn a_machine_without_process_containers_is_refused() {
    let built = ProcessContainerBackend::new(SandboxConfig::default());
    match ProcessContainerBackend::probe_support() {
        Ok(()) => assert!(built.is_ok()),
        Err(err) => {
            assert!(matches!(err, Error::Unsupported(_)), "{err}");
            assert!(matches!(built, Err(Error::Unsupported(_))));
        }
    }
}

#[test]
fn the_options_of_the_appcontainer_are_refused() {
    let none = SandboxConfig::default;
    for (option, config) in [
        (
            "windows_cache_namespace",
            SandboxConfig {
                windows_cache_namespace: Some("name".into()),
                ..none()
            },
        ),
        (
            "windows_com",
            SandboxConfig {
                windows_com: true,
                ..none()
            },
        ),
        (
            "windows_instrumentation",
            SandboxConfig {
                windows_instrumentation: true,
                ..none()
            },
        ),
        (
            "windows_skip_ungranted",
            SandboxConfig {
                windows_skip_ungranted: true,
                ..none()
            },
        ),
    ] {
        let refusal = ProcessContainerBackend::new(config).err().unwrap();
        assert!(matches!(refusal, Error::Unsupported(_)), "{refusal}");
        assert!(refusal.to_string().contains(option), "{refusal}");
    }
}

#[test]
#[ignore = "needs a Windows 11 with process containers"]
fn a_policy_cannot_be_weakened_to_what_can_be_expressed() {
    let dir = TempDir::new();
    let refusal = ProcessContainerBackend::new(config([ReadAllow(dir.path())]))
        .err()
        .unwrap();
    assert!(matches!(refusal, Error::Unsupported(_)), "{refusal}");
}

#[test]
#[ignore = "needs a Windows 11 with process containers"]
fn a_child_has_the_access_that_the_policy_explains() {
    let work = TempDir::new();
    let outside = TempDir::new();
    let [tools, secret] = ["tools", "secret"].map(|name| work.path().join(name));
    let open = secret.join("open");
    let dirs = [work.path(), tools.clone(), secret.clone(), open.clone()];
    for dir in dirs.iter().chain([&outside.path()]) {
        fs::create_dir_all(dir).unwrap();
        fs::copy(PROBE, dir.join("program.exe")).unwrap();
    }

    let mut rules = all(&work.path());
    rules.push(WriteDeny(tools));
    rules.extend(none(&secret));
    rules.extend(all(&open));
    let backend = ProcessContainerBackend::new(config(rules)).unwrap();

    let mut seen = [false; 2];
    for dir in dirs.iter().chain([&outside.path()]) {
        let file = dir.join("program.exe");
        for (right, operation) in [
            (FsRight::Read, "read-file"),
            (FsRight::Execute, "execute-file"),
            (FsRight::Write, "overwrite-file"),
            (FsRight::Write, "delete-file"),
        ] {
            let allowed = backend.explain(&file, right).unwrap().allowed;
            let operands = [operation.as_ref(), file.as_os_str()];
            assert_eq!(probe(&backend, operands), allowed, "{operation} {file:?}");
            seen[usize::from(allowed)] = true;
        }
    }
    assert_eq!(seen, [true; 2]);
}

#[test]
#[ignore = "needs a Windows 11 with process containers"]
fn a_rule_holds_for_what_comes_later() {
    let [work, elsewhere] = [TempDir::new(), TempDir::new()];
    let secret = work.path().join("secret");
    fs::create_dir(&secret).unwrap();
    let mut rules = all(&work.path());
    rules.extend(none(&secret));
    let backend = ProcessContainerBackend::new(config(rules)).unwrap();

    let private = elsewhere.path().join("file.txt");
    fs::write(&private, "").unwrap();
    icacls(&private, &["/inheritance:r", "/grant:r", "*S-1-3-4:F"]);
    let [moved, late] = [work.path().join("file.txt"), secret.join("file.txt")];
    fs::copy(&private, &late).unwrap();
    fs::rename(&private, &moved).unwrap();

    assert!(probe(&backend, ["read-file".as_ref(), moved.as_os_str()]));
    assert!(!probe(&backend, ["read-file".as_ref(), late.as_os_str()]));
    let into_secret = secret.join("moved.txt");
    let operands = [
        "rename-file".as_ref(),
        moved.as_os_str(),
        into_secret.as_ref(),
    ];
    assert!(!probe(&backend, operands));
}

#[test]
#[ignore = "needs a Windows 11 with process containers"]
fn a_path_that_windows_opens_to_every_appcontainer_can_be_denied() {
    let file = PathBuf::from(env::var_os("SystemRoot").unwrap()).join("win.ini");
    for (rules, allowed) in [(vec![], true), (none(&file), false)] {
        let backend = ProcessContainerBackend::new(config(rules)).unwrap();
        let read = probe(&backend, ["read-file".as_ref(), file.as_os_str()]);
        assert_eq!(read, allowed);
    }
}

#[test]
#[ignore = "needs a Windows 11 with process containers"]
fn the_root_of_a_drive_can_be_opened_to_read() {
    let [work, outside] = [TempDir::new(), TempDir::new()];
    let [inside, outside] = [&work, &outside].map(|dir| dir.path().join("file.txt"));
    fs::write(&outside, "").unwrap();
    let root = work.path().ancestors().last().unwrap().to_owned();
    let mut rules = vec![ReadAllow(root.clone()), ExecuteAllow(root)];
    rules.extend(all(&work.path()));
    let backend = ProcessContainerBackend::new(config(rules)).unwrap();

    let outcomes = [
        ("write-file", &inside),
        ("read-file", &outside),
        ("write-file", &outside),
    ]
    .map(|(operation, file)| probe(&backend, [operation.as_ref(), file.as_os_str()]));
    assert_eq!(outcomes, [true, true, false]);
}

#[test]
#[ignore = "needs a Windows 11 with process containers"]
fn a_container_leaves_nothing_behind() {
    let work = TempDir::new();
    let file = work.path().join("file.txt");
    fs::write(&file, "").unwrap();
    let permissions = || [work.path(), file.clone()].map(|path| icacls(&path, &[]));
    let before = permissions();

    let backend = ProcessContainerBackend::new(config(all(&work.path()))).unwrap();
    let mut command = SandboxCommand::new(PROBE);
    command.args = ["echo-env", "LOCALAPPDATA"].map(Into::into).to_vec();
    command.stdout = StdioMode::Piped;
    let mut child = backend.spawn(command).unwrap();
    let mut state = String::new();
    child
        .take_stdout()
        .unwrap()
        .read_to_string(&mut state)
        .unwrap();
    let state = Path::new(&state);

    // It is there for as long as either of the two is.
    drop(backend);
    assert!(state.is_dir(), "{state:?}");
    drop(child);
    assert!(!state.parent().unwrap().exists(), "{state:?}");
    assert_eq!(permissions(), before);
}

#[test]
#[ignore = "needs a Windows 11 with process containers"]
fn the_host_can_be_reached_with_the_full_network_only() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    for (network, reached) in [
        (NetworkPolicy::Deny, false),
        (NetworkPolicy::OutboundOnly, false),
        (NetworkPolicy::Full, true),
    ] {
        let mut config = config([]);
        config.network = network;
        let backend = ProcessContainerBackend::new(config).unwrap();
        let operands = ["tcp-connect", "127.0.0.1", &port].map(OsStr::new);
        assert_eq!(probe(&backend, operands), reached, "{network:?}");
    }
}

#[test]
#[ignore = "needs a Windows 11 with process containers"]
fn a_child_has_its_streams_and_limits() {
    let mut config = config([]);
    config.limits.max_processes = Some(1);
    let backend = ProcessContainerBackend::new(config).unwrap();
    assert!(!probe(&backend, ["execute-file", PROBE].map(OsStr::new)));

    let mut command = SandboxCommand::new(PROBE);
    command.args = vec!["stdin-echo".into()];
    command.stdin = StdioMode::Piped;
    command.stdout = StdioMode::Piped;
    let mut child = backend.spawn(command).unwrap();
    let mut stdin = child.take_stdin().unwrap();
    stdin.write_all(b"guardrail").unwrap();
    drop(stdin);
    assert_eq!(child.wait_with_output().unwrap().stdout, b"guardrail");
}

/// Python gives such a directory a DACL that names its user, but no AppContainer.
#[test]
#[ignore = "needs a Windows 11 with process containers"]
fn python_can_use_the_private_directories_that_it_makes() {
    let path = env::var_os("PATH").unwrap();
    let python = env::split_paths(&path)
        .map(|dir| dir.join("python.exe"))
        .find(|program| program.exists())
        .expect("Python is installed");
    let home = python.parent().unwrap().to_owned();
    let work = TempDir::new();
    let mut rules = vec![ReadAllow(home.clone()), ExecuteAllow(home)];
    rules.extend(all(&work.path()));
    let backend = ProcessContainerBackend::new(config(rules)).unwrap();

    let script = "import pathlib, sys, tempfile\n\
                  for parent in None, sys.argv[1]:\n    \
                  with tempfile.TemporaryDirectory(dir=parent) as made:\n        \
                  pathlib.Path(made, 'file').write_text('')";
    let mut command = SandboxCommand::new(python);
    command.args = vec!["-c".into(), script.into(), work.path().into()];
    assert_eq!(
        backend.spawn(command).unwrap().wait().unwrap().code(),
        Some(0)
    );
}

/// A policy with the rules, and what the probe needs.
fn config(rules: impl IntoIterator<Item = FsAccess>) -> SandboxConfig {
    let probe = Path::new(PROBE).to_owned();
    let mut config = SandboxConfig {
        fs: vec![ReadAllow(probe.clone()), ExecuteAllow(probe)],
        ..SandboxConfig::default()
    };
    config.fs.extend(rules);
    for name in ["SystemRoot", "LOCALAPPDATA"] {
        config.env.insert(name.into(), env::var(name).unwrap());
    }
    config
}

fn all(path: &Path) -> Vec<FsAccess> {
    vec![
        ReadAllow(path.into()),
        WriteAllow(path.into()),
        ExecuteAllow(path.into()),
    ]
}

fn none(path: &Path) -> Vec<FsAccess> {
    vec![
        ReadDeny(path.into()),
        WriteDeny(path.into()),
        ExecuteDeny(path.into()),
    ]
}

/// Whether the probe is allowed to do the operation.
fn probe<const N: usize>(backend: &ProcessContainerBackend, operands: [&OsStr; N]) -> bool {
    let mut command = SandboxCommand::new(PROBE);
    command.args = operands.map(OsString::from).to_vec();
    match backend.spawn(command).unwrap().wait().unwrap().code() {
        Some(0) => true,
        Some(3) => false,
        code => panic!("{operands:?}: {code:?}"),
    }
}

/// Change the permissions of a path by the arguments, and return what they are.
fn icacls(path: &Path, change: &[&str]) -> String {
    let output = Command::new("icacls")
        .arg(path)
        .args(change)
        .output()
        .unwrap();
    assert!(output.status.success(), "{path:?}: {output:?}");
    String::from_utf8_lossy(&output.stdout).into_owned()
}

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let count = COUNT.fetch_add(1, Ordering::Relaxed);
        let name = format!("guardrail-container-{}-{count}", process::id());
        let path = env::temp_dir().join(name);
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> PathBuf {
        self.0.clone()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        if let Err(err) = fs::remove_dir_all(&self.0) {
            eprintln!("{:?} stays: {err}", self.0);
        }
    }
}
