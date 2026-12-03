#![cfg(target_os = "macos")]

use std::fmt;
use std::process::ExitStatus;

use guardrail_core::{Backend, Error, FsAccess, FsRight, NetworkPolicy, SandboxConfig, StdioMode};
use guardrail_macos::MacosBackend;

mod common;

fn assert_allowed(config: &SandboxConfig, args: &[&str]) {
    let result = run(config, args);
    assert!(
        result.status.success(),
        "expected {args:?} to be allowed\n{result}\nconfig: {config:#?}"
    );
}

fn assert_denied(config: &SandboxConfig, args: &[&str]) {
    let result = run(config, args);
    assert!(
        !result.status.success(),
        "expected {args:?} to be denied\n{result}\nconfig: {config:#?}"
    );
}

fn run(config: &SandboxConfig, args: &[&str]) -> RunResult {
    let mut command = common::probe(args);
    command.stdout = StdioMode::Piped;
    command.stderr = StdioMode::Piped;

    let child = MacosBackend::new(config.clone())
        .and_then(|backend| backend.spawn(command))
        .unwrap_or_else(|err| panic!("spawn failed for {args:?}: {err:?}\nconfig: {config:#?}"));
    let output = child.wait_with_output().expect("wait");

    RunResult {
        status: output.status,
        stdout: output.stdout,
        stderr: output.stderr,
    }
}

struct RunResult {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

impl fmt::Display for RunResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "status: {}", self.status)?;
        if !self.stdout.is_empty() {
            writeln!(f, "stdout:\n{}", String::from_utf8_lossy(&self.stdout))?;
        }
        if !self.stderr.is_empty() {
            writeln!(f, "stderr:\n{}", String::from_utf8_lossy(&self.stderr))?;
        }
        Ok(())
    }
}

fn loopback_listener() -> (std::net::TcpListener, String) {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    (listener, addr)
}

#[test]
fn target_binary_runs_with_explicit_runtime_grants() {
    let config = common::base();
    assert_allowed(&config, &["noop"]);
}

#[test]
fn explanation_matches_probe_outcomes() {
    let temp_dir = TempDir::create("explain");
    let public = temp_dir.write("public.txt", b"public");
    let secret = temp_dir.write("secret.txt", b"secret");

    let mut config = common::base();
    let root_index = config.fs.len();
    config.fs.push(FsAccess::ReadAllow(temp_dir.path().into()));
    let secret_index = config.fs.len();
    config.fs.push(FsAccess::ReadDeny(secret.clone()));
    let public_index = config.fs.len();
    config.fs.push(FsAccess::ReadAllow(public.clone()));

    let backend = MacosBackend::new(config).expect("backend");
    for (path, expected, rule_index) in [
        (&public, true, Some(public_index)),
        (&secret, false, Some(secret_index)),
    ] {
        let explanation = backend.explain(path, FsRight::Read).expect("explanation");
        assert_eq!(explanation.allowed, expected, "path {path:?}");
        assert_eq!(explanation.rule_index, rule_index, "path {path:?}");

        let mut command = common::probe(&["read-file", path.to_str().unwrap()]);
        command.stdout = StdioMode::Null;
        command.stderr = StdioMode::Null;
        let mut child = backend.spawn(command).expect("spawn");
        assert_eq!(
            child.wait().expect("wait").success(),
            expected,
            "path {path:?}"
        );
    }

    let future = temp_dir.path().join("future.txt");
    let explanation = backend
        .explain(&future, FsRight::Read)
        .expect("explanation for nonexistent path");
    assert_eq!(explanation.rule_index, Some(root_index));
    assert!(explanation.allowed);

    let outside = TempDir::create("explain-outside");
    let outside_file = outside.write("outside.txt", b"outside");
    let explanation = backend
        .explain(&outside_file, FsRight::Read)
        .expect("default-deny explanation");
    assert_eq!(
        explanation,
        guardrail_core::FsExplanation {
            allowed: false,
            rule_index: None,
        }
    );
    let mut command = common::probe(&["read-file", outside_file.to_str().unwrap()]);
    command.stdout = StdioMode::Null;
    command.stderr = StdioMode::Null;
    let mut child = backend.spawn(command).expect("spawn");
    assert!(!child.wait().expect("wait").success());

    let execute_explanation = backend
        .explain(&common::probe_path(), FsRight::Execute)
        .expect("execute explanation");
    assert!(execute_explanation.allowed);
    assert!(execute_explanation.rule_index.is_some());
    let mut child = backend.spawn(common::probe(&["noop"])).expect("spawn");
    assert!(child.wait().expect("wait").success());

    let mut write_config = common::base();
    let write_root_index = write_config.fs.len();
    write_config.fs.extend([
        FsAccess::ReadAllow(temp_dir.path().into()),
        FsAccess::WriteAllow(temp_dir.path().into()),
    ]);
    let write_deny_index = write_config.fs.len();
    write_config.fs.push(FsAccess::WriteDeny(secret.clone()));
    let write_backend = MacosBackend::new(write_config).expect("write backend");
    for (path, expected, rule_index) in [
        (&public, true, Some(write_root_index + 1)),
        (&secret, false, Some(write_deny_index)),
    ] {
        let explanation = write_backend
            .explain(path, FsRight::Write)
            .expect("write explanation");
        assert_eq!(explanation.allowed, expected, "path {path:?}");
        assert_eq!(explanation.rule_index, rule_index, "path {path:?}");

        let mut command = common::probe(&["write-file", path.to_str().unwrap()]);
        command.stdout = StdioMode::Null;
        command.stderr = StdioMode::Null;
        let mut child = write_backend.spawn(command).expect("spawn");
        assert_eq!(
            child.wait().expect("wait").success(),
            expected,
            "path {path:?}"
        );
    }
}

#[test]
fn read_rule_does_not_grant_execute() {
    let config = common::read_only_base();
    let command = common::probe(&["noop"]);
    let result = MacosBackend::new(config).and_then(|backend| backend.spawn(command));

    match result {
        Err(Error::Spawn(_)) => {}
        Err(other) => panic!("expected spawn permission denial, got {other:?}"),
        Ok(mut child) => assert!(
            !child.wait().expect("wait").success(),
            "read-only filesystem rules must not allow executing the probe"
        ),
    }
}

#[test]
fn read_allow_then_read_deny_denies_child_but_allows_sibling() {
    let temp_dir = TempDir::create("ordered-deny-child");
    let public = temp_dir.write("public.txt", b"public");
    let secret = temp_dir.write("secret.txt", b"secret");

    let mut config = common::base();
    config.fs.extend([
        FsAccess::ReadAllow(temp_dir.path().into()),
        FsAccess::ReadDeny(secret.clone()),
    ]);

    assert_allowed(&config, &["read-file", public.to_str().unwrap()]);
    assert_denied(&config, &["read-file", secret.to_str().unwrap()]);
}

#[test]
fn read_deny_then_read_allow_reopens_child_only() {
    let temp_dir = TempDir::create("ordered-reopen-child");
    let public = temp_dir.write("public.txt", b"public");
    let other = temp_dir.write("other.txt", b"other");

    let mut config = common::base();
    config.fs.extend([
        FsAccess::ReadDeny(temp_dir.path().into()),
        FsAccess::ReadAllow(public.clone()),
    ]);

    assert_allowed(&config, &["read-file", public.to_str().unwrap()]);
    assert_denied(&config, &["read-file", other.to_str().unwrap()]);
}

#[test]
fn later_read_allow_overrides_same_path_deny() {
    let temp_dir = TempDir::create("ordered-same-path");
    let public = temp_dir.write("public.txt", b"public");

    let mut config = common::base();
    config.fs.extend([
        FsAccess::ReadAllow(temp_dir.path().into()),
        FsAccess::ReadDeny(temp_dir.path().into()),
        FsAccess::ReadAllow(temp_dir.path().into()),
    ]);

    assert_allowed(&config, &["read-file", public.to_str().unwrap()]);
}

#[test]
fn deny_blocks_tcp_connect() {
    let (_listener, addr) = loopback_listener();
    let mut config = common::base();
    config.network = NetworkPolicy::Deny;
    assert_denied(&config, &["tcp-connect", &addr]);
}

#[test]
fn outbound_only_allows_tcp_connect() {
    let (_listener, addr) = loopback_listener();
    let mut config = common::base();
    config.network = NetworkPolicy::OutboundOnly;
    assert_allowed(&config, &["tcp-connect", &addr]);
}

#[test]
fn full_allows_tcp_connect() {
    let (_listener, addr) = loopback_listener();
    let mut config = common::base();
    config.network = NetworkPolicy::Full;
    assert_allowed(&config, &["tcp-connect", &addr]);
}

struct TempDir {
    path: std::path::PathBuf,
}

impl TempDir {
    fn create(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "guardrail-macos-{label}-{}-{}",
            std::process::id(),
            unique_suffix()
        ));
        std::fs::create_dir(&path).unwrap();
        Self { path }
    }

    fn path(&self) -> &std::path::Path {
        &self.path
    }

    fn write(&self, name: &str, bytes: &[u8]) -> std::path::PathBuf {
        let path = self.path.join(name);
        std::fs::write(&path, bytes).unwrap();
        path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn unique_suffix() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos()
}
