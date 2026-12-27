#![cfg(windows)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};
use std::{env, fs, process, thread};

/// The machine is left without the setup.
#[test]
#[ignore = "changes the machine, and needs elevation"]
fn the_setup_goes_with_the_last_app_that_needs_it() {
    let programs = PathBuf::from(env::var_os("ProgramFiles").unwrap());
    let installed = programs.join("guardrail");
    // As the installer of Node.js leaves its directory.
    let program = programs.join("guardrail-test-program");
    let _ = fs::remove_dir_all(&program);
    fs::create_dir(&program).unwrap();
    let users = "*S-1-5-32-545:(OI)(CI)RX";
    let administrators = "*S-1-5-32-544:(OI)(CI)F";
    let mut icacls = Command::new("icacls");
    icacls.arg(&program).arg("/inheritance:r");
    icacls.args(["/grant:r", users, "/grant:r", administrators]);
    assert!(icacls.output().unwrap().status.success());

    let apps = env::temp_dir().join(format!("guardrail-apps-{}", process::id()));
    fs::create_dir(&apps).unwrap();
    let [one, other] = ["one.exe", "other.exe"].map(|name| apps.join(name));
    for app in [&one, &other] {
        fs::write(app, "").unwrap();
    }

    assert_eq!(setup("--remove", None), Some(0));
    assert_eq!(setup("--check", None), Some(3));
    let before = permissions(&program);

    for app in [&one, &other] {
        assert_eq!(setup("--install", Some(app)), Some(0));
    }
    assert_eq!(setup("--check", None), Some(0));
    task(&["/Query"]);
    assert_ne!(permissions(&program), before);

    fs::remove_file(&one).unwrap();
    let listed = || fs::read_to_string(installed.join("apps.txt")).unwrap_or_default();
    assert_eq!(listed().lines().count(), 2);
    task(&["/Run"]);
    wait_until(|| listed().lines().eq([other.to_str().unwrap()]));
    assert_eq!(setup("--check", None), Some(0));

    fs::remove_file(&other).unwrap();
    assert_eq!(setup("--uninstall", Some(&other)), Some(0));
    wait_until(|| !installed.exists());
    assert_eq!(setup("--check", None), Some(3));
    assert_eq!(permissions(&program), before);
    let mut query = Command::new("schtasks");
    let query = query.args(["/Query", "/TN", "guardrail-host-setup"]);
    assert!(!query.output().unwrap().status.success());

    for dir in [program, apps] {
        fs::remove_dir_all(dir).unwrap();
    }
}

fn setup(mode: &str, app: Option<&Path>) -> Option<i32> {
    let mut setup = Command::new(env!("CARGO_BIN_EXE_guardrail-host-setup"));
    setup.arg(mode).args(app).status().unwrap().code()
}

fn task(args: &[&str]) -> String {
    let mut schtasks = Command::new("schtasks");
    let output = schtasks.args(args).args(["/TN", "guardrail-host-setup"]);
    let output = output.output().unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn permissions(path: &Path) -> String {
    let output = Command::new("icacls").arg(path).output().unwrap();
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn wait_until(done: impl Fn() -> bool) {
    let since = Instant::now();
    while !done() {
        assert!(since.elapsed() < Duration::from_secs(60));
        thread::sleep(Duration::from_millis(200));
    }
}
