//! Sets a machine up for guardrail sandboxes, and undoes it.
//!
//! * `--check`: whether the machine is set up. Exit code 0 if it is, and 3 if
//!   not.
//! * `--install [<app>]` (elevated): sets the machine up now, and at each boot,
//!   because grants on devices do not outlive one. The setup is there for the
//!   file `<app>`, and removes itself once that and every other `<app>` it was
//!   installed for is gone. Without `<app>` it stays.
//! * `--uninstall [<app>]`: removes what guardrail left for this user. Then waits
//!   for `<app>` to be gone, and has the setup see to itself. Needs no
//!   elevation, so that the uninstaller of an app for one user can start it.
//! * `--remove` (elevated): removes the setup now, whoever needs it.
//! * `--refresh`: what the task of the setup runs.
//!
//! The setup consists of the grants, a scheduled task, and
//! `C:\Program Files\guardrail`, with a copy of this program and the list of apps.

#[cfg(windows)]
fn main() {
    use std::process::exit;

    let mut args = std::env::args_os().skip(1);
    let (mode, app) = (args.next(), args.next());
    let done = match (mode.as_ref().and_then(|mode| mode.to_str()), &app) {
        (Some("--check"), None) => setup::check(),
        (Some("--install"), app) => setup::install(app.as_ref().map(AsRef::as_ref)),
        (Some("--uninstall"), app) => setup::uninstall(app.as_ref().map(AsRef::as_ref)),
        (Some("--remove"), None) => setup::remove().map(|()| 0),
        (Some("--refresh"), None) => setup::refresh(),
        _ => {
            eprintln!(
                "usage: guardrail-host-setup --check | --install [<app>] | --uninstall [<app>] | --remove"
            );
            exit(2);
        }
    };
    exit(done.unwrap_or_else(|err| {
        eprintln!("{err}");
        1
    }));
}

#[cfg(windows)]
mod setup {
    use std::path::{Path, PathBuf, absolute};
    use std::process::Command;
    use std::time::Duration;
    use std::{env, fs, io, thread};

    use guardrail_windows::{
        apply_host_setup, cleanup_user, known_folder, missing_host_setup, revert_host_setup,
    };
    use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramFiles, FOLDERID_System};

    const TASK: &str = "guardrail-host-setup";
    const PROGRAM: &str = "guardrail-host-setup.exe";
    const APPS: &str = "apps.txt";
    const ABSENT: i32 = 3;
    /// Has the task delete the directory of the program, which the program itself
    /// cannot while it runs.
    const REMOVED: i32 = 10;

    pub fn check() -> io::Result<i32> {
        let missing = missing_host_setup()?;
        for path in &missing {
            println!("no access for sandboxes: {}", path.display());
        }
        Ok(if missing.is_empty() { 0 } else { ABSENT })
    }

    pub fn install(app: Option<&Path>) -> io::Result<i32> {
        apply_host_setup()?;

        // Only administrators can write in this directory. The task runs as
        // SYSTEM, so whoever can replace the program owns the machine.
        let dir = dir()?;
        let program = dir.join(PROGRAM);
        fs::create_dir_all(&dir)?;
        let this = env::current_exe()?;
        if fs::canonicalize(&this)? != fs::canonicalize(&program).unwrap_or_default() {
            fs::copy(this, &program)?;
        }

        let app = app.map_or(Ok(program), absolute)?;
        let mut apps = apps()?;
        if !apps.contains(&app) {
            apps.push(app);
        }
        write_apps(&apps)?;

        let definition = dir.join("task.xml");
        let text = task(&dir)?;
        let text = text.encode_utf16().flat_map(u16::to_le_bytes);
        const BYTE_ORDER_MARK: [u8; 2] = [0xff, 0xfe];
        fs::write(
            &definition,
            Vec::from_iter(BYTE_ORDER_MARK.into_iter().chain(text)),
        )?;
        schtasks(&["/Create", "/F", "/TN", TASK, "/XML"], Some(&definition))?;
        fs::remove_file(definition)?;
        Ok(0)
    }

    pub fn uninstall(app: Option<&Path>) -> io::Result<i32> {
        /// An installer that puts a new version in place takes the app away only
        /// for a moment.
        const GONE_FOR_GOOD: u32 = 30;
        const PATIENCE: u32 = 600;

        let cleaned = cleanup_user();
        if let Some(app) = app {
            let app = absolute(app)?;
            let mut gone = 0;
            for _ in 0..PATIENCE {
                thread::sleep(Duration::from_secs(1));
                gone = if is_gone(&app) { gone + 1 } else { 0 };
                if gone == GONE_FOR_GOOD {
                    break;
                }
            }
            if gone == GONE_FOR_GOOD && dir()?.exists() {
                schtasks(&["/Run", "/TN", TASK], None)?;
            }
        }
        cleaned.map(|()| 0)
    }

    pub fn remove() -> io::Result<()> {
        take_back()?;
        match fs::remove_dir_all(dir()?) {
            Err(err) if err.kind() != io::ErrorKind::NotFound => Err(err),
            _ => Ok(()),
        }
    }

    pub fn refresh() -> io::Result<i32> {
        let mut apps = apps()?;
        apps.retain(|app| !is_gone(app));
        if apps.is_empty() {
            take_back()?;
            return Ok(REMOVED);
        }
        write_apps(&apps)?;
        apply_host_setup().map(|()| 0)
    }

    /// Undoes all but the directory.
    fn take_back() -> io::Result<()> {
        revert_host_setup()?;
        if schtasks(&["/Query", "/TN", TASK], None).is_ok() {
            schtasks(&["/Delete", "/F", "/TN", TASK], None)?;
        }
        Ok(())
    }

    /// Whether nothing is there for certain: a drive may be locked.
    fn is_gone(app: &Path) -> bool {
        matches!(app.try_exists(), Ok(false))
    }

    fn dir() -> io::Result<PathBuf> {
        Ok(known_folder(&FOLDERID_ProgramFiles)?.join("guardrail"))
    }

    fn apps() -> io::Result<Vec<PathBuf>> {
        match fs::read_to_string(dir()?.join(APPS)) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
            text => Ok(text?.lines().map(PathBuf::from).collect()),
        }
    }

    fn write_apps(apps: &[PathBuf]) -> io::Result<()> {
        let mut text = String::new();
        for app in apps {
            let app = app.to_str().ok_or(io::ErrorKind::InvalidFilename)?;
            text.extend([app, "\n"]);
        }
        fs::write(dir()?.join(APPS), text)
    }

    /// `schtasks` itself has a task wait for mains power, and leaves no one but an
    /// administrator to run it. This one can be started by every user, for whom it
    /// does nothing that the next boot does not.
    fn task(dir: &Path) -> io::Result<String> {
        let system = known_folder(&FOLDERID_System)?;
        let (cmd, dir) = (system.join("cmd.exe"), dir.display());
        let next = REMOVED + 1;
        Ok(format!(
            r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Lets sandboxed programs use NUL and look up the paths they are given. Removes itself with the last app that needs it.</Description>
    <SecurityDescriptor>D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;AU)</SecurityDescriptor>
  </RegistrationInfo>
  <Triggers><BootTrigger /></Triggers>
  <Principals>
    <Principal id="System"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>Queue</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
  </Settings>
  <Actions Context="System">
    <Exec>
      <Command>{cmd}</Command>
      <Arguments>/d /s /c ""{dir}\{PROGRAM}" --refresh &amp; if errorlevel {REMOVED} if not errorlevel {next} rmdir /s /q "{dir}""</Arguments>
      <WorkingDirectory>{system}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"#,
            cmd = cmd.display(),
            system = system.display(),
        ))
    }

    /// `Command` looks for a bare name beside the running binary first, which may
    /// be a directory where anyone can plant a `schtasks.exe`.
    fn schtasks(args: &[&str], file: Option<&Path>) -> io::Result<()> {
        let mut schtasks = Command::new(known_folder(&FOLDERID_System)?.join("schtasks.exe"));
        let output = schtasks.args(args).args(file).output()?;
        if !output.status.success() {
            let said = String::from_utf8_lossy(&output.stderr);
            return Err(io::Error::other(format!("schtasks: {}", said.trim())));
        }
        Ok(())
    }
}

#[cfg(not(windows))]
fn main() {}
