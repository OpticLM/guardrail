//! Host setup helper for the guardrail sandbox grants.
//!
//! Modes (all but `--check` need elevation):
//!
//! * *(no arguments)* — apply every grant.
//! * `--check` — report each grant's presence (exit 0 = all present, 3 = any
//!   absent) without elevation.
//! * `--register` — apply every grant now, copy this binary to
//!   `Program Files\guardrail`, and register a SYSTEM scheduled task that runs
//!   the copy at every boot. The device grants (null device, mount-point
//!   manager) live on kernel objects whose security descriptors reset at boot;
//!   the traverse grants are persistent NTFS ACEs and simply no-op on
//!   re-application.
//! * `--unregister` — delete the scheduled task (grants stay until reboot /
//!   `--revert`, and the copy stays in `Program Files\guardrail`).
//! * `--revert` — subtract every grant this helper adds, restoring the
//!   pre-existing ACEs bit-for-bit. Workspace-ancestor traverse grants
//!   stamped during policy application are per-namespace state and are not
//!   touched here.

#[cfg(windows)]
fn main() {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use std::path::PathBuf;
    use std::process::{Command, exit};
    use std::{fs, io, ptr, slice};

    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::UI::Shell::{
        FOLDERID_ProgramFiles, FOLDERID_System, SHGetKnownFolderPath,
    };
    use windows_sys::core::GUID;

    const TASK_NAME: &str = "guardrail-host-setup";

    const GRANTS: [(
        &str,
        fn() -> io::Result<bool>,
        fn() -> io::Result<()>,
        fn() -> io::Result<()>,
    ); 3] = [
        (
            "null-device write grant",
            guardrail_windows::null_device_write_configured,
            guardrail_windows::configure_null_device_write,
            guardrail_windows::revert_null_device_write,
        ),
        (
            "mount-point-manager access grant",
            guardrail_windows::mount_point_manager_access_configured,
            guardrail_windows::configure_mount_point_manager_access,
            guardrail_windows::revert_mount_point_manager_access,
        ),
        (
            "system ancestor traverse grants",
            guardrail_windows::system_traverse_grants_configured,
            guardrail_windows::configure_system_traverse_grants,
            guardrail_windows::revert_system_traverse_grants,
        ),
    ];

    fn apply() {
        for (label, _, configure, _) in GRANTS {
            match configure() {
                Ok(()) => println!("{label} applied"),
                Err(err) => {
                    eprintln!("failed to apply the {label} (run elevated): {err}");
                    exit(1);
                }
            }
        }
    }

    fn check() {
        let mut all_present = true;
        for (label, configured, _, _) in GRANTS {
            match configured() {
                Ok(true) => println!("{label}: present"),
                Ok(false) => {
                    println!("{label}: absent");
                    all_present = false;
                }
                Err(err) => {
                    eprintln!("failed to query the DACL for the {label}: {err}");
                    exit(2);
                }
            }
        }
        exit(if all_present { 0 } else { 3 });
    }

    fn revert() {
        for (label, _, _, revert) in GRANTS {
            match revert() {
                Ok(()) => println!("{label} reverted"),
                Err(err) => {
                    eprintln!("failed to revert the {label} (run elevated): {err}");
                    exit(1);
                }
            }
        }
    }

    /// Asks the shell rather than the environment, which an elevated process
    /// takes in part from variables the unelevated user can set.
    fn known_folder(id: &GUID) -> io::Result<PathBuf> {
        let mut path = ptr::null_mut();
        // SAFETY: `id` and `path` outlive the call; a null token means the
        // calling user.
        let result = unsafe { SHGetKnownFolderPath(id, 0, ptr::null_mut(), &mut path) };
        let folder = if result == 0 {
            // SAFETY: on success `path` is a nul-terminated UTF-16 string.
            let units = unsafe {
                let len = (0..).take_while(|&at| *path.add(at) != 0).count();
                slice::from_raw_parts(path, len)
            };
            Ok(PathBuf::from(OsString::from_wide(units)))
        } else {
            Err(io::Error::from_raw_os_error(result))
        };
        // SAFETY: the caller frees `path` whether or not the call succeeded.
        unsafe { CoTaskMemFree(path.cast()) };
        folder
    }

    /// Copies this binary to where only administrators can write. SYSTEM runs
    /// it at every boot, so whoever can replace the file owns the machine.
    fn install() -> io::Result<PathBuf> {
        let exe = std::env::current_exe()?;
        let folder = known_folder(&FOLDERID_ProgramFiles)?.join("guardrail");
        let installed = folder.join("guardrail-host-setup.exe");
        let is_installed = fs::canonicalize(&installed)
            .is_ok_and(|installed| fs::canonicalize(&exe).is_ok_and(|exe| exe == installed));
        if !is_installed {
            fs::create_dir_all(&folder)?;
            fs::copy(&exe, &installed)?;
        }
        Ok(installed)
    }

    /// `Command` looks for a bare name beside the running binary first, which
    /// may be a folder where anyone can plant a `schtasks.exe`.
    fn schtasks() -> Command {
        match known_folder(&FOLDERID_System) {
            Ok(system) => Command::new(system.join("schtasks.exe")),
            Err(err) => {
                eprintln!("failed to locate the system folder: {err}");
                exit(1);
            }
        }
    }

    fn register() {
        let exe = match install() {
            Ok(exe) => exe,
            Err(err) => {
                eprintln!("failed to install the helper (run elevated): {err}");
                exit(1);
            }
        };
        println!("helper installed at {}", exe.display());
        // ONSTART + SYSTEM: runs elevated at every boot, before any user session,
        // so the per-boot device grants are back before sandboxes spawn.
        let status = schtasks()
            .args([
                "/Create", "/F", "/TN", TASK_NAME, "/SC", "ONSTART", "/RU", "SYSTEM", "/TR",
            ])
            .arg(format!("\"{}\"", exe.display()))
            .status();
        match status {
            Ok(status) if status.success() => {
                println!("scheduled boot task {TASK_NAME} registered");
            }
            Ok(status) => {
                eprintln!("schtasks /Create exited with {status} (run elevated)");
                exit(1);
            }
            Err(err) => {
                eprintln!("failed to run schtasks: {err}");
                exit(1);
            }
        }
    }

    fn unregister() {
        let status = schtasks()
            .args(["/Delete", "/F", "/TN", TASK_NAME])
            .status();
        match status {
            Ok(status) if status.success() => {
                println!("scheduled boot task {TASK_NAME} removed");
            }
            Ok(status) => {
                eprintln!("schtasks /Delete exited with {status} (run elevated)");
                exit(1);
            }
            Err(err) => {
                eprintln!("failed to run schtasks: {err}");
                exit(1);
            }
        }
    }

    match std::env::args().nth(1).as_deref() {
        None => apply(),
        Some("--check") => check(),
        Some("--register") => {
            apply();
            register();
        }
        Some("--unregister") => unregister(),
        Some("--revert") => revert(),
        Some(other) => {
            eprintln!(
                "unknown option {other}; usage: guardrail-host-setup [--check|--register|--unregister|--revert]"
            );
            exit(2);
        }
    }
}

#[cfg(not(windows))]
fn main() {}
