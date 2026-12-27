//! What every sandbox needs of the machine, whatever its policy: access to
//! objects that only an administrator can grant.
//!
//! * `NUL`, whose DACL names no package, so that a sandbox cannot open it.
//! * The mount-point manager, which `GetFinalPathNameByHandleW` asks for the
//!   letter of a drive. Its DACL names no package either.
//! * The roots of fixed drives and the directory of the users' profiles. Tools
//!   look at every directory above the one they work in.
//! * Directories in `C:\Program Files` that every user can read and run, but
//!   whose installer cut them off from the ACE that opens the rest of
//!   `C:\Program Files` to an LPAC.
//!
//! The grants name a capability that every token guardrail makes has, and no
//! other. Those on devices are gone at the next boot, because their drivers make
//! the objects anew.

#![cfg(windows)]

use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::{fs, io, ptr, slice};

use windows_sys::Win32::Security::{WinAuthenticatedUserSid, WinBuiltinUsersSid, WinWorldSid};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_EXECUTE, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
    FILE_READ_ATTRIBUTES, GetDriveTypeW, GetLogicalDriveStringsW, READ_CONTROL, SYNCHRONIZE,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::WindowsProgramming::DRIVE_FIXED;
use windows_sys::Win32::UI::Shell::{
    FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86, FOLDERID_UserProfiles, SHGetKnownFolderPath,
};
use windows_sys::core::GUID;

use crate::dacl::{self, Ace, Dacl, Reach};
use crate::sid::Sid;
use crate::tree::at;

/// `ALL RESTRICTED APPLICATION PACKAGES`, which every LPAC is.
pub(crate) const ALL_RESTRICTED_APPLICATION_PACKAGES: &str = "S-1-15-2-2";

/// To pass through a directory or a device and see its attributes. The last two
/// are asked for by every `CreateFileW`, and the check of an AppContainer allows
/// nothing that no ACE names.
const TRAVERSE: u32 = FILE_EXECUTE | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE;
const RUN: u32 = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;

/// How far down in `C:\Program Files` programs are: `<vendor>\<program>`.
const PROGRAM_DEPTH: usize = 2;

/// Grant what every sandbox needs of the machine. Needs elevation.
///
/// A directory of a program that not even an administrator may change is left as
/// it is.
pub fn apply_host_setup() -> io::Result<()> {
    for (path, ace) in required()? {
        grant(&path, &ace).map_err(|err| at(&path, err))?;
    }
    for program in programs()? {
        if closed_to_sandboxes(&program).unwrap_or(false) {
            #[expect(
                clippy::unused_result_ok,
                reason = "not even an administrator may change every program"
            )]
            grant(&program, &Ace::new(every_sandbox()?, RUN, Reach::Subtree)).ok();
        }
    }
    Ok(())
}

/// Take away what [`apply_host_setup`] granted. Needs elevation.
pub fn revert_host_setup() -> io::Result<()> {
    for (path, _) in required()? {
        revoke(&path).map_err(|err| at(&path, err))?;
    }
    for program in programs()? {
        #[expect(
            clippy::unused_result_ok,
            reason = "where nothing could be granted, nothing is to be taken away"
        )]
        revoke(&program).ok();
    }
    Ok(())
}

/// The devices and directories that lack what [`apply_host_setup`] grants them,
/// directories of programs aside: those matter only to who runs the program.
pub fn missing_host_setup() -> io::Result<Vec<PathBuf>> {
    let mut missing = Vec::new();
    for (path, ace) in required()? {
        if !granted(&path, &ace).map_err(|err| at(&path, err))? {
            missing.push(path);
        }
    }
    Ok(missing)
}

/// The SID that every token guardrail makes has.
pub(crate) fn every_sandbox() -> io::Result<Sid> {
    Sid::own("every sandbox".as_ref())
}

/// What lets every sandbox pass through a directory, but not list it.
pub(crate) fn traverse() -> io::Result<Ace> {
    Ok(Ace::new(every_sandbox()?, TRAVERSE, Reach::Object))
}

/// Whether the object at `path` itself has `ace`.
pub(crate) fn granted(path: &Path, ace: &Ace) -> io::Result<bool> {
    let explicit = Dacl::read(path)?.explicit()?;
    Ok(explicit.iter().any(|other| other.is(ace)))
}

/// Add `ace` to the DACL at `path`, unless it has it.
pub(crate) fn grant(path: &Path, ace: &Ace) -> io::Result<()> {
    if granted(path, ace)? {
        return Ok(());
    }
    dacl::revise(path, |_| true, slice::from_ref(ace))
}

fn revoke(path: &Path) -> io::Result<()> {
    let sandbox = every_sandbox()?;
    let explicit = Dacl::read(path)?.explicit()?;
    if explicit.iter().all(|ace| ace.sid != sandbox) {
        return Ok(());
    }
    dacl::revise(path, |ace| ace.sid != sandbox, &[])
}

/// The objects whose lack every sandbox feels, and what to grant on each.
fn required() -> io::Result<Vec<(PathBuf, Ace)>> {
    let on = |path: &str, mask| {
        io::Result::Ok((
            PathBuf::from(path),
            Ace::new(every_sandbox()?, mask, Reach::Object),
        ))
    };
    let mut required = vec![
        on(r"\\.\NUL", FILE_GENERIC_READ | FILE_GENERIC_WRITE)?,
        on(r"\\.\MountPointManager", TRAVERSE)?,
    ];
    let mut directories = fixed_drives()?;
    // A FAT volume reports no DACL, and drops one that is written to it.
    directories.retain(|root| !Dacl::read(root).is_ok_and(|dacl| dacl.is_null()));
    directories.push(known_folder(&FOLDERID_UserProfiles)?);
    let traverse = traverse()?;
    required.extend(directories.into_iter().map(|path| (path, traverse.clone())));
    Ok(required)
}

/// Whether every user can read and run what is in the directory `program`, now
/// and later, but no sandbox can.
fn closed_to_sandboxes(program: &Path) -> io::Result<bool> {
    let dacl = Dacl::read(program)?;
    let open_to = |sids: &[Sid]| {
        let (here, beneath) = dacl.rights(sids)?;
        io::Result::Ok(here & beneath & RUN == RUN)
    };
    let users = [WinBuiltinUsersSid, WinAuthenticatedUserSid, WinWorldSid];
    let users = users.map(Sid::well_known).into_iter();
    Ok(open_to(&users.collect::<io::Result<Vec<_>>>()?)?
        && !open_to(&[Sid::parse(ALL_RESTRICTED_APPLICATION_PACKAGES)?])?)
}

/// The directories that programs are installed in.
fn programs() -> io::Result<Vec<PathBuf>> {
    let mut level = Vec::new();
    for folder in [FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86] {
        level.push(known_folder(&folder)?);
    }
    let mut programs = Vec::new();
    for _ in 0..PROGRAM_DEPTH {
        let entries = level.iter().filter_map(|dir| fs::read_dir(dir).ok());
        level = entries
            .flat_map(|entries| entries.flatten())
            // A junction is not a directory here.
            .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
            .map(|entry| entry.path())
            .collect();
        programs.extend(level.iter().cloned());
    }
    Ok(programs)
}

fn fixed_drives() -> io::Result<Vec<PathBuf>> {
    /// 26 times `C:\` and a nul, and one more nul.
    const LENGTH: usize = 26 * 4 + 1;

    let mut roots = [0u16; LENGTH];
    // SAFETY: `roots` has the stated length.
    let length = unsafe { GetLogicalDriveStringsW(LENGTH as u32, roots.as_mut_ptr()) };
    let roots = match length {
        0 => return Err(io::Error::last_os_error()),
        length => roots.get(..length as usize).unwrap_or_default(),
    };
    Ok(roots
        .split_inclusive(|unit| *unit == 0)
        // SAFETY: each ends in the nul it was split at.
        .filter(|root| unsafe { GetDriveTypeW(root.as_ptr()) } == DRIVE_FIXED)
        .filter_map(|root| root.split_last())
        .map(|(_, root)| PathBuf::from(OsString::from_wide(root)))
        .collect())
}

/// Asks the shell rather than the environment, which an elevated process takes
/// in part from variables that the unelevated user can set.
#[doc(hidden)]
pub fn known_folder(id: &GUID) -> io::Result<PathBuf> {
    let mut path = ptr::null_mut();
    // SAFETY: `id` and `path` outlive the call; a null token means the calling
    // user.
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dacl::sddl_ace;
    use crate::dacl::tests::{put, state, temp_dir};

    #[test]
    fn a_grant_is_seen_given_once_and_taken_away() {
        let dir = temp_dir("traverse");
        let before = state(&dir);
        let traverse = traverse().unwrap();

        assert!(!granted(&dir, &traverse).unwrap());
        for _ in 0..2 {
            grant(&dir, &traverse).unwrap();
            assert!(granted(&dir, &traverse).unwrap());
        }
        assert_eq!(state(&dir).0.len(), before.0.len() + 1);
        revoke(&dir).unwrap();
        assert_eq!(state(&dir), before);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_program_is_opened_that_every_user_but_no_sandbox_can_run() {
        let dir = temp_dir("program");
        let closed = |aces: &[&str]| {
            let owner = "D:(A;OICI;FA;;;OW)";
            let aces = aces.iter().chain([&owner]);
            put(
                &dir,
                &aces.map(|ace| sddl_ace(ace).unwrap()).collect::<Vec<_>>(),
            );
            closed_to_sandboxes(&dir).unwrap()
        };

        // As the installer of Node.js leaves it, and as `C:\Program Files` is.
        assert!(closed(&["D:(A;OICI;0x1200a9;;;AU)"]));
        assert!(!closed(&[
            "D:(A;OICI;0x1200a9;;;BU)",
            "D:(A;OICI;0x1200a9;;;S-1-15-2-2)"
        ]));
        assert!(!closed(&["D:(A;OICI;0x1200a9;;;BA)"]));
        // As `C:\Program Files\WindowsApps` is.
        assert!(!closed(&["D:(A;;0x1200a9;;;BU)"]));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
