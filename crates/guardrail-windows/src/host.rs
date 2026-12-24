//! One-time host configuration for device objects a sandboxed child needs
//! (`\Device\Null`, `\Device\MountPointManager`).
//!
//! A guardrail child is **both** a restricted-token process and an AppContainer,
//! so an access check on any object must pass three gates: the normal enabled
//! SIDs, the token's *restricting* SIDs, and the AppContainer package/capability
//! check. The null device's default DACL satisfies none of the sandbox-relevant
//! ones:
//!
//! * It grants no AppContainer package SID at all, so the AppContainer gate
//!   fails even for reads. A Less-Privileged AppContainer (LPAC), which this
//!   backend uses, is satisfied by `ALL RESTRICTED APPLICATION PACKAGES`
//!   (S-1-15-2-2); a classic AppContainer by `ALL APPLICATION PACKAGES`
//!   (S-1-15-2-1). Granting both keeps the device reachable under either.
//! * Its only write grant is to `Everyone` (S-1-1-0), which is a normal enabled
//!   group but not a restricting SID, so the restricted gate denies writes.
//!   `Authenticated Users` (S-1-5-11) *is* a restricting SID (it rides in every
//!   child token's groups) and already holds read, so adding write to it opens
//!   the restricted gate for writes without a token change.
//!
//! Writing to `NUL` discards the data, so these grants carry no real risk, but
//! changing the device DACL needs `WRITE_DAC` and therefore elevation. The
//! driver recreates the security descriptor on every boot, so this must be
//! re-applied at each startup (a boot-start service is the intended host).
//! [`null_device_write_configured`] reports whether the grant is present.
//!
//! The mount-point manager (`\Device\MountPointManager`) has the same shape of
//! problem: `GetFinalPathNameByHandleW` with `VOLUME_NAME_DOS` (the flavor
//! behind `std::fs::canonicalize`, git's and jj's cwd resolution) queries it,
//! and its default DACL (`FILE_EXECUTE` to `Everyone` and even to
//! `RESTRICTED`, but no package SID) fails the AppContainer gate. Granting
//! `FILE_EXECUTE` to the two package trustees mirrors the OS's own
//! restricted-token accommodation.
//!
//! Finally, many tools stat or traverse every **ancestor** of their working
//! directory (git repo discovery walks to the root; `cmd`'s `dir`/`del` touch
//! the volume root), and directories outside guardrail's granted trees carry
//! no package ACEs. Sticky, **non-inheritable** traverse grants
//! ([`TRAVERSE_MASK`]: execute/traverse + read-attributes + read-control +
//! synchronize — no listing, no data access) to
//! `ALL RESTRICTED APPLICATION PACKAGES` fix this. The backend stamps them
//! best-effort on the user-owned ancestors of every allow root at policy
//! application; [`configure_system_traverse_grants`] (elevated, one-time —
//! NTFS ACEs persist across reboots) covers what unprivileged code cannot:
//! fixed-drive roots and the user-profile parent (e.g. `C:\Users`).

#![cfg(windows)]

use std::io;
use std::path::{Path, PathBuf};

use windows_sys::Win32::Security::WinAuthenticatedUserSid;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES, READ_CONTROL,
    SYNCHRONIZE,
};

use crate::dacl::{self, Ace, Dacl, Reach};
use crate::sid::Sid;

/// Least-Privileged AppContainer trustee (`ALL RESTRICTED APPLICATION PACKAGES`).
const ALL_RESTRICTED_APPLICATION_PACKAGES: &str = "S-1-15-2-2";
/// Classic AppContainer trustee (`ALL APPLICATION PACKAGES`).
const ALL_APPLICATION_PACKAGES: &str = "S-1-15-2-1";

/// AppContainer-gate mask for `NUL`: full generic read+write. Opening `NUL`
/// with `GENERIC_READ`/`GENERIC_WRITE` also requests `SYNCHRONIZE` and
/// `READ_CONTROL`, and the AppContainer gate accumulates access only from ACEs
/// matching the package SID, so the app-package grant must carry those bits
/// too — the generic masks include them.
const APP_PACKAGE_MASK: u32 = FILE_GENERIC_READ | FILE_GENERIC_WRITE;
/// Restricted-gate mask for `NUL`: full generic write (includes `SYNCHRONIZE`
/// and `READ_CONTROL`). The device's default DACL already grants
/// `Authenticated Users` generic read, which covers the read path's restricted
/// gate.
const AUTH_USERS_MASK: u32 = FILE_GENERIC_WRITE;
/// Mount-point-manager mask. The DACL check needs `FILE_EXECUTE` (the default
/// DACL grants `Everyone` exactly that bit), but the API's internal device
/// open also requests `SYNCHRONIZE` (and `CreateFileW`-style opens add
/// `FILE_READ_ATTRIBUTES` + `READ_CONTROL`); a normal token gets those
/// implicitly, while each sandbox gate accumulates access only from its own
/// ACEs, so the package grant must carry them explicitly. None of these bits
/// permits mutating mount points.
const MOUNTMGR_MASK: u32 = FILE_EXECUTE | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE;
/// Ancestor-directory mask: traverse + stat, nothing more. `FILE_EXECUTE` is
/// directory traversal; `FILE_READ_ATTRIBUTES` lets `stat`-style calls see the
/// directory; `READ_CONTROL` + `SYNCHRONIZE` are the bits `CreateFileW`-style
/// opens request implicitly. Deliberately excludes `FILE_LIST_DIRECTORY`, so a
/// grant on e.g. `C:\Users` does not let sandboxed children enumerate other
/// users' profile names.
const TRAVERSE_MASK: u32 = FILE_EXECUTE | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE;

const NULL_DEVICE: &str = r"\\.\NUL";
const MOUNT_POINT_MANAGER: &str = r"\\.\MountPointManager";

/// Grant the null device the access a sandboxed child needs:
///
/// * `ALL RESTRICTED APPLICATION PACKAGES` and `ALL APPLICATION PACKAGES` —
///   read+write, to pass the AppContainer gate under LPAC or classic mode;
/// * `Authenticated Users` — write, to pass the restricted-token gate (read is
///   already granted by the device's default DACL).
///
/// Requires `WRITE_DAC` on `\Device\Null`, i.e. an elevated process; without it
/// the call fails with an access-denied error.
pub fn configure_null_device_write() -> io::Result<()> {
    grant(Path::new(NULL_DEVICE), &null_device_grants()?)
}

/// Whether the null device already carries every grant
/// [`configure_null_device_write`] applies. Runs unprivileged.
pub fn null_device_write_configured() -> io::Result<bool> {
    granted(Path::new(NULL_DEVICE), &null_device_grants()?)
}

/// Remove the bits [`configure_null_device_write`] added. Requires elevation.
pub fn revert_null_device_write() -> io::Result<()> {
    revoke(Path::new(NULL_DEVICE), &null_device_grants()?)
}

/// Grant AppContainer package trustees `FILE_EXECUTE` on the mount-point
/// manager so `GetFinalPathNameByHandleW(VOLUME_NAME_DOS)` — and with it
/// `std::fs::canonicalize`, git's and jj's cwd resolution — works inside the
/// sandbox. Requires elevation; the DACL resets on reboot like `NUL`'s.
pub fn configure_mount_point_manager_access() -> io::Result<()> {
    grant(
        Path::new(MOUNT_POINT_MANAGER),
        &mount_point_manager_grants()?,
    )
}

/// Whether the mount-point manager already carries every grant
/// [`configure_mount_point_manager_access`] applies. Runs unprivileged.
pub fn mount_point_manager_access_configured() -> io::Result<bool> {
    granted(
        Path::new(MOUNT_POINT_MANAGER),
        &mount_point_manager_grants()?,
    )
}

/// Remove the bits [`configure_mount_point_manager_access`] added. Requires
/// elevation.
pub fn revert_mount_point_manager_access() -> io::Result<()> {
    revoke(
        Path::new(MOUNT_POINT_MANAGER),
        &mount_point_manager_grants()?,
    )
}

/// Stamp the traverse grant on the directories unprivileged code cannot reach:
/// every fixed-drive root plus the parent of the current user's profile
/// directory (typically `C:\Users`). One elevated run; NTFS ACEs persist
/// across reboots, unlike the device grants.
pub fn configure_system_traverse_grants() -> io::Result<()> {
    system_traverse_targets()
        .iter()
        .try_for_each(|path| grant_traverse(path))
}

/// Whether every [`configure_system_traverse_grants`] target already carries
/// the traverse grant. Runs unprivileged.
pub fn system_traverse_grants_configured() -> io::Result<bool> {
    let traverse = [traverse_grant()?];
    for path in system_traverse_targets() {
        if !granted(&path, &traverse)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Remove the traverse grants [`configure_system_traverse_grants`] added on
/// the system targets. Workspace-ancestor grants stamped during policy
/// application are untouched; remove those per-namespace via
/// `cleanup_namespace` policy retirement or manually. Requires elevation.
pub fn revert_system_traverse_grants() -> io::Result<()> {
    let traverse = [traverse_grant()?];
    system_traverse_targets()
        .iter()
        .try_for_each(|path| revoke(path, &traverse))
}

/// Add the sticky traverse grant to `path`. Needs `WRITE_DAC` on it — i.e. the
/// caller must own it or be elevated.
pub(crate) fn grant_traverse(path: &Path) -> io::Result<()> {
    grant(path, &[traverse_grant()?])
}

/// Whether the object at `path` itself allows everything in `grants`.
fn granted(path: &Path, grants: &[Ace]) -> io::Result<bool> {
    let aces = Dacl::read(path)?.explicit()?;
    Ok(grants.iter().all(|grant| {
        aces.iter()
            .any(|ace| !ace.deny && ace.sid == grant.sid && ace.mask & grant.mask == grant.mask)
    }))
}

/// Merge `grants` into the DACL at `path`, unless it has them all.
fn grant(path: &Path, grants: &[Ace]) -> io::Result<()> {
    if granted(path, grants)? {
        return Ok(());
    }
    dacl::revise(path, Reach::Object, &[], grants)
}

/// The inverse of [`grant`]: an ACE that had other rights before (e.g.
/// Authenticated Users' default read on `NUL`) keeps them.
fn revoke(path: &Path, grants: &[Ace]) -> io::Result<()> {
    dacl::revise(path, Reach::Object, grants, &[])
}

fn null_device_grants() -> io::Result<[Ace; 3]> {
    Ok([
        Ace::allow(
            Sid::parse(ALL_RESTRICTED_APPLICATION_PACKAGES)?,
            APP_PACKAGE_MASK,
        ),
        Ace::allow(Sid::parse(ALL_APPLICATION_PACKAGES)?, APP_PACKAGE_MASK),
        Ace::allow(Sid::well_known(WinAuthenticatedUserSid)?, AUTH_USERS_MASK),
    ])
}

fn mount_point_manager_grants() -> io::Result<[Ace; 2]> {
    Ok([
        Ace::allow(
            Sid::parse(ALL_RESTRICTED_APPLICATION_PACKAGES)?,
            MOUNTMGR_MASK,
        ),
        Ace::allow(Sid::parse(ALL_APPLICATION_PACKAGES)?, MOUNTMGR_MASK),
    ])
}

fn traverse_grant() -> io::Result<Ace> {
    Ok(Ace::allow(
        Sid::parse(ALL_RESTRICTED_APPLICATION_PACKAGES)?,
        TRAVERSE_MASK,
    ))
}

fn system_traverse_targets() -> Vec<PathBuf> {
    let mut targets = fixed_drive_roots();
    // A FAT volume reports no DACL, and drops one that is written to it.
    targets.retain(|root| !Dacl::read(root).is_ok_and(|dacl| dacl.is_null()));
    if let Some(profile_parent) = std::env::var_os("USERPROFILE")
        .map(PathBuf::from)
        .and_then(|profile| profile.parent().map(Path::to_path_buf))
    {
        if !targets.contains(&profile_parent) {
            targets.push(profile_parent);
        }
    }
    targets
}

fn fixed_drive_roots() -> Vec<PathBuf> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetLogicalDriveStringsW(nbufferlength: u32, lpbuffer: *mut u16) -> u32;
        fn GetDriveTypeW(lprootpathname: *const u16) -> u32;
    }
    const DRIVE_FIXED: u32 = 3;

    let mut buffer = [0u16; 512];
    // SAFETY: `buffer` holds `buffer.len()` u16s; the call writes a
    // nul-separated, double-nul-terminated list of root paths into it.
    let len = unsafe { GetLogicalDriveStringsW(buffer.len() as u32, buffer.as_mut_ptr()) };
    let mut roots = Vec::new();
    if len == 0 || len as usize > buffer.len() {
        return roots;
    }
    for root in buffer[..len as usize].split(|&unit| unit == 0) {
        if root.is_empty() {
            continue;
        }
        let mut with_nul = root.to_vec();
        with_nul.push(0);
        // SAFETY: `with_nul` is a nul-terminated UTF-16 root path.
        if unsafe { GetDriveTypeW(with_nul.as_ptr()) } == DRIVE_FIXED {
            roots.push(PathBuf::from(String::from_utf16_lossy(root)));
        }
    }
    roots
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dacl::tests::temp_dir;

    #[test]
    fn a_traverse_grant_is_seen_and_given_once() {
        let dir = temp_dir("traverse");
        let traverse = [traverse_grant().unwrap()];

        assert!(!granted(&dir, &traverse).unwrap());
        for _ in 0..2 {
            grant_traverse(&dir).unwrap();
            assert!(granted(&dir, &traverse).unwrap());
            assert_eq!(Dacl::read(&dir).unwrap().explicit().unwrap(), traverse);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
