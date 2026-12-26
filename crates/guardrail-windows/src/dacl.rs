//! Reading and changing the DACLs of files, directories, and devices. Every
//! permission guardrail sets on the host is set by [`revise`].
//!
//! Windows has two ways to write a DACL. `SetNamedSecurityInfoW` also rewrites
//! the DACL of everything beneath a directory, on every call and even when no
//! inheritable ACE changed: minutes for a drive root or a home directory.
//! `SetFileSecurityW` writes the one object it names. [`Reach`] chooses between
//! them.

#![cfg(windows)]

use std::io;
use std::mem::{size_of, size_of_val};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;
use std::slice;
use std::sync::{Mutex, PoisonError};

use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::{
    DENY_ACCESS, EXPLICIT_ACCESS_W, GRANT_ACCESS, GetNamedSecurityInfoW, SE_FILE_OBJECT,
    SetEntriesInAclW, SetNamedSecurityInfoW, TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
};
use windows_sys::Win32::Security::{
    ACE_HEADER, ACL, AddAce, DACL_SECURITY_INFORMATION, GENERIC_MAPPING, GetAce, GetFileSecurityW,
    GetSecurityDescriptorControl, INHERIT_ONLY_ACE, INHERITED_ACE, InitializeAcl,
    InitializeSecurityDescriptor, MapGenericMask, NO_INHERITANCE, PSECURITY_DESCRIPTOR,
    SE_DACL_AUTO_INHERIT_REQ, SE_DACL_AUTO_INHERITED, SE_DACL_PROTECTED, SECURITY_DESCRIPTOR,
    SUB_CONTAINERS_AND_OBJECTS_INHERIT, SetFileSecurityW, SetSecurityDescriptorControl,
    SetSecurityDescriptorDacl, UNPROTECTED_DACL_SECURITY_INFORMATION,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ALL_ACCESS, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
};

use crate::handle::bool_result;
use crate::sid::Sid;

const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_DENIED_ACE_TYPE: u8 = 1;

/// Where an ACE applies, and so what writing it has to touch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reach {
    /// The object alone.
    Object,
    /// The directory and everything beneath it, now and later.
    Subtree,
}

/// Rights allowed or denied to one SID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Ace {
    pub(crate) sid: Sid,
    pub(crate) deny: bool,
    pub(crate) mask: u32,
}

impl Ace {
    pub(crate) fn allow(sid: Sid, mask: u32) -> Self {
        Self {
            sid,
            deny: false,
            mask,
        }
    }

    pub(crate) fn deny(sid: Sid, mask: u32) -> Self {
        Self {
            sid,
            deny: true,
            mask,
        }
    }

    /// Reads the bytes of an ACE. `None` when it is inherited, or neither a
    /// plain allow nor a plain deny.
    fn explicit(bytes: &[u8]) -> io::Result<Option<Self>> {
        // ACCESS_ALLOWED_ACE and ACCESS_DENIED_ACE: type, flags, u16 size, u32
        // mask, SID.
        let deny = match bytes[0] {
            _ if u32::from(bytes[1]) & INHERITED_ACE != 0 => return Ok(None),
            ACCESS_ALLOWED_ACE_TYPE => false,
            ACCESS_DENIED_ACE_TYPE => true,
            _ => return Ok(None),
        };
        // SAFETY: an ACE of either type ends in a valid SID.
        let sid = unsafe { Sid::copied(bytes[8..].as_ptr().cast_mut().cast()) }?;
        let mask = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        Ok(Some(Self { sid, deny, mask }))
    }

    /// The entry that makes `SetEntriesInAclW` add this ACE, valid while the
    /// ACE lives.
    fn entry(&self, reach: Reach) -> EXPLICIT_ACCESS_W {
        EXPLICIT_ACCESS_W {
            grfAccessPermissions: self.mask,
            grfAccessMode: if self.deny { DENY_ACCESS } else { GRANT_ACCESS },
            grfInheritance: match reach {
                Reach::Object => NO_INHERITANCE,
                Reach::Subtree => SUB_CONTAINERS_AND_OBJECTS_INHERIT,
            },
            Trustee: TRUSTEE_W {
                pMultipleTrustee: ptr::null_mut(),
                MultipleTrusteeOperation: 0,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_UNKNOWN,
                ptstrName: self.sid.as_psid().cast(),
            },
        }
    }
}

/// Take the rights in `revoked` out of the explicit ACEs of the object at
/// `path`, then add `granted`, in one write. All other ACEs stay as they are.
///
/// Always writes, because an interrupted [`Reach::Subtree`] write can leave a
/// directory right and its descendants wrong.
pub(crate) fn revise(
    path: &Path,
    reach: Reach,
    revoked: &[Ace],
    granted: &[Ace],
) -> io::Result<()> {
    static WRITES: Mutex<()> = Mutex::new(());
    let _one_at_a_time = WRITES.lock().unwrap_or_else(PoisonError::into_inner);

    let current = Dacl::read(path)?;
    if current.is_null() {
        if granted.is_empty() {
            return Ok(());
        }
        // Any DACL in its place would lock out everyone it does not name.
        return Err(io::Error::other(format!(
            "cannot safely modify the null DACL on {}",
            path.display()
        )));
    }

    let kept = current.without(revoked)?;
    let entries: Vec<EXPLICIT_ACCESS_W> = granted.iter().map(|ace| ace.entry(reach)).collect();
    let mut dacl = ptr::null_mut();
    // SAFETY: `entries` point into `granted`; both they and `kept` outlive the
    // call, which allocates `dacl`.
    win32_status(unsafe {
        SetEntriesInAclW(
            entries.len() as u32,
            entries.as_ptr(),
            kept.as_ptr().cast(),
            &mut dacl,
        )
    })?;
    let dacl = LocalAllocation(dacl.cast());

    match reach {
        // SAFETY: `dacl` holds a valid ACL.
        Reach::Object => unsafe { current.replace(path, dacl.0.cast()) },
        // Without the flag an object that was moved keeps the inherited ACEs of
        // where it came from. A protected DACL has to stay protected.
        Reach::Subtree => {
            let inherits = match current.is_protected(path)? {
                true => 0,
                false => UNPROTECTED_DACL_SECURITY_INFORMATION,
            };
            // SAFETY: nul-terminated path and valid ACL, both live for the call.
            win32_status(unsafe {
                SetNamedSecurityInfoW(
                    wide_null(path).as_ptr(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | inherits,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    dacl.0.cast(),
                    ptr::null_mut(),
                )
            })
        }
    }
}

/// The DACL of one object, as it was when read.
pub(crate) struct Dacl {
    /// Points into `descriptor`; null when the object has no DACL.
    acl: *mut ACL,
    descriptor: LocalAllocation,
}

impl Dacl {
    pub(crate) fn read(path: &Path) -> io::Result<Self> {
        let mut acl = ptr::null_mut();
        let mut descriptor = ptr::null_mut();
        // SAFETY: nul-terminated path and valid out-pointers. On success the
        // call allocates `descriptor`.
        win32_status(unsafe {
            GetNamedSecurityInfoW(
                wide_null(path).as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                &mut acl,
                ptr::null_mut(),
                &mut descriptor,
            )
        })?;
        Ok(Self {
            acl,
            descriptor: LocalAllocation(descriptor),
        })
    }

    pub(crate) fn is_null(&self) -> bool {
        self.acl.is_null()
    }

    /// Whether ACEs of the parent directory stay out of this DACL, which is
    /// that of the object at `path`.
    ///
    /// `GetNamedSecurityInfoW` also calls the DACL of an object protected that
    /// was moved here without `SE_DACL_AUTO_INHERITED`, because its ACEs are not
    /// those of its new parent. What the object has on disk decides.
    pub(crate) fn is_protected(&self, path: &Path) -> io::Result<bool> {
        Ok(control(self.descriptor.0)? & SE_DACL_PROTECTED != 0
            && stored_control(path)? & SE_DACL_PROTECTED != 0)
    }

    /// The object's own allow and deny ACEs, without the inherited ones.
    pub(crate) fn explicit(&self) -> io::Result<Vec<Ace>> {
        let aces = self.aces()?;
        aces.into_iter()
            .filter_map(|bytes| Ace::explicit(bytes).transpose())
            .collect()
    }

    /// Whether an ACE names `sid`, inherited or not.
    pub(crate) fn names(&self, sid: &Sid) -> io::Result<bool> {
        Ok(self.aces()?.iter().any(|ace| sid.starts(&ace[8..])))
    }

    /// Whether `sid` is allowed all of `mask` on the object and, if that is a
    /// directory, on what inherits from it.
    pub(crate) fn allows(&self, sid: &Sid, mask: u32, directory: bool) -> io::Result<bool> {
        let (mut here, mut beneath) = (0, 0);
        for ace in self.aces()? {
            if ace[0] != ACCESS_ALLOWED_ACE_TYPE || !sid.starts(&ace[8..]) {
                continue;
            }
            let flags = u32::from(ace[1]);
            let rights = specific(u32::from_le_bytes([ace[4], ace[5], ace[6], ace[7]]));
            if flags & INHERIT_ONLY_ACE == 0 {
                here |= rights;
            }
            if flags & SUB_CONTAINERS_AND_OBJECTS_INHERIT == SUB_CONTAINERS_AND_OBJECTS_INHERIT {
                beneath |= rights;
            }
        }
        Ok(here & mask == mask && (!directory || beneath & mask == mask))
    }

    /// Every ACE, as the bytes it occupies.
    fn aces(&self) -> io::Result<Vec<&[u8]>> {
        if self.is_null() {
            return Ok(Vec::new());
        }
        // SAFETY: a non-null `acl` is a valid ACL that lives as long as `self`,
        // and each of its ACEs states its own size.
        unsafe {
            (0..u32::from((*self.acl).AceCount))
                .map(|index| {
                    let mut ace = ptr::null_mut();
                    bool_result(GetAce(self.acl, index, &mut ace))?;
                    let size = (*ace.cast::<ACE_HEADER>()).AceSize;
                    Ok(slice::from_raw_parts(ace.cast(), usize::from(size)))
                })
                .collect()
        }
    }

    /// The ACL, which must not be null, minus the rights in `revoked`.
    fn without(&self, revoked: &[Ace]) -> io::Result<Vec<u32>> {
        // SAFETY: a non-null `acl` is a valid ACL.
        let ACL {
            AclRevision: revision,
            AclSize: size,
            ..
        } = unsafe { *self.acl };
        let revision = u32::from(revision);
        let mut acl = vec![0u32; usize::from(size).div_ceil(size_of::<u32>())];
        // SAFETY: `acl` has the stated length, and the alignment of an ACL.
        bool_result(unsafe {
            InitializeAcl(
                acl.as_mut_ptr().cast(),
                size_of_val(acl.as_slice()) as u32,
                revision,
            )
        })?;

        for ace in self.aces()? {
            let mut ace = ace.to_vec();
            if let Some(Ace { sid, deny, mask }) = Ace::explicit(&ace)? {
                let lost = revoked
                    .iter()
                    .filter(|revoked| revoked.sid == sid && revoked.deny == deny)
                    .fold(0, |lost, revoked| lost | revoked.mask);
                if lost != 0 && mask & !lost == 0 {
                    continue;
                }
                ace[4..8].copy_from_slice(&(mask & !lost).to_le_bytes());
            }
            // SAFETY: `ace` is a whole ACE, and `acl` has room for all of them.
            bool_result(unsafe {
                AddAce(
                    acl.as_mut_ptr().cast(),
                    revision,
                    u32::MAX,
                    ace.as_ptr().cast(),
                    ace.len() as u32,
                )
            })?;
        }
        Ok(acl)
    }

    /// Put `dacl` in this one's place at `path`, and touch nothing beneath it.
    ///
    /// # Safety
    ///
    /// `dacl` points to a valid ACL.
    unsafe fn replace(&self, path: &Path, dacl: *const ACL) -> io::Result<()> {
        const SECURITY_DESCRIPTOR_REVISION: u32 = 1;
        const INHERITANCE: u16 =
            SE_DACL_PROTECTED | SE_DACL_AUTO_INHERITED | SE_DACL_AUTO_INHERIT_REQ;

        let mut control = control(self.descriptor.0)?;
        // The kernel records SE_DACL_AUTO_INHERITED only when it is requested.
        if control & SE_DACL_AUTO_INHERITED != 0 {
            control |= SE_DACL_AUTO_INHERIT_REQ;
        }
        let mut replacement = SECURITY_DESCRIPTOR::default();
        let descriptor: PSECURITY_DESCRIPTOR = ptr::from_mut(&mut replacement).cast();
        // SAFETY: the caller vouches for `dacl`; the rest are locals.
        unsafe {
            bool_result(InitializeSecurityDescriptor(
                descriptor,
                SECURITY_DESCRIPTOR_REVISION,
            ))?;
            bool_result(SetSecurityDescriptorDacl(descriptor, 1, dacl, 0))?;
            bool_result(SetSecurityDescriptorControl(
                descriptor,
                INHERITANCE,
                control & INHERITANCE,
            ))?;
            bool_result(SetFileSecurityW(
                wide_null(path).as_ptr(),
                DACL_SECURITY_INFORMATION,
                descriptor,
            ))
        }
    }
}

/// The control bits of the security descriptor that the object at `path` has on
/// disk.
fn stored_control(path: &Path) -> io::Result<u16> {
    let path = wide_null(path);
    let mut bytes = 0;
    // SAFETY: nul-terminated path. Without a buffer the call only reports the
    // length it needs.
    unsafe {
        GetFileSecurityW(
            path.as_ptr(),
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            0,
            &mut bytes,
        )
    };
    let mut descriptor = vec![0u32; (bytes as usize).div_ceil(size_of::<u32>())];
    // SAFETY: `descriptor` has the `bytes` the call asked for.
    bool_result(unsafe {
        GetFileSecurityW(
            path.as_ptr(),
            DACL_SECURITY_INFORMATION,
            descriptor.as_mut_ptr().cast(),
            bytes,
            &mut bytes,
        )
    })?;
    control(descriptor.as_mut_ptr().cast())
}

/// The control bits of a valid security descriptor.
fn control(descriptor: PSECURITY_DESCRIPTOR) -> io::Result<u16> {
    let (mut control, mut revision) = (0, 0);
    // SAFETY: the caller has `descriptor` valid, and the out-pointers are.
    bool_result(unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) })?;
    Ok(control)
}

/// The file rights that `mask` stands for. An ACE that only descendants inherit
/// may hold generic rights, which Windows maps when it hands them down.
fn specific(mut mask: u32) -> u32 {
    let mapping = GENERIC_MAPPING {
        GenericRead: FILE_GENERIC_READ,
        GenericWrite: FILE_GENERIC_WRITE,
        GenericExecute: FILE_GENERIC_EXECUTE,
        GenericAll: FILE_ALL_ACCESS,
    };
    // SAFETY: both are locals.
    unsafe { MapGenericMask(&mut mask, &mapping) };
    mask
}

/// Memory that Windows allocated and the caller frees with `LocalFree`.
struct LocalAllocation(*mut core::ffi::c_void);

impl Drop for LocalAllocation {
    fn drop(&mut self) {
        // SAFETY: nothing else frees it, and `LocalFree` ignores null.
        unsafe { LocalFree(self.0) };
    }
}

fn wide_null(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain([0]).collect()
}

fn win32_status(status: u32) -> io::Result<()> {
    match status {
        0 => Ok(()),
        status => Err(io::Error::from_raw_os_error(status as i32)),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};

    use windows_sys::Win32::Security::WinAuthenticatedUserSid;
    use windows_sys::Win32::Storage::FileSystem::FILE_WRITE_DATA;

    use super::*;

    /// A new directory, by the verbatim path a canonical policy has.
    pub(crate) fn temp_dir(label: &str) -> PathBuf {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "guardrail-{label}-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed),
        ));
        std::fs::create_dir(&dir).unwrap();
        std::fs::canonicalize(dir).unwrap()
    }

    /// Cuts the object off from the ACEs of its parent, which come back when
    /// the parent's tree is written again.
    pub(crate) fn drop_inherited(path: &Path) {
        let own = grant(FILE_ALL_ACCESS);
        let mut dacl = ptr::null_mut();
        // SAFETY: the entry points into `own`, live for the call.
        let status =
            unsafe { SetEntriesInAclW(1, &own.entry(Reach::Object), ptr::null(), &mut dacl) };
        win32_status(status).unwrap();
        let dacl = LocalAllocation(dacl.cast());
        // SAFETY: `dacl` holds a valid ACL.
        unsafe { Dacl::read(path).unwrap().replace(path, dacl.0.cast()) }.unwrap();
        assert!(!inherits(path));
    }

    pub(crate) fn inherits(path: &Path) -> bool {
        let dacl = Dacl::read(path).unwrap();
        let aces = dacl.aces().unwrap();
        aces.iter()
            .any(|ace| u32::from(ace[1]) & INHERITED_ACE != 0)
    }

    fn state(path: &Path) -> (Vec<Vec<u8>>, u16) {
        let dacl = Dacl::read(path).unwrap();
        let aces = dacl.aces().unwrap().into_iter().map(<[u8]>::to_vec);
        (aces.collect(), control(dacl.descriptor.0).unwrap())
    }

    fn grant(mask: u32) -> Ace {
        Ace::allow(Sid::well_known(WinAuthenticatedUserSid).unwrap(), mask)
    }

    #[test]
    fn reach_decides_whether_what_is_beneath_changes() {
        let dir = temp_dir("reach");
        let child = dir.join("child");
        std::fs::write(&child, "").unwrap();
        let inheritance = state(&dir).1;
        let before = state(&child);

        revise(&dir, Reach::Object, &[], &[grant(FILE_GENERIC_READ)]).unwrap();
        assert_eq!(
            Dacl::read(&dir).unwrap().explicit().unwrap(),
            [grant(FILE_GENERIC_READ)]
        );
        assert_eq!(state(&dir).1, inheritance);
        assert_eq!(state(&child), before);

        revise(&dir, Reach::Subtree, &[], &[grant(FILE_GENERIC_READ)]).unwrap();
        assert_ne!(state(&child).0, before.0);
        revise(&dir, Reach::Subtree, &[grant(u32::MAX)], &[]).unwrap();
        assert_eq!(state(&child).0, before.0);

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn revoking_a_grant_leaves_the_rights_that_were_there_before() {
        let dir = temp_dir("revoke");
        revise(&dir, Reach::Object, &[], &[grant(FILE_GENERIC_READ)]).unwrap();
        let before = state(&dir);

        revise(&dir, Reach::Object, &[], &[grant(FILE_WRITE_DATA)]).unwrap();
        assert_ne!(state(&dir), before);
        revise(&dir, Reach::Object, &[grant(FILE_WRITE_DATA)], &[]).unwrap();
        assert_eq!(state(&dir), before);

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn only_a_grant_that_reaches_a_whole_tree_allows_it() {
        let dir = temp_dir("allows");
        let child = dir.join("child");
        let Ace { sid, mask, .. } = grant(FILE_GENERIC_READ);
        let allows = |path: &Path, mask, directory| {
            let dacl = Dacl::read(path).unwrap();
            dacl.allows(&sid, mask, directory).unwrap()
        };

        revise(&dir, Reach::Object, &[], &[grant(mask)]).unwrap();
        assert!(!allows(&dir, mask, true));
        revise(&dir, Reach::Subtree, &[], &[grant(mask)]).unwrap();
        std::fs::write(&child, "").unwrap();
        assert!(allows(&dir, mask, true));
        assert!(allows(&child, mask, false));
        assert!(!allows(&dir, mask | FILE_WRITE_DATA, true));

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn generic_rights_stand_for_file_rights() {
        use windows_sys::Win32::Foundation::{GENERIC_EXECUTE, GENERIC_READ};

        assert_eq!(
            specific(GENERIC_READ | GENERIC_EXECUTE),
            FILE_GENERIC_READ | FILE_GENERIC_EXECUTE
        );
        assert_eq!(specific(FILE_WRITE_DATA), FILE_WRITE_DATA);
    }

    #[test]
    fn a_null_dacl_is_never_replaced() {
        let dir = temp_dir("null");
        // SAFETY: a DACL may be null.
        unsafe { Dacl::read(&dir).unwrap().replace(&dir, ptr::null()) }.unwrap();

        revise(&dir, Reach::Object, &[], &[grant(FILE_GENERIC_READ)]).unwrap_err();
        revise(&dir, Reach::Object, &[grant(FILE_GENERIC_READ)], &[]).unwrap();
        assert!(Dacl::read(&dir).unwrap().is_null());

        let _ = std::fs::remove_dir_all(dir);
    }
}
