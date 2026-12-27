//! Reading and changing the DACLs of files, directories, and devices. Every
//! ACE guardrail puts on the host is put there by [`revise`].
//!
//! Windows has two ways to write a DACL. `SetNamedSecurityInfoW` also rewrites
//! the DACL of everything beneath a directory, on every call and even when no
//! inheritable ACE changed: minutes for a drive root or a home directory.
//! `SetFileSecurityW` writes the one object it names. The [`Reach`] of the ACEs
//! that change decides between them.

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
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW, SDDL_REVISION_1,
    SE_FILE_OBJECT, SetNamedSecurityInfoW,
};
use windows_sys::Win32::Security::{
    ACE_HEADER, ACL, ATTRIBUTE_SECURITY_INFORMATION, AddAce, DACL_SECURITY_INFORMATION,
    GENERIC_MAPPING, GetAce, GetFileSecurityW, GetSecurityDescriptorControl,
    GetSecurityDescriptorDacl, GetSecurityDescriptorSacl, INHERIT_ONLY_ACE, INHERITED_ACE,
    InitializeAcl, InitializeSecurityDescriptor, MapGenericMask, PSECURITY_DESCRIPTOR,
    SE_DACL_AUTO_INHERIT_REQ, SE_DACL_AUTO_INHERITED, SE_DACL_PROTECTED, SECURITY_DESCRIPTOR,
    SUB_CONTAINERS_AND_OBJECTS_INHERIT, SetFileSecurityW, SetSecurityDescriptorControl,
    SetSecurityDescriptorDacl, UNPROTECTED_DACL_SECURITY_INFORMATION,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ALL_ACCESS, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
};
use windows_sys::core::BOOL;

use crate::handle::bool_result;
use crate::mark::Mark;
use crate::sid::Sid;

pub(crate) const ACL_REVISION: u32 = 2;
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_ALLOWED_CALLBACK_ACE_TYPE: u8 = 9;

/// Where an ACE applies, and so what writing it has to touch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reach {
    /// The object alone.
    Object,
    /// The directory and everything beneath it, now and later.
    Subtree,
}

/// Rights allowed to one SID.
#[derive(Debug, Clone)]
pub(crate) struct Ace {
    pub(crate) sid: Sid,
    pub(crate) mask: u32,
    pub(crate) reach: Reach,
    /// Marks that keep the ACE from holding on an object that has one of them.
    /// Not known of an ACE that was read.
    pub(crate) unless: Vec<Mark>,
}

impl Ace {
    pub(crate) fn new(sid: Sid, mask: u32, reach: Reach) -> Self {
        Self {
            sid,
            mask,
            reach,
            unless: Vec::new(),
        }
    }

    /// Whether `other` allows the same. A SID stands for the marks too.
    pub(crate) fn is(&self, other: &Self) -> bool {
        (&self.sid, self.mask, self.reach) == (&other.sid, other.mask, other.reach)
    }

    /// Reads the bytes of an ACE. `None` when it is inherited, or allows nothing.
    fn explicit(ace: &[u8]) -> io::Result<Option<Self>> {
        let Some((flags, mask, sid)) = allowed(ace) else {
            return Ok(None);
        };
        if flags & INHERITED_ACE != 0 {
            return Ok(None);
        }
        // SAFETY: an ACE that allows something has a valid SID past its mask.
        let sid = unsafe { Sid::copied(sid.as_ptr().cast_mut().cast()) }?;
        let reach = match flags & SUB_CONTAINERS_AND_OBJECTS_INHERIT {
            0 => Reach::Object,
            _ => Reach::Subtree,
        };
        Ok(Some(Self::new(sid, mask, reach)))
    }

    fn bytes(&self) -> io::Result<Vec<u8>> {
        let Self { sid, mask, .. } = self;
        let flags = match self.reach {
            Reach::Object => "",
            Reach::Subtree => "OICI",
        };
        let unmarked: Vec<_> = self
            .unless
            .iter()
            .map(|mark| format!("!(Exists @Resource.{mark})"))
            .collect();
        sddl_ace(&match &unmarked[..] {
            [] => format!("D:(A;{flags};{mask:#x};;;{sid})"),
            unmarked => {
                let unmarked = unmarked.join(" && ");
                format!("D:(XA;{flags};{mask:#x};;;{sid};({unmarked}))")
            }
        })
    }
}

/// The flags, the mask, and what starts with the SID of an ACE that allows
/// something, be it on a condition.
fn allowed(ace: &[u8]) -> Option<(u32, u32, &[u8])> {
    // ACCESS_ALLOWED_ACE and ACCESS_ALLOWED_CALLBACK_ACE: type, flags, u16 size,
    // u32 mask, SID.
    let (header, sid) = ace.split_at_checked(8)?;
    let &[kind, flags, _, _, a, b, c, d] = header else {
        return None;
    };
    matches!(
        kind,
        ACCESS_ALLOWED_ACE_TYPE | ACCESS_ALLOWED_CALLBACK_ACE_TYPE
    )
    .then(|| (u32::from(flags), u32::from_le_bytes([a, b, c, d]), sid))
}

/// Take those of the object's own ACEs that allow something, and that `kept`
/// does not keep, off the object at `path`, and add `granted`, in one write. All
/// other ACEs stay as they are.
pub(crate) fn revise(path: &Path, kept: impl Fn(&Ace) -> bool, granted: &[Ace]) -> io::Result<()> {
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

    let mut reach = Reach::Object;
    let mut widen = |ace: &Ace| {
        if ace.reach == Reach::Subtree {
            reach = Reach::Subtree;
        }
    };
    let (mut explicit, mut inherited) = (Vec::new(), Vec::new());
    for ace in current.aces()? {
        if ace
            .get(1)
            .is_some_and(|flags| u32::from(*flags) & INHERITED_ACE != 0)
        {
            inherited.push(ace.to_vec());
            continue;
        }
        match Ace::explicit(ace)? {
            Some(allowed) if !kept(&allowed) => widen(&allowed),
            _ => explicit.push(ace.to_vec()),
        }
    }
    // In the order Windows keeps, an object's own ACEs come before those it
    // inherits, and among its own the ones that deny come first.
    for ace in granted {
        widen(ace);
        explicit.push(ace.bytes()?);
    }
    explicit.append(&mut inherited);
    current.write(path, reach, &explicit)
}

/// Have the object at `path`, and everything beneath it, inherit anew what its
/// parent hands down.
pub(crate) fn inherit(path: &Path) -> io::Result<()> {
    let current = Dacl::read(path)?;
    let aces: Vec<_> = current.aces()?.into_iter().map(<[u8]>::to_vec).collect();
    current.write(path, Reach::Subtree, &aces)
}

/// The DACL of one object, as it was when read.
pub(crate) struct Dacl {
    /// Points into `descriptor`; null when the object has no DACL.
    acl: *mut ACL,
    descriptor: Descriptor,
}

enum Descriptor {
    Allocated(LocalAllocation),
    Stored(Vec<u32>),
}

impl Dacl {
    /// With the ACEs of the parent directory told from the object's own, also
    /// where the object does not say. That takes a look at the parents.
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
            descriptor: Descriptor::Allocated(LocalAllocation(descriptor)),
        })
    }

    /// As it is on disk, and with the object's resource attributes: enough to
    /// see what it allows, and several times faster than [`Dacl::read`].
    pub(crate) fn stored(path: &Path) -> io::Result<Self> {
        /// Enough for most, so that one call does.
        const LIKELY: usize = 512;

        let path = wide_null(path);
        let mut descriptor = vec![0u32; LIKELY];
        loop {
            let size = size_of_val(descriptor.as_slice()) as u32;
            let mut needed = 0;
            // SAFETY: nul-terminated path, and `descriptor` has the stated size.
            let read = bool_result(unsafe {
                GetFileSecurityW(
                    path.as_ptr(),
                    DACL_SECURITY_INFORMATION | ATTRIBUTE_SECURITY_INFORMATION,
                    descriptor.as_mut_ptr().cast(),
                    size,
                    &mut needed,
                )
            });
            match read {
                Err(_) if needed > size => {
                    descriptor.resize((needed as usize).div_ceil(size_of::<u32>()), 0);
                }
                read => {
                    read?;
                    break;
                }
            }
        }
        let mut stored = Self {
            acl: ptr::null_mut(),
            descriptor: Descriptor::Stored(descriptor),
        };
        stored.acl = stored.part(GetSecurityDescriptorDacl)?;
        Ok(stored)
    }

    pub(crate) fn is_null(&self) -> bool {
        self.acl.is_null()
    }

    /// Whether ACEs of the parent directory stay out of a [`Dacl::stored`] one.
    /// `GetNamedSecurityInfoW` says so too of an object that was moved here
    /// without `SE_DACL_AUTO_INHERITED`, because its ACEs are not those of its
    /// new parent.
    pub(crate) fn is_protected(&self) -> io::Result<bool> {
        Ok(control(self.descriptor.as_ptr())? & SE_DACL_PROTECTED != 0)
    }

    /// The resource attributes of an object whose DACL is a [`Dacl::stored`] one.
    pub(crate) fn attributes(&self) -> io::Result<Vec<&[u8]>> {
        let sacl = self.part(GetSecurityDescriptorSacl)?;
        // SAFETY: `sacl` is null or a valid ACL, and lives as long as `self`.
        unsafe { aces(sacl) }
    }

    /// The ACL that `get` finds in the descriptor.
    fn part(&self, get: GetAcl) -> io::Result<*mut ACL> {
        // SAFETY: the descriptor is valid.
        unsafe { acl_in(self.descriptor.as_ptr(), get) }
    }

    /// The object's own ACEs that allow something, without the inherited ones.
    pub(crate) fn explicit(&self) -> io::Result<Vec<Ace>> {
        let aces = self.aces()?;
        aces.into_iter()
            .filter_map(|bytes| Ace::explicit(bytes).transpose())
            .collect()
    }

    /// Whether an ACE allows `sid` something, inherited or not.
    pub(crate) fn names(&self, sid: &Sid) -> io::Result<bool> {
        let aces = self.aces()?;
        let mut allowed = aces.iter().filter_map(|ace| allowed(ace));
        Ok(allowed.any(|(_, _, named)| sid.starts(named)))
    }

    /// What is allowed to `sids` on no condition: the rights on the object, and
    /// those on what inherits from it.
    pub(crate) fn rights(&self, sids: &[Sid]) -> io::Result<(u32, u32)> {
        let (mut here, mut beneath) = (0, 0);
        for ace in self.aces()? {
            let Some((flags, mask, named)) = allowed(ace) else {
                continue;
            };
            if ace.first() != Some(&ACCESS_ALLOWED_ACE_TYPE)
                || !sids.iter().any(|sid| sid.starts(named))
            {
                continue;
            }
            if flags & INHERIT_ONLY_ACE == 0 {
                here |= specific(mask);
            }
            if flags & SUB_CONTAINERS_AND_OBJECTS_INHERIT == SUB_CONTAINERS_AND_OBJECTS_INHERIT {
                beneath |= specific(mask);
            }
        }
        Ok((here, beneath))
    }

    /// Every ACE, as the bytes it occupies.
    fn aces(&self) -> io::Result<Vec<&[u8]>> {
        // SAFETY: `acl` is null or a valid ACL, and lives as long as `self`.
        unsafe { aces(self.acl) }
    }

    /// Put `aces` in this DACL's place at `path`.
    ///
    /// Always writes, because an interrupted [`Reach::Subtree`] write can leave a
    /// directory right and its descendants wrong.
    fn write(&self, path: &Path, reach: Reach, aces: &[Vec<u8>]) -> io::Result<()> {
        static WRITES: Mutex<()> = Mutex::new(());
        let _one_at_a_time = WRITES.lock().unwrap_or_else(PoisonError::into_inner);

        let dacl = acl_of(aces)?;
        if reach == Reach::Object {
            // SAFETY: `dacl` holds a valid ACL.
            return unsafe { self.replace(path, dacl.as_ptr().cast()) };
        }
        // Without the flag an object that was moved keeps the inherited ACEs of
        // where it came from. A protected DACL has to stay protected.
        let inherits = match Self::stored(path)?.is_protected()? {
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
                dacl.as_ptr().cast(),
                ptr::null_mut(),
            )
        })
    }

    /// Put `dacl` in this one's place at `path`, and touch nothing beneath it.
    ///
    /// # Safety
    ///
    /// `dacl` is null or points to a valid ACL.
    unsafe fn replace(&self, path: &Path, dacl: *const ACL) -> io::Result<()> {
        const SECURITY_DESCRIPTOR_REVISION: u32 = 1;
        const INHERITANCE: u16 =
            SE_DACL_PROTECTED | SE_DACL_AUTO_INHERITED | SE_DACL_AUTO_INHERIT_REQ;

        let mut control = control(self.descriptor.as_ptr())?;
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

impl Descriptor {
    fn as_ptr(&self) -> PSECURITY_DESCRIPTOR {
        match self {
            Self::Allocated(LocalAllocation(descriptor)) => *descriptor,
            Self::Stored(descriptor) => descriptor.as_ptr().cast_mut().cast(),
        }
    }
}

/// `GetSecurityDescriptorDacl`, or its like for the SACL.
type GetAcl =
    unsafe extern "system" fn(PSECURITY_DESCRIPTOR, *mut BOOL, *mut *mut ACL, *mut BOOL) -> BOOL;

/// The ACL that `get` finds in `descriptor`; null when there is none.
///
/// # Safety
///
/// `descriptor` is valid. The ACL lives as long.
unsafe fn acl_in(descriptor: PSECURITY_DESCRIPTOR, get: GetAcl) -> io::Result<*mut ACL> {
    let (mut present, mut acl, mut defaulted) = (0, ptr::null_mut(), 0);
    // SAFETY: the caller vouches for `descriptor`, and the rest are locals.
    bool_result(unsafe { get(descriptor, &mut present, &mut acl, &mut defaulted) })?;
    Ok(if present == 0 { ptr::null_mut() } else { acl })
}

/// Every ACE of an ACL, as the bytes it occupies.
///
/// # Safety
///
/// `acl` is null or points to a valid ACL that outlives `'a`.
pub(crate) unsafe fn aces<'a>(acl: *const ACL) -> io::Result<Vec<&'a [u8]>> {
    if acl.is_null() {
        return Ok(Vec::new());
    }
    // SAFETY: the caller vouches for `acl`, and each of its ACEs states its own
    // size.
    unsafe {
        (0..u32::from((*acl).AceCount))
            .map(|index| {
                let mut ace = ptr::null_mut();
                bool_result(GetAce(acl, index, &mut ace))?;
                let size = (*ace.cast::<ACE_HEADER>()).AceSize;
                Ok(slice::from_raw_parts(ace.cast(), usize::from(size)))
            })
            .collect()
    }
}

/// An ACL of `aces`, in their order.
pub(crate) fn acl_of(aces: &[Vec<u8>]) -> io::Result<Vec<u32>> {
    let size = size_of::<ACL>() + aces.iter().map(Vec::len).sum::<usize>();
    let mut acl = vec![0u32; size.div_ceil(size_of::<u32>())];
    // SAFETY: `acl` has the stated length, and the alignment of an ACL.
    bool_result(unsafe {
        InitializeAcl(
            acl.as_mut_ptr().cast(),
            size_of_val(acl.as_slice()) as u32,
            ACL_REVISION,
        )
    })?;
    for ace in aces {
        // SAFETY: `ace` is a whole ACE, and `acl` has room for all of them.
        bool_result(unsafe {
            AddAce(
                acl.as_mut_ptr().cast(),
                ACL_REVISION,
                u32::MAX,
                ace.as_ptr().cast(),
                ace.len() as u32,
            )
        })?;
    }
    Ok(acl)
}

/// The bytes of the one ACE in `text`, a DACL (`D:`) or SACL (`S:`) in the
/// notation of Windows.
pub(crate) fn sddl_ace(text: &str) -> io::Result<Vec<u8>> {
    let get: GetAcl = if text.starts_with("D:") {
        GetSecurityDescriptorDacl
    } else {
        GetSecurityDescriptorSacl
    };
    let wide: Vec<u16> = text.encode_utf16().chain([0]).collect();
    let mut descriptor = ptr::null_mut();
    // SAFETY: `wide` is nul-terminated. On success the call allocates
    // `descriptor`, which outlives the ACE that is copied from it.
    unsafe {
        bool_result(ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            ptr::null_mut(),
        ))?;
        let descriptor = LocalAllocation(descriptor);
        let ace = aces(acl_in(descriptor.0, get)?)?;
        let ace = ace.first().map(|ace| ace.to_vec());
        ace.ok_or_else(|| io::Error::other("an ACL without an ACE"))
    }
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
pub(crate) struct LocalAllocation(pub(crate) *mut core::ffi::c_void);

impl Drop for LocalAllocation {
    fn drop(&mut self) {
        // SAFETY: nothing else frees it, and `LocalFree` ignores null.
        unsafe { LocalFree(self.0) };
    }
}

pub(crate) fn wide_null(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain([0]).collect()
}

pub(crate) fn win32_status(status: u32) -> io::Result<()> {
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
        put(
            path,
            &[grant(FILE_ALL_ACCESS, Reach::Object).bytes().unwrap()],
        );
        assert!(!inherits(path));
    }

    /// Makes `aces` all that the object has.
    pub(crate) fn put(path: &Path, aces: &[Vec<u8>]) {
        let dacl = Dacl::read(path).unwrap();
        dacl.write(path, Reach::Object, aces).unwrap();
    }

    pub(crate) fn inherits(path: &Path) -> bool {
        let dacl = Dacl::read(path).unwrap();
        let aces = dacl.aces().unwrap();
        aces.iter()
            .any(|ace| u32::from(ace[1]) & INHERITED_ACE != 0)
    }

    /// Every ACE of the object at `path`, and the control bits of its DACL.
    pub(crate) fn state(path: &Path) -> (Vec<Vec<u8>>, u16) {
        let dacl = Dacl::read(path).unwrap();
        let aces = dacl.aces().unwrap().into_iter().map(<[u8]>::to_vec);
        (aces.collect(), control(dacl.descriptor.as_ptr()).unwrap())
    }

    fn grant(mask: u32, reach: Reach) -> Ace {
        Ace::new(
            Sid::well_known(WinAuthenticatedUserSid).unwrap(),
            mask,
            reach,
        )
    }

    #[test]
    fn reach_decides_whether_what_is_beneath_changes() {
        let dir = temp_dir("reach");
        let child = dir.join("child");
        std::fs::write(&child, "").unwrap();
        let before = state(&child);
        let inheritance = state(&dir).1;

        let object = grant(FILE_GENERIC_READ, Reach::Object);
        revise(&dir, |_| true, std::slice::from_ref(&object)).unwrap();
        let [own] = &Dacl::read(&dir).unwrap().explicit().unwrap()[..] else {
            panic!("one ACE was added");
        };
        assert!(own.is(&object));
        assert_eq!(state(&dir).1, inheritance);
        assert_eq!(state(&child), before);

        revise(&dir, |_| true, &[grant(FILE_GENERIC_READ, Reach::Subtree)]).unwrap();
        assert_ne!(state(&child).0, before.0);
        revise(&dir, |_| false, &[]).unwrap();
        assert_eq!(state(&child).0, before.0);

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn what_was_there_before_stays_when_an_ace_comes_and_goes() {
        let dir = temp_dir("revoke");
        revise(&dir, |_| true, &[grant(FILE_GENERIC_READ, Reach::Object)]).unwrap();
        let before = state(&dir);

        revise(&dir, |_| true, &[grant(FILE_WRITE_DATA, Reach::Object)]).unwrap();
        assert_ne!(state(&dir), before);
        revise(&dir, |ace| ace.mask != FILE_WRITE_DATA, &[]).unwrap();
        assert_eq!(state(&dir), before);

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn rights_are_told_apart_by_what_they_reach() {
        let dir = temp_dir("rights");
        let child = dir.join("child");
        let sid = [grant(0, Reach::Object).sid];
        let rights = |path: &Path| Dacl::read(path).unwrap().rights(&sid).unwrap();
        let (here, beneath) = rights(&dir);

        revise(&dir, |_| true, &[grant(FILE_GENERIC_WRITE, Reach::Object)]).unwrap();
        assert_eq!(rights(&dir), (here | FILE_GENERIC_WRITE, beneath));
        revise(&dir, |_| true, &[grant(FILE_GENERIC_READ, Reach::Subtree)]).unwrap();
        std::fs::write(&child, "").unwrap();
        let read = FILE_GENERIC_READ;
        assert_eq!(rights(&dir).1, beneath | read);
        assert_eq!(rights(&child), (beneath | read, 0));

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

        revise(&dir, |_| true, &[grant(FILE_GENERIC_READ, Reach::Object)]).unwrap_err();
        revise(&dir, |_| false, &[]).unwrap();
        assert!(Dacl::read(&dir).unwrap().is_null());

        let _ = std::fs::remove_dir_all(dir);
    }
}
