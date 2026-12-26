//! Security identifiers: whom an ACE or a token entry is about.

#![cfg(windows)]

use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::ptr;
use std::slice;

use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
use windows_sys::Win32::Security::{
    CopySid, CreateWellKnownSid, DeriveCapabilitySidsFromName, GetLengthSid, PSID,
    WELL_KNOWN_SID_TYPE,
};

use crate::handle::bool_result;

/// The bytes of a SID, which hold no pointers and are equal when it is.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Sid(Vec<u8>);

impl Sid {
    /// # Safety
    ///
    /// `sid` points to a valid SID.
    pub(crate) unsafe fn copied(sid: PSID) -> io::Result<Self> {
        // SAFETY: the caller vouches for `sid`, and `storage` has its length.
        unsafe {
            let len = GetLengthSid(sid);
            let mut storage = vec![0; len as usize];
            bool_result(CopySid(len, storage.as_mut_ptr().cast(), sid))?;
            Ok(Self(storage))
        }
    }

    pub(crate) fn well_known(kind: WELL_KNOWN_SID_TYPE) -> io::Result<Self> {
        let mut len = 0;
        // SAFETY: without a buffer the call only reports the length it needs.
        unsafe { CreateWellKnownSid(kind, ptr::null_mut(), ptr::null_mut(), &mut len) };
        let mut storage = vec![0; len as usize];
        // SAFETY: `storage` has the `len` bytes the call asked for.
        bool_result(unsafe {
            CreateWellKnownSid(kind, ptr::null_mut(), storage.as_mut_ptr().cast(), &mut len)
        })?;
        Ok(Self(storage))
    }

    /// The SID written as `text`, in the `S-1-…` form.
    pub(crate) fn parse(text: &str) -> io::Result<Self> {
        let text: Vec<u16> = text.encode_utf16().chain([0]).collect();
        let mut sid = ptr::null_mut();
        // SAFETY: `text` is nul-terminated. On success the call allocates
        // `sid`, which is copied before it is freed.
        unsafe {
            bool_result(ConvertStringSidToSidW(text.as_ptr(), &mut sid))?;
            let copy = Self::copied(sid);
            LocalFree(sid);
            copy
        }
    }

    /// The SID of the capability called `name`: `S-1-15-3-1024-…`, ending in the
    /// SHA-256 of the name, whose letter case Windows ignores.
    pub(crate) fn capability(name: &OsStr) -> io::Result<Self> {
        let name: Vec<u16> = name.encode_wide().chain([0]).collect();
        let (mut groups, mut group_count) = (ptr::null_mut(), 0);
        let (mut capabilities, mut capability_count) = (ptr::null_mut(), 0);
        // SAFETY: `name` is nul-terminated. On success the call allocates both
        // arrays and each SID in them.
        unsafe {
            bool_result(DeriveCapabilitySidsFromName(
                name.as_ptr(),
                &mut groups,
                &mut group_count,
                &mut capabilities,
                &mut capability_count,
            ))?;
            // One name has one capability SID.
            let copy = Self::copied(*capabilities);
            for (sids, count) in [(groups, group_count), (capabilities, capability_count)] {
                for sid in slice::from_raw_parts(sids, count as usize) {
                    LocalFree(*sid);
                }
                LocalFree(sids.cast());
            }
            copy
        }
    }

    /// A SID that nobody has but the tokens guardrail gives it to: `S-1-0-…`,
    /// ending in the SHA-256 of `name`.
    pub(crate) fn private(name: &OsStr) -> io::Result<Self> {
        const REVISION: u8 = 1;
        const NULL_AUTHORITY: [u8; 6] = [0; 6];
        let Self(capability) = Self::capability(name)?;
        let hash = &capability[capability.len() - 32..];
        let mut sid = vec![REVISION, (hash.len() / 4) as u8];
        sid.extend(NULL_AUTHORITY);
        sid.extend(hash);
        Ok(Self(sid))
    }

    /// Whether `bytes` start with this SID. A SID states its own length, so
    /// that no other can start with it.
    pub(crate) fn starts(&self, bytes: &[u8]) -> bool {
        bytes.starts_with(&self.0)
    }

    pub(crate) fn as_psid(&self) -> PSID {
        self.0.as_ptr().cast_mut().cast()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_gives_the_same_sids_every_time_and_another_name_others() {
        let [name, other] = [r"allow C:\a", r"allow C:\b"].map(OsStr::new);
        for sid in [Sid::capability, Sid::private] {
            assert_eq!(sid(name).unwrap(), sid(name).unwrap());
            assert_ne!(sid(name).unwrap(), sid(other).unwrap());
        }
        assert_eq!(
            Sid::capability(OsStr::new("lpacCom")).unwrap(),
            Sid::parse(concat!(
                "S-1-15-3-1024-2405443489-874036122-4286035555-1823921565",
                "-1746547431-2453885448-3625952902-991631256"
            ))
            .unwrap()
        );
    }

    #[test]
    fn a_private_sid_is_one_that_windows_takes() {
        use windows_sys::Win32::Security::IsValidSid;

        let sid = Sid::private(OsStr::new("deny")).unwrap();
        // SAFETY: `sid` is as long as its count of sub-authorities says.
        assert_ne!(unsafe { IsValidSid(sid.as_psid()) }, 0);
        assert_eq!(unsafe { GetLengthSid(sid.as_psid()) } as usize, sid.0.len());
    }
}
