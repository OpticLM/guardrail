//! Security identifiers: whom an ACE or a token entry is about.

#![cfg(windows)]

use std::ffi::OsStr;
use std::fmt::{self, Display, Formatter};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::ptr;
use std::slice;

use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::{ConvertSidToStringSidW, ConvertStringSidToSidW};
use windows_sys::Win32::Security::{
    CopySid, CreateWellKnownSid, DeriveCapabilitySidsFromName, GetLengthSid, PSID,
    WELL_KNOWN_SID_TYPE,
};

use crate::handle::bool_result;

/// How a capability SID starts: revision 1, ten sub-authorities, authority 15,
/// and the first sub-authority.
const CAPABILITY: [u8; 12] = [1, 10, 0, 0, 0, 0, 0, 15, 3, 0, 0, 0];
/// Where the hash of its name is: past the second sub-authority, 1024.
const HASH_AT: usize = CAPABILITY.len() + 4;
const OWN: &[u8; 16] = b"guardrail-policy";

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

    /// The SID of a capability that no token has but those guardrail makes. It
    /// is built like the ones of Windows, but the first half of the hash is the
    /// same in all, so that whoever finds an ACE can tell that it is guardrail's.
    pub(crate) fn own(name: &OsStr) -> io::Result<Self> {
        let Self(mut sid) = Self::capability(name)?;
        for (byte, own) in sid.iter_mut().skip(HASH_AT).zip(OWN) {
            *byte = *own;
        }
        Ok(Self(sid))
    }

    /// Whether [`Sid::own`] made this SID.
    pub(crate) fn is_own(&self) -> bool {
        self.0.starts_with(&CAPABILITY) && self.0.iter().skip(HASH_AT).take(OWN.len()).eq(OWN)
    }

    /// The half of the hash that tells one of [`Sid::own`]'s from another.
    pub(crate) fn distinction(&self) -> &[u8] {
        self.0.get(HASH_AT + OWN.len()..).unwrap_or_default()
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

/// The `S-1-…` form.
impl Display for Sid {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let mut text = ptr::null_mut();
        // SAFETY: the bytes are a valid SID. On success the call allocates
        // `text`, nul-terminated, which is read before it is freed.
        unsafe {
            bool_result(ConvertSidToStringSidW(self.as_psid(), &mut text))
                .map_err(|_| fmt::Error)?;
            let len = (0..).take_while(|&at| *text.add(at) != 0).count();
            let written = f.write_str(&String::from_utf16_lossy(slice::from_raw_parts(text, len)));
            LocalFree(text.cast());
            written
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_gives_the_same_sids_every_time_and_another_name_others() {
        let [name, other] = [r"allow C:\a", r"allow C:\b"].map(OsStr::new);
        for sid in [Sid::capability, Sid::own] {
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
    fn what_guardrail_made_can_be_told_from_what_it_did_not() {
        let own = Sid::own(OsStr::new("lpacCom")).unwrap();
        let of_windows = Sid::capability(OsStr::new("lpacCom")).unwrap();
        assert!(own.is_own());
        assert!(!of_windows.is_own());
        assert!(!Sid::parse("S-1-15-2-2").unwrap().is_own());
        assert_eq!(Sid::parse(&own.to_string()).unwrap(), own);
    }
}
