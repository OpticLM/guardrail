//! Security identifiers: whom an ACE or a token entry is about.

#![cfg(windows)]

use std::io;
use std::ptr;

use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
use windows_sys::Win32::Security::{
    CopySid, CreateWellKnownSid, GetLengthSid, PSID, WELL_KNOWN_SID_TYPE,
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

    pub(crate) fn as_psid(&self) -> PSID {
        self.0.as_ptr().cast_mut().cast()
    }
}
