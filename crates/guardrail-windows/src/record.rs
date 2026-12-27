//! What guardrail has changed for this user and would not find again: the paths
//! whose permissions it changed, and the AppContainer profiles it made. Nothing
//! but [`crate::cleanup_user`] reads it.
//!
//! It is in the registry because a value there is written or removed whole,
//! whichever processes do so at once.

#![cfg(windows)]

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS};
use windows_sys::Win32::System::Registry::{
    HKEY_CURRENT_USER, KEY_QUERY_VALUE, REG_NONE, RegCloseKey, RegDeleteKeyValueW, RegDeleteTreeW,
    RegEnumValueW, RegOpenKeyExW, RegSetKeyValueW,
};

use crate::dacl::win32_status;

const KEY: &str = r"Software\guardrail";

/// A key with one value for each entry, which is the value's name.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Record {
    Paths,
    Profiles,
}

impl Record {
    fn key(self) -> Vec<u16> {
        wide_null(match self {
            Self::Paths => r"Software\guardrail\Paths",
            Self::Profiles => r"Software\guardrail\Profiles",
        })
    }

    pub(crate) fn add(self, entry: &OsStr) -> io::Result<()> {
        // SAFETY: nul-terminated strings, and no data.
        win32_status(unsafe {
            RegSetKeyValueW(
                HKEY_CURRENT_USER,
                self.key().as_ptr(),
                wide_null(entry).as_ptr(),
                REG_NONE,
                ptr::null(),
                0,
            )
        })
    }

    pub(crate) fn remove(self, entry: &OsStr) -> io::Result<()> {
        // SAFETY: nul-terminated strings.
        present(unsafe {
            RegDeleteKeyValueW(
                HKEY_CURRENT_USER,
                self.key().as_ptr(),
                wide_null(entry).as_ptr(),
            )
        })
        .map(|_| ())
    }

    pub(crate) fn entries(self) -> io::Result<Vec<OsString>> {
        /// The longest name a value can have, and its nul.
        const NAME: usize = 16_384;

        let mut key = ptr::null_mut();
        // SAFETY: nul-terminated string and valid out-pointer.
        if !present(unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                self.key().as_ptr(),
                0,
                KEY_QUERY_VALUE,
                &mut key,
            )
        })? {
            return Ok(Vec::new());
        }
        let mut name = vec![0; NAME];
        let entries = (0..)
            .map_while(|index| {
                let mut len = name.len() as u32;
                // SAFETY: `key` is open, and `name` holds `len` units.
                let status = unsafe {
                    RegEnumValueW(
                        key,
                        index,
                        name.as_mut_ptr(),
                        &mut len,
                        ptr::null(),
                        ptr::null_mut(),
                        ptr::null_mut(),
                        ptr::null_mut(),
                    )
                };
                (status != ERROR_NO_MORE_ITEMS).then(|| {
                    win32_status(status)?;
                    Ok(OsString::from_wide(
                        name.get(..len as usize).unwrap_or_default(),
                    ))
                })
            })
            .collect();
        // SAFETY: opened above, and not used after.
        unsafe { RegCloseKey(key) };
        entries
    }
}

/// Removes the record, and all that is in it.
pub(crate) fn remove() -> io::Result<()> {
    // SAFETY: nul-terminated string.
    present(unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, wide_null(KEY).as_ptr()) }).map(|_| ())
}

/// Whether what the call was about is there.
fn present(status: u32) -> io::Result<bool> {
    match status {
        ERROR_FILE_NOT_FOUND => Ok(false),
        status => win32_status(status).map(|()| true),
    }
}

fn wide_null(value: impl AsRef<OsStr>) -> Vec<u16> {
    value.as_ref().encode_wide().chain([0]).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_entry_is_there_once_until_it_is_removed() {
        let entry = OsString::from(format!(r"\\?\C:\guardrail tëst {}", std::process::id()));
        let count = || {
            let entries = Record::Paths.entries().unwrap();
            entries.iter().filter(|other| **other == entry).count()
        };

        assert_eq!(count(), 0);
        for _ in 0..2 {
            Record::Paths.add(&entry).unwrap();
            assert_eq!(count(), 1);
        }
        for _ in 0..2 {
            Record::Paths.remove(&entry).unwrap();
            assert_eq!(count(), 0);
        }
    }
}
