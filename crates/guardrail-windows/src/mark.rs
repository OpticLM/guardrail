//! Marks on what a policy denies.
//!
//! The access check of an AppContainer passes over ACEs that deny, so nothing on
//! a directory can take back what one above it allows. What the check does heed
//! is the condition of an ACE that allows, which may ask for a resource attribute
//! of the object. So a deny rule puts such an attribute on its tree, and the ACE
//! above holds only where it is missing.
//!
//! Resource attributes are in the SACL, but unlike the rest of it they take no
//! more than the right to change the DACL. What is made in a marked directory
//! inherits its marks.

#![cfg(windows)]

use std::ffi::OsStr;
use std::fmt::{self, Display, Formatter};
use std::io;
use std::path::Path;
use std::ptr;

use windows_sys::Win32::Security::Authorization::{SE_FILE_OBJECT, SetNamedSecurityInfoW};
use windows_sys::Win32::Security::{ATTRIBUTE_SECURITY_INFORMATION, INHERITED_ACE};

use crate::dacl::{Dacl, acl_of, sddl_ace, wide_null, win32_status};
use crate::sid::Sid;

/// How the name of every mark starts.
const PREFIX: &str = "guardrail_";
const SYSTEM_RESOURCE_ATTRIBUTE_ACE_TYPE: u8 = 0x12;

/// The name of a resource attribute. All marks have names of the same length.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Mark(String);

impl Mark {
    /// The mark of the rule called `name`.
    pub(crate) fn of(name: &OsStr) -> io::Result<Self> {
        let sid = Sid::own(name)?;
        let hash = sid.distinction().iter();
        let hash: String = hash.map(|byte| format!("{byte:02x}")).collect();
        Ok(Self(format!("{PREFIX}{hash}")))
    }

    /// Whether the object that has `dacl`, a [`Dacl::stored`] one, has the mark,
    /// inherited or its own.
    pub(crate) fn is_with(&self, dacl: &Dacl) -> io::Result<bool> {
        Ok(dacl.attributes()?.iter().any(|ace| names(ace, &self.0)))
    }

    /// Put the mark on the object at `path` and everything beneath it.
    pub(crate) fn put(&self, path: &Path) -> io::Result<()> {
        let mut own = own_attributes(path)?;
        own.push(sddl_ace(&format!("S:(RA;OICI;;;;WD;(\"{self}\",TU,0,1))"))?);
        write(path, &own)
    }
}

impl Display for Mark {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Take every mark that the object at `path` has of its own off it and off what
/// inherits it. Tells whether there was one.
pub(crate) fn remove(path: &Path) -> io::Result<bool> {
    let mut own = own_attributes(path)?;
    let all = own.len();
    own.retain(|ace| !names(ace, PREFIX));
    if own.len() == all {
        return Ok(false);
    }
    write(path, &own).map(|()| true)
}

/// Whether `ace` is a resource attribute whose name starts with `name`.
fn names(ace: &[u8], name: &str) -> bool {
    let name: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
    ace.first() == Some(&SYSTEM_RESOURCE_ATTRIBUTE_ACE_TYPE)
        && ace.windows(name.len()).any(|bytes| bytes == name)
}

fn own_attributes(path: &Path) -> io::Result<Vec<Vec<u8>>> {
    let dacl = Dacl::stored(path)?;
    let mut aces = dacl.attributes()?;
    aces.retain(|ace| {
        ace.get(1)
            .is_some_and(|flags| u32::from(*flags) & INHERITED_ACE == 0)
    });
    Ok(aces.into_iter().map(<[u8]>::to_vec).collect())
}

fn write(path: &Path, attributes: &[Vec<u8>]) -> io::Result<()> {
    let sacl = acl_of(attributes)?;
    // SAFETY: nul-terminated path and valid ACL, both live for the call.
    win32_status(unsafe {
        SetNamedSecurityInfoW(
            wide_null(path).as_ptr(),
            SE_FILE_OBJECT,
            ATTRIBUTE_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            sacl.as_ptr().cast(),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dacl::tests::{state, temp_dir};

    #[test]
    fn a_mark_covers_a_tree_and_leaves_nothing_when_it_is_removed() {
        let root = temp_dir("mark");
        let [child, later] = ["child", "later"].map(|name| root.join(name));
        std::fs::write(&child, "").unwrap();
        let before = state(&child);
        let [one, other] = ["one", "other"].map(|name| Mark::of(name.as_ref()).unwrap());

        let is_on = |mark: &Mark, path: &Path| mark.is_with(&Dacl::stored(path).unwrap()).unwrap();

        one.put(&root).unwrap();
        other.put(&root).unwrap();
        std::fs::write(&later, "").unwrap();
        for path in [&root, &child, &later] {
            assert!(is_on(&one, path) && is_on(&other, path));
        }
        assert_eq!(state(&child), before);
        assert!(!remove(&child).unwrap());

        assert!(remove(&root).unwrap());
        for path in [&root, &child, &later] {
            assert!(!is_on(&one, path) && !is_on(&other, path));
        }
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn a_mark_leaves_other_attributes_and_the_integrity_label_alone() {
        let file = temp_dir("others").join("file");
        std::fs::write(&file, "").unwrap();
        let foreign = sddl_ace("S:(RA;;;;;WD;(\"Project\",TS,0,\"x\"))").unwrap();
        write(&file, &[foreign.clone()]).unwrap();
        let icacls = |args: &[&str]| {
            let mut icacls = std::process::Command::new("icacls");
            let out = icacls.arg(&file).args(args).output().unwrap();
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        icacls(&["/setintegritylevel", "low"]);
        let labelled = icacls(&[]);

        Mark::of("mark".as_ref()).unwrap().put(&file).unwrap();
        assert!(own_attributes(&file).unwrap().contains(&foreign));
        assert!(remove(&file).unwrap());
        assert_eq!(own_attributes(&file).unwrap(), [foreign]);
        assert_eq!(icacls(&[]), labelled);
        let _ = std::fs::remove_dir_all(file.parent().unwrap());
    }
}
