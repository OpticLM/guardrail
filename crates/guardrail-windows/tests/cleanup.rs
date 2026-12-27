//! Alone in its program, because it takes away what every other test puts on the
//! host.

#![cfg(windows)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::{env, fs, process, ptr};

use guardrail_core::{Backend, FsAccess, SandboxCommand, SandboxConfig};
use guardrail_windows::{WindowsBackend, cleanup_user};
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW, SDDL_REVISION_1,
    SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{ATTRIBUTE_SECURITY_INFORMATION, DACL_SECURITY_INFORMATION};

#[test]
fn a_user_is_left_with_nothing_of_what_policies_put_on_the_host() {
    let work = env::temp_dir().join(format!("guardrail-cleanup-{}", process::id()));
    let [secret, shown] = ["secret", "secret/shown"].map(|name| work.join(name));
    fs::create_dir_all(&shown).unwrap();
    let files = [&work, &secret, &shown].map(|dir| dir.join("file.txt"));
    for file in &files {
        fs::write(file, "guardrail").unwrap();
    }
    cleanup_user().unwrap();
    let touched = || {
        let ancestors = work.ancestors().filter(|dir| dir.parent().is_some());
        let inside = [&secret, &shown].into_iter().chain(&files);
        let all = ancestors.chain(inside.map(PathBuf::as_path));
        all.map(permissions).collect::<Vec<_>>()
    };
    let before = touched();

    let probe = PathBuf::from(env!("CARGO_BIN_EXE_guardrail-windows-probe"));
    let mut config = SandboxConfig {
        fs: vec![
            FsAccess::ReadAllow(probe.parent().unwrap().into()),
            FsAccess::ReadAllow(work.clone()),
            FsAccess::ReadDeny(secret.clone()),
            FsAccess::WriteAllow(shown.clone()),
        ],
        windows_cache_namespace: Some("cleanup".to_owned()),
        ..SandboxConfig::default()
    };
    for name in ["SystemRoot", "LOCALAPPDATA", "USERPROFILE"] {
        config.env.insert(name.into(), env::var(name).unwrap());
    }
    let mut command = SandboxCommand::new(&probe);
    command.args = vec!["read-file".into(), work.join("file.txt").into()];
    let mut child = WindowsBackend::new(config).unwrap().spawn(command).unwrap();
    assert!(child.wait().unwrap().success());
    assert_ne!(touched(), before);
    assert!(!profiles().is_empty() && recorded());

    cleanup_user().unwrap();
    assert_eq!(touched(), before);
    assert_eq!(profiles(), Vec::<PathBuf>::new());
    assert!(!recorded());
    cleanup_user().unwrap();

    fs::remove_dir_all(work).unwrap();
}

/// The ACEs and the resource attributes of the object at `path`.
fn permissions(path: &Path) -> String {
    use std::os::windows::ffi::OsStrExt;

    let what = DACL_SECURITY_INFORMATION | ATTRIBUTE_SECURITY_INFORMATION;
    let name: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let (mut descriptor, mut text, mut len) = (ptr::null_mut(), ptr::null_mut(), 0);
    // SAFETY: nul-terminated path and valid out-pointers; what the calls allocate
    // is read before it is freed.
    unsafe {
        let status = GetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            what,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut descriptor,
        );
        assert_eq!(status, 0, "{}", path.display());
        let converted = ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor,
            SDDL_REVISION_1,
            what,
            &mut text,
            &mut len,
        );
        assert_ne!(converted, 0, "{}", path.display());
        let units = std::slice::from_raw_parts(text, len as usize);
        let permissions = String::from_utf16_lossy(units);
        LocalFree(text.cast());
        LocalFree(descriptor);
        // Once written, an ACL says which of its ACEs are inherited, and one that
        // is empty stays.
        let permissions = permissions.replace("AI", "").replace("ID;", ";");
        permissions
            .replace("S:NO_ACCESS_CONTROL", "")
            .replace('\0', "")
    }
}

fn profiles() -> Vec<PathBuf> {
    let packages = Path::new(&env::var_os("LOCALAPPDATA").unwrap()).join("Packages");
    let entries = fs::read_dir(packages).unwrap();
    let mut profiles: Vec<_> = entries.map(|entry| entry.unwrap().path()).collect();
    profiles.retain(|dir| {
        let name = dir.file_name().unwrap().to_string_lossy();
        name.starts_with("guardrail-")
    });
    profiles
}

fn recorded() -> bool {
    let mut reg = Command::new("reg");
    let query = reg.args(["query", r"HKCU\Software\guardrail"]).output();
    query.unwrap().status.success()
}
