#![cfg(target_os = "linux")]

//! Confinement inside a program that defines `close` itself. Chromium does,
//! and so does every Electron app: its `close` aborts the process when the
//! descriptor is one that Chromium recorded as its own. In a forked child that
//! record is wrong, because fork copies the descriptor table before it copies
//! the memory: a number another thread was given in between is free in the
//! child and recorded there all the same.
//!
//! This binary's `close` is that one at its worst: in a forked child, every
//! descriptor but a socket is recorded as somebody else's. The socket is the
//! standard library's, which reports a failed `exec` over it. It was opened
//! before the fork, so its number can be nobody else's.

use std::sync::atomic::{AtomicI32, Ordering};

use guardrail_core::{Backend, FsAccess};
use guardrail_linux::LinuxBackend;

mod common;

static PARENT: AtomicI32 = AtomicI32::new(0);

fn is_socket(fd: libc::c_int) -> bool {
    // SAFETY: `stat` is a plain C struct that an all-zero value is valid for.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: st is a valid out-pointer.
    let rc = unsafe { libc::fstat(fd, &mut st) };
    rc == 0 && st.st_mode & libc::S_IFMT == libc::S_IFSOCK
}

#[unsafe(no_mangle)]
unsafe extern "C" fn close(fd: libc::c_int) -> libc::c_int {
    let parent = PARENT.load(Ordering::Relaxed);
    // SAFETY: getpid takes no arguments.
    if parent != 0 && unsafe { libc::getpid() } != parent && !is_socket(fd) {
        // SAFETY: abort takes no arguments and is async-signal-safe.
        unsafe { libc::abort() };
    }
    // SAFETY: close takes a scalar argument only.
    unsafe { libc::syscall(libc::SYS_close, fd) as libc::c_int }
}

#[test]
fn a_child_is_confined_where_the_program_defines_close() {
    if !common::landlock_enforced() {
        eprintln!("skipping: Landlock not enforced on this kernel");
        return;
    }
    // SAFETY: getpid takes no arguments.
    PARENT.store(unsafe { libc::getpid() }, Ordering::Relaxed);

    LinuxBackend::probe_support().expect("the probe's child must not reach the program's close");

    // A policy with a mask, whose mounts are what opens the most descriptors.
    let dir = tempfile::TempDir::new().expect("temp dir");
    let hidden = dir.path().join("hidden");
    let shown = dir.path().join("shown");
    std::fs::create_dir(&hidden).expect("hidden dir");
    std::fs::write(&shown, "").expect("shown file");
    let mut config = common::base();
    config.fs.extend([
        FsAccess::ReadAllow(dir.path().to_path_buf()),
        FsAccess::ReadDeny(hidden),
    ]);
    let status = LinuxBackend::new(config)
        .expect("backend")
        .spawn(common::probe(&[
            "read-file",
            shown.to_str().expect("UTF-8 path"),
        ]))
        .expect("spawn")
        .wait()
        .expect("wait");
    assert_eq!(
        status.code(),
        Some(0),
        "the child must reach the program it was spawned for: {status:?}"
    );
}
