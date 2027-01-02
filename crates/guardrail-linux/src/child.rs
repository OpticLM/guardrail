//! What a forked child does differently from the program it was forked from.
//!
//! Until it execs, the child runs on a copy of a program it knows nothing of,
//! and that program reaches into it in two ways: by what it defines in the C
//! library's place, and by its signal handlers.

use std::io;

/// Close `fd`, which the child opened, by the system call itself.
///
/// `libc::close` is whatever the program makes of it. Chromium, and so every
/// Electron app, defines its own, which aborts the process when it recorded
/// the descriptor as Chromium's. `fork` copies the descriptor table before it
/// copies the memory that record is in, so a number another thread was given
/// in between is free in the child, which opens it, and recorded there all the
/// same.
pub(crate) fn close(fd: libc::c_int) {
    // SAFETY: close takes a scalar argument only. Its result says nothing the
    // child could act on: the descriptor is gone either way.
    unsafe { libc::syscall(libc::SYS_close, fd) };
}

/// Put every signal the program handles back to its default, as `exec` will,
/// and leave those it ignores ignored.
///
/// A handler does not stay in the child. libuv's, and so each of Node's,
/// writes the signal into a pipe its program reads, which the child shares:
/// a signal that kills the child would be taken for one sent to the program.
pub(crate) fn drop_signal_handlers() -> io::Result<()> {
    for signal in 1..=libc::SIGRTMAX() {
        // SAFETY: `sigaction` is a plain C struct that an all-zero value is
        // valid for.
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        // SAFETY: action is a valid out-pointer.
        let rc = unsafe { libc::sigaction(signal, std::ptr::null(), &mut action) };
        // The C library refuses the signals it keeps for itself.
        if rc != 0 || matches!(action.sa_sigaction, libc::SIG_DFL | libc::SIG_IGN) {
            continue;
        }
        // SAFETY: the default takes the place of a handler, so no code is
        // named that could run.
        if unsafe { libc::signal(signal, libc::SIG_DFL) } == libc::SIG_ERR {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_signal_that_kills_the_child_is_not_handled_as_the_programs() {
        extern "C" fn handled(_: libc::c_int) {
            // SAFETY: _exit is async-signal-safe.
            unsafe { libc::_exit(0) };
        }
        let handler = handled as extern "C" fn(libc::c_int);
        // SAFETY: the handler is async-signal-safe, and nothing else here
        // sends or handles this signal.
        unsafe { libc::signal(libc::SIGUSR1, handler as libc::sighandler_t) };

        // SAFETY: the child calls async-signal-safe functions alone.
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            let code = drop_signal_handlers().map_or(2, |()| {
                // SAFETY: raise takes a scalar argument only.
                unsafe { libc::raise(libc::SIGUSR1) }
            });
            // SAFETY: immediate exit without running any Rust cleanup.
            unsafe { libc::_exit(code) };
        }
        let mut status = 0;
        // SAFETY: status is a valid out-pointer; pid is our direct child.
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        assert!(
            libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGUSR1,
            "the child must die of the signal: {status:#x}"
        );
    }
}
