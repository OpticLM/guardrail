use std::mem::MaybeUninit;
use std::os::unix::process::CommandExt;

use guardrail_core::{
    Backend, Error, FsAccess, FsExplanation, FsRight, Result, SandboxChild, SandboxCommand,
    SandboxConfig, canonicalize_for_explain, explain,
};

use crate::{profile, profile::SeatbeltProfile, rlimit, seatbelt};

/// The macOS sandbox backend.
pub struct MacosBackend {
    config: SandboxConfig,
    seatbelt_profile: SeatbeltProfile,
    canonical_fs: Vec<FsAccess>,
}

impl MacosBackend {
    /// Create a new macOS backend.
    pub fn new(config: SandboxConfig) -> Result<Self> {
        Self::probe_support()?;
        let seatbelt_profile = seatbelt::resolve(&config)?;
        let canonical_fs = config
            .fs
            .iter()
            .map(|rule| {
                let path = match rule {
                    FsAccess::ReadAllow(path)
                    | FsAccess::ReadDeny(path)
                    | FsAccess::WriteAllow(path)
                    | FsAccess::WriteDeny(path)
                    | FsAccess::ExecuteAllow(path)
                    | FsAccess::ExecuteDeny(path) => path,
                };
                let path = profile::canonical_path(path).unwrap_or_else(|| path.clone());
                match rule {
                    FsAccess::ReadAllow(_) => FsAccess::ReadAllow(path),
                    FsAccess::ReadDeny(_) => FsAccess::ReadDeny(path),
                    FsAccess::WriteAllow(_) => FsAccess::WriteAllow(path),
                    FsAccess::WriteDeny(_) => FsAccess::WriteDeny(path),
                    FsAccess::ExecuteAllow(_) => FsAccess::ExecuteAllow(path),
                    FsAccess::ExecuteDeny(_) => FsAccess::ExecuteDeny(path),
                }
            })
            .collect();
        Ok(Self {
            config,
            seatbelt_profile,
            canonical_fs,
        })
    }
}

impl Backend for MacosBackend {
    /// Verify that the system Seatbelt launcher is executable.
    fn probe_support() -> Result<()> {
        seatbelt::probe_launcher().map_err(|err| {
            Error::Unsupported(format!(
                "{} is required to apply Seatbelt profiles: {err}",
                seatbelt::SANDBOX_EXEC_PATH
            ))
        })
    }

    fn spawn(&self, command: SandboxCommand) -> Result<SandboxChild> {
        let denial_id = seatbelt::new_spawn_id().map_err(Error::Spawn)?;
        let profile = self.seatbelt_profile.with_spawn_id(&denial_id);
        let profile = seatbelt::prepare(profile)?;
        // The launcher argv is built from the SandboxCommand; the launcher
        // execve then receives exactly the configuration environment.
        let launcher = seatbelt::PreparedLaunch::new(&profile, &command, &self.config.env)
            .map_err(Error::Spawn)?;
        // `into_std_command` applies cwd and stdio (dup2'd onto 0–2 before any
        // pre_exec closure runs) and clears the inherited environment; program
        // and args are never used because the pre_exec closure below always
        // replaces the child with the launcher.
        let mut command = command.into_std_command();
        let limits = self.config.limits;
        let mut inherited_fds = InheritedFdTable::new()
            .map_err(|err| Error::confinement("file-descriptor hygiene", err))?;

        // SAFETY: the closure runs after fork() and before execvp() in the
        // child. All argv/envp buffers were allocated in the parent; the
        // closure only calls libc functions over captured storage, then
        // replaces itself with the single-threaded sandbox-exec launcher.
        // Seatbelt profile parsing and sandbox_init therefore happen after
        // exec, never in the fork child of the multithreaded caller.
        unsafe {
            command.pre_exec(move || {
                // Descriptor hygiene first: it must precede Seatbelt, whose
                // profile may deny process-info queries.
                inherited_fds.scrub()?;
                rlimit::apply(&limits)?;
                launcher.exec()
            });
        }

        let child = command.spawn().map_err(Error::Spawn)?;
        Ok(SandboxChild::from_child_with_denial_id(child, denial_id))
    }

    fn explain(&self, path: &std::path::Path, right: FsRight) -> Result<FsExplanation> {
        let path = canonicalize_for_explain(path)
            .map_err(|err| Error::confinement("policy-explain", err))?;
        Ok(explain(&self.canonical_fs, &path, right))
    }
}

/// Parent-allocated storage for an exact snapshot of the fork child's open
/// descriptors. macOS has no `close_range(2)`, while directory traversal is
/// not safe after a multi-threaded `fork` because it allocates and takes locks.
struct InheritedFdTable {
    entries: Vec<MaybeUninit<libc::proc_fdinfo>>,
    buffer_bytes: libc::c_int,
}

impl InheritedFdTable {
    /// Allocate enough room in the parent for every descriptor the child can
    /// hold. The current process query also covers descriptors above a limit
    /// that the parent lowered after opening them.
    fn new() -> std::io::Result<Self> {
        // SAFETY: getdtablesize takes no arguments and only reads process state.
        let descriptor_limit = unsafe { libc::getdtablesize() };
        if descriptor_limit < 0 {
            return Err(std::io::Error::last_os_error());
        }

        // A null buffer asks the kernel for the current file-table size (with
        // its own growth margin). This call runs in the parent and allocates no
        // user-space memory.
        // SAFETY: the null buffer and zero size are the documented sizing form.
        let current_bytes = unsafe {
            libc::proc_pidinfo(
                libc::getpid(),
                libc::PROC_PIDLISTFDS,
                0,
                std::ptr::null_mut(),
                0,
            )
        };
        if current_bytes <= 0 {
            return Err(std::io::Error::last_os_error());
        }

        let entry_size = std::mem::size_of::<libc::proc_fdinfo>();
        let limit_bytes = (descriptor_limit as usize)
            .checked_mul(entry_size)
            .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EOVERFLOW))?;
        let requested_bytes = limit_bytes.max(current_bytes as usize);
        let entry_count = requested_bytes.div_ceil(entry_size);
        let buffer_bytes = entry_count
            .checked_mul(entry_size)
            .and_then(|bytes| libc::c_int::try_from(bytes).ok())
            .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EOVERFLOW))?;

        let mut entries = Vec::with_capacity(entry_count);
        entries.resize_with(entry_count, MaybeUninit::uninit);
        Ok(Self {
            entries,
            buffer_bytes,
        })
    }

    /// Mark every descriptor above stderr close-on-exec so `execve` closes it
    /// atomically. The buffer and all bookkeeping were prepared in the parent;
    /// Apple's `proc_pidinfo(PROC_PIDLISTFDS)` wrapper is a direct system call.
    fn scrub(&mut self) -> std::io::Result<()> {
        // SAFETY: entries points to buffer_bytes of writable captured storage.
        let populated_bytes = unsafe {
            libc::proc_pidinfo(
                libc::getpid(),
                libc::PROC_PIDLISTFDS,
                0,
                self.entries.as_mut_ptr().cast(),
                self.buffer_bytes,
            )
        };
        if populated_bytes <= 0 {
            return Err(std::io::Error::last_os_error());
        }

        let entry_size = std::mem::size_of::<libc::proc_fdinfo>();
        let populated_bytes = populated_bytes as usize;
        if populated_bytes > self.buffer_bytes as usize
            || !populated_bytes.is_multiple_of(entry_size)
        {
            return Err(std::io::Error::from_raw_os_error(libc::EIO));
        }

        for entry in &self.entries[..populated_bytes / entry_size] {
            // SAFETY: proc_pidinfo initialized every complete returned record.
            let fd = unsafe { entry.assume_init_ref() }.proc_fd;
            if fd <= 2 {
                continue;
            }

            // SAFETY: fcntl with F_GETFD/F_SETFD takes scalar arguments only.
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            if flags < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EBADF) {
                    continue;
                }
                return Err(err);
            }
            if (flags & libc::FD_CLOEXEC) == 0 {
                // SAFETY: as above.
                let rc = unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) };
                if rc < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use guardrail_core::{NetworkPolicy, ResourceLimits, SandboxConfig, UserNamespacePolicy};

    #[test]
    fn crate_smoke_test_builds_a_default_config() {
        let config = SandboxConfig {
            fs: vec![],
            network: NetworkPolicy::Deny,
            linux_unix_sockets: vec![],
            limits: ResourceLimits::default(),
            env: BTreeMap::new(),
            darwin_sandbox_profiles: vec![],
            linux_user_namespaces: UserNamespacePolicy::Deny,
            linux_audit_denials: false,
            windows_cache_namespace: None,
            windows_manifest_dir: None,
            windows_acl_verification: guardrail_core::WindowsAclVerification::default(),
        };
        assert!(config.fs.is_empty());
    }
}
