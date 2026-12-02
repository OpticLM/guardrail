//! Landlock IPC-domain isolation selected by the running kernel ABI.
//!
//! The `landlock` crate currently exposes UAPI through ABI v7. Scopes are
//! therefore expressed with their stable raw UAPI too, alongside ABI v9's
//! `LANDLOCK_ACCESS_FS_RESOLVE_UNIX` right. This keeps the runtime ABI query
//! exact instead of letting the crate cap newer kernels at v7.

use std::os::fd::{AsFd, AsRawFd};
use std::path::PathBuf;

use guardrail_core::{Error, Result, SandboxConfig};
use landlock::PathFd;

use crate::fs::PreparedRuleset;

// Stable values from include/uapi/linux/landlock.h.
const LANDLOCK_CREATE_RULESET_VERSION: libc::c_uint = 1 << 0;
const LANDLOCK_ACCESS_FS_RESOLVE_UNIX: u64 = 1 << 16;
const LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
const LANDLOCK_SCOPE_SIGNAL: u64 = 1 << 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AbiFeatures {
    scope_abstract_unix_socket: bool,
    scope_signal: bool,
    resolve_pathname_unix_socket: bool,
}

const fn features_for_abi(abi: i32) -> AbiFeatures {
    AbiFeatures {
        scope_abstract_unix_socket: abi >= 6,
        scope_signal: abi >= 6,
        resolve_pathname_unix_socket: abi >= 9,
    }
}

/// Runtime-selected IPC domain. Paths are retained only when ABI v9 can
/// enforce them, so older kernels never validate or open ignored grants.
#[derive(Debug)]
pub(crate) struct Policy {
    abi: i32,
    unix_sockets: Vec<PathBuf>,
}

impl Policy {
    pub(crate) fn new(config: &SandboxConfig) -> Result<Self> {
        let abi = query_abi()?;
        Ok(Self::with_abi(abi, &config.linux_unix_sockets))
    }

    fn with_abi(abi: i32, unix_sockets: &[PathBuf]) -> Self {
        let unix_sockets = if features_for_abi(abi).resolve_pathname_unix_socket {
            unix_sockets.to_vec()
        } else {
            Vec::new()
        };
        Self { abi, unix_sockets }
    }

    pub(crate) fn abi(&self) -> i32 {
        self.abi
    }

    /// Filesystem access handled by the combined ruleset. ABI v9 adds
    /// pathname Unix-socket resolution; older kernels must not receive that
    /// unknown bit.
    pub(crate) fn handled_access_fs(&self) -> u64 {
        let features = features_for_abi(self.abi);
        if features.resolve_pathname_unix_socket {
            LANDLOCK_ACCESS_FS_RESOLVE_UNIX
        } else {
            0
        }
    }

    /// Scopes handled by the combined ruleset. ABI v6 introduced the two
    /// scopes; passing them to an older kernel would fail the ruleset create.
    pub(crate) fn scoped(&self) -> u64 {
        if features_for_abi(self.abi).scope_abstract_unix_socket {
            LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL
        } else {
            0
        }
    }

    /// Add explicit pathname Unix-socket grants to the combined ruleset.
    pub(crate) fn add_rules(&self, ruleset: &PreparedRuleset) -> Result<()> {
        if !features_for_abi(self.abi).resolve_pathname_unix_socket {
            return Ok(());
        }

        for path in &self.unix_sockets {
            let path_fd =
                PathFd::new(path).map_err(|e| Error::confinement("landlock IPC path", e))?;
            ruleset.add_path_rule(
                path_fd.as_fd().as_raw_fd(),
                LANDLOCK_ACCESS_FS_RESOLVE_UNIX,
                "landlock IPC path",
            )?;
        }
        Ok(())
    }
}

pub(crate) fn query_abi() -> Result<i32> {
    // SAFETY: VERSION requires a null attribute and zero size and changes no
    // process state.
    let abi = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if abi < 0 {
        return Err(Error::confinement(
            "landlock IPC ABI query",
            std::io::Error::last_os_error(),
        ));
    }
    Ok(abi as i32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abi_policy_matrix_is_exact() {
        for abi in [2, 5] {
            assert_eq!(
                features_for_abi(abi),
                AbiFeatures {
                    scope_abstract_unix_socket: false,
                    scope_signal: false,
                    resolve_pathname_unix_socket: false,
                }
            );
        }
        for abi in [6, 7, 8] {
            assert_eq!(
                features_for_abi(abi),
                AbiFeatures {
                    scope_abstract_unix_socket: true,
                    scope_signal: true,
                    resolve_pathname_unix_socket: false,
                }
            );
        }
        for abi in [9, 10, 99] {
            assert_eq!(
                features_for_abi(abi),
                AbiFeatures {
                    scope_abstract_unix_socket: true,
                    scope_signal: true,
                    resolve_pathname_unix_socket: true,
                }
            );
        }
    }

    #[test]
    fn pathname_grants_are_discarded_before_abi_v9() {
        let missing = PathBuf::from("/definitely/missing/guardrail.sock");
        assert!(
            Policy::with_abi(8, std::slice::from_ref(&missing))
                .unix_sockets
                .is_empty()
        );
        assert_eq!(
            Policy::with_abi(9, std::slice::from_ref(&missing)).unix_sockets,
            vec![missing]
        );
    }
}
