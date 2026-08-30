//! Declarative sandbox policies.
//!
//! Policies are plain data. Filesystem access starts denied by default. Rules
//! are evaluated in declaration order, and for each independent right the last
//! matching rule wins. Write access does not imply read access, and execute
//! access does not imply read access.

use std::path::{Path, PathBuf};

/// A single filesystem rule. Everything beneath `path` is covered.
///
/// By default the sandbox grants no filesystem access at all. Backends must
/// apply exactly the filesystem rules declared here. For each independent
/// right (read, write, execute), rules are evaluated in declaration order and
/// the last matching rule wins.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
pub enum FsAccess {
    /// Grant read access to `path` and everything beneath it.
    ReadAllow(PathBuf),
    /// Deny read access to `path` and everything beneath it.
    ReadDeny(PathBuf),
    /// Grant write access to `path` and everything beneath it.
    WriteAllow(PathBuf),
    /// Deny write access to `path` and everything beneath it.
    WriteDeny(PathBuf),
    /// Grant execute access to `path` and everything beneath it.
    ExecuteAllow(PathBuf),
    /// Deny execute access to `path` and everything beneath it.
    ExecuteDeny(PathBuf),
}

/// One independent filesystem permission evaluated by [`explain`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsRight {
    /// Read file contents and list directories.
    Read,
    /// Create, modify, remove, and rename filesystem entries.
    Write,
    /// Execute a file or map it as executable code.
    Execute,
}

/// The result of evaluating one filesystem right at one path.
///
/// This is a policy decision, not a prediction of the operating system's
/// error. An operation the policy allows can still fail for host reasons, and
/// each platform reports a policy denial through its own native error channel.
/// See the platform backend documentation for that in-band contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FsExplanation {
    /// Whether the right is allowed at the queried path.
    pub allowed: bool,
    /// The zero-based index of the last matching rule, or `None` when the
    /// default deny decided the result.
    pub rule_index: Option<usize>,
}

/// Evaluate ordered filesystem rules without touching the filesystem.
///
/// Each right starts denied. A matching rule for `right` replaces the current
/// result, so the last matching rule wins. `path` and every rule path must be
/// in the same namespace (for example, both canonicalized) when callers use
/// this as a model for a backend.
pub fn explain(rules: &[FsAccess], path: &Path, right: FsRight) -> FsExplanation {
    let mut explanation = FsExplanation {
        allowed: false,
        rule_index: None,
    };

    for (index, rule) in rules.iter().enumerate() {
        let (rule_right, allowed, rule_path) = match rule {
            FsAccess::ReadAllow(path) => (FsRight::Read, true, path),
            FsAccess::ReadDeny(path) => (FsRight::Read, false, path),
            FsAccess::WriteAllow(path) => (FsRight::Write, true, path),
            FsAccess::WriteDeny(path) => (FsRight::Write, false, path),
            FsAccess::ExecuteAllow(path) => (FsRight::Execute, true, path),
            FsAccess::ExecuteDeny(path) => (FsRight::Execute, false, path),
        };

        if rule_right == right && path.starts_with(rule_path) {
            explanation = FsExplanation {
                allowed,
                rule_index: Some(index),
            };
        }
    }

    explanation
}

/// Canonicalize a query for a backend whose policy paths were canonicalized at
/// construction time. If the query does not exist, canonicalize its longest
/// existing ancestor and append the missing suffix.
pub fn canonicalize_for_explain(path: &Path) -> std::io::Result<PathBuf> {
    let mut candidate = path.to_path_buf();
    let mut suffix = PathBuf::new();

    loop {
        let error = match std::fs::canonicalize(&candidate) {
            Ok(canonical) => return Ok(canonical.join(suffix)),
            Err(error) => error,
        };

        let Some(name) = candidate.file_name() else {
            return Err(error);
        };
        suffix = PathBuf::from(name).join(suffix);
        candidate = match candidate.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
            Some(_) => PathBuf::from("."),
            None => return Err(error),
        };
    }
}

/// Network confinement level.
/// Default is [`NetworkPolicy::Deny`].
///
/// Unix-domain sockets are host-local IPC, not network reach, so no level
/// restricts `AF_UNIX`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
pub enum NetworkPolicy {
    /// Every socket family except `AF_UNIX` is denied.
    #[default]
    Deny,
    /// Outbound IPv4/IPv6 connections are allowed. Every other socket family
    /// except `AF_UNIX` is denied. Unix-domain sockets, including servers,
    /// remain available.
    ///
    /// Backends restrict IP-server setup where their native mechanism can
    /// distinguish it from allowed local IPC. On Linux, explicit TCP `bind`
    /// is denied on Landlock ABI v4+, but `listen` on an unbound TCP socket
    /// retains its implicit ephemeral bind. ABI v10+ also denies fixed UDP
    /// binds while allowing port 0; ABI v4-v9 leaves UDP bind unrestricted.
    /// Backend construction fails for this policy on ABI v2-v3. See the Linux
    /// backend documentation for the exact ABI matrix.
    OutboundOnly,
    /// No network restrictions are added.
    Full,
}

/// Linux user-namespace policy.
/// Default is [`UserNamespacePolicy::Deny`].
///
/// **Linux-only.** Enforced with Landlock's namespace permission on ABI 12+
/// and with seccomp on older Landlock ABIs; the macOS and Windows backends
/// ignore [`SandboxConfig::linux_user_namespaces`] (neither platform has an
/// equivalent unprivileged facility).
///
/// Creating a user namespace grants the child ambient capabilities inside it,
/// unlocking kernel interfaces (mount machinery, further namespace kinds)
/// that considerably widen the kernel attack surface. No ordinary tool needs
/// this; the notable exception is a child that sets up its own nested sandbox
/// — Chromium/Electron's sandbox, bubblewrap/Flatpak, rootless containers.
///
/// [`SandboxConfig::linux_user_namespaces`]: crate::SandboxConfig::linux_user_namespaces
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
pub enum UserNamespacePolicy {
    /// Deny creating or joining namespaces: on Landlock ABI 12+, namespace-
    /// bearing `unshare`, `clone`, and `clone3` calls, plus `setns`, are
    /// checked by Landlock and denied with `EPERM`; plain `clone3` calls stay
    /// available. On older ABIs the namespace calls are filtered with `EPERM`,
    /// and `clone3` with `ENOSYS` because seccomp cannot read its flags struct.
    /// The mount machinery (`mount`, `pivot_root`, `chroot`, ...) — only
    /// reachable by unprivileged code inside a user namespace it owns — is
    /// denied too.
    #[default]
    Deny,
    /// Permit user-namespace creation and the mount machinery, which the
    /// kernel's own capability checks still deny outside a namespace the
    /// child owns. Set this only when the child runs its own sandbox
    /// (Chromium/Electron, bubblewrap, rootless containers).
    Allow,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explain_uses_last_matching_rule_and_preserves_its_index() {
        let rules = [
            FsAccess::ReadAllow("/work".into()),
            FsAccess::ReadDeny("/work/private".into()),
            FsAccess::ReadAllow("/work/private/public".into()),
        ];

        assert_eq!(
            explain(
                &rules,
                Path::new("/work/private/public/file"),
                FsRight::Read
            ),
            FsExplanation {
                allowed: true,
                rule_index: Some(2),
            }
        );
        assert_eq!(
            explain(&rules, Path::new("/work/private/other"), FsRight::Read),
            FsExplanation {
                allowed: false,
                rule_index: Some(1),
            }
        );
    }

    #[test]
    fn explain_keeps_rights_independent_and_denies_by_default() {
        let rules = [FsAccess::WriteAllow("/work".into())];

        assert_eq!(
            explain(&rules, Path::new("/work/file"), FsRight::Write),
            FsExplanation {
                allowed: true,
                rule_index: Some(0),
            }
        );
        assert_eq!(
            explain(&rules, Path::new("/work/file"), FsRight::Read),
            FsExplanation {
                allowed: false,
                rule_index: None,
            }
        );
        assert!(!explain(&rules, Path::new("/worker/file"), FsRight::Write).allowed);
    }
}
