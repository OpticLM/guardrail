//! Cross-platform facade for `guardrail`.
//!
//! This crate re-exports the platform-agnostic policy and process types from
//! `guardrail-core`, plus [`PlatformBackend`], an alias for the backend matching
//! the current Cargo target. `PlatformBackend::probe_support()` (from
//! [`Backend`]) performs the platform's advisory capability probe.
//!
//! # Platform capability matrix
//!
//! Each [`SandboxConfig`] field is enforced by a different mechanism per
//! backend; a field marked *ignored* is an honest no-op on that platform.
//!
//! | Field | Linux | macOS | Windows |
//! |---|---|---|---|
//! | `fs` | Landlock | Seatbelt profile | AppContainer + additive ACL grants |
//! | `network` | seccomp socket-family filter | Seatbelt network rules | AppContainer capabilities |
//! | `limits` | `setrlimit` | `setrlimit` | Job Object |
//! | `env` | cleared, then set | cleared, then set | cleared, then set |
//! | `linux_unix_sockets` | Landlock ABI v9+ pathname-socket grants | ignored | ignored |
//! | `linux_user_namespaces` | Landlock namespace permission (ABI 12+), seccomp fallback (<12) + mount traps | ignored — no equivalent unprivileged facility | ignored — no equivalent unprivileged facility |
//! | `linux_audit_denials` | opt-in Landlock/seccomp kernel logging | ignored | ignored |
//! | `darwin_sandbox_profiles` | ignored | trusted `.sb` policy imports that can grant access absent from `fs`/`network` | ignored |
//! | `windows_cache_namespace` | ignored | ignored | AppContainer profile |
//! | `windows_com` | ignored | ignored | opt-in `lpacCom` capability |
//! | `windows_instrumentation` | ignored | ignored | opt-in `lpacInstrumentation` capability |
//! | `windows_skip_ungranted` | ignored | ignored | allow rules that cannot be granted are skipped |
//!
//! See each backend crate's documentation for the platform's exact semantics
//! and limits.
//!
//! Windows has a second backend, `ProcessContainerBackend`, for the sandbox that
//! is part of Windows 11. An application chooses it explicitly, and
//! `ProcessContainerBackend::probe_support()` says whether the machine has it. It
//! enforces `fs` and `network` by the process container, refuses the `windows_*`
//! fields, and is otherwise like the other.
//!
//! # Features
//!
//! - `serde` (off by default) — forwards `guardrail-core/serde`, deriving
//!   `Serialize`/`Deserialize` for [`SandboxConfig`] and the policy types.

pub use guardrail_core::*;

#[cfg(target_os = "linux")]
pub use guardrail_linux::LinuxBackend as PlatformBackend;

#[cfg(target_os = "macos")]
pub use guardrail_macos::MacosBackend as PlatformBackend;

#[cfg(windows)]
pub use guardrail_windows::WindowsBackend as PlatformBackend;

/// Windows only: the backend for the process container of Windows 11, for an
/// application to choose in place of [`PlatformBackend`].
#[cfg(windows)]
pub use guardrail_windows::ProcessContainerBackend;

/// Windows only: what the machine lacks of the setup that `guardrail-host-setup`
/// makes, and removal of what guardrail leaves on the host for a user.
#[cfg(windows)]
pub use guardrail_windows::{
    cleanup_namespace as cleanup_windows_namespace, cleanup_user as cleanup_windows_user,
    missing_host_setup as missing_windows_host_setup,
};

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
compile_error!("guardrail supports Linux, macOS, and Windows targets");
