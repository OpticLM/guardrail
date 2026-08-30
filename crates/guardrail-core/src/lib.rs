//! Core interfaces for the `guardrail` sandbox.
//!
//! This crate exposes a platform-agnostic API: it defines the declarative
//! policy types (e.g. [`FsAccess`], [`NetworkPolicy`]), the [`SandboxConfig`]
//! configuration, the [`SandboxCommand`] launch description, and the
//! [`Backend`] trait that platform crates (e.g. `guardrail-linux`) implement.
//! Its process handles contain small target-gated implementations, while the
//! crate itself compiles on every platform.
//!
//! # Features
//!
//! - `serde` (off by default) — derives `Serialize`/`Deserialize` for the
//!   policy types, so a [`SandboxConfig`] can be read straight from a
//!   configuration file. Field and variant names are kebab-case, every field
//!   is optional and falls back to [`SandboxConfig::default`], and unknown
//!   keys are rejected so a typo cannot silently drop part of a policy.

mod backend;
mod command;
mod config;
mod error;
mod policy;
mod process;

pub use backend::Backend;
pub use command::{SandboxCommand, StdioMode};
pub use config::{ResourceLimits, SandboxConfig, WindowsAclVerification};
pub use error::{Error, Result};
pub use policy::{
    FsAccess, FsExplanation, FsRight, NetworkPolicy, UserNamespacePolicy, canonicalize_for_explain,
    explain,
};
#[cfg(windows)]
pub use process::WindowsChildStdio;
pub use process::{SandboxChild, SharedSandboxChild};
