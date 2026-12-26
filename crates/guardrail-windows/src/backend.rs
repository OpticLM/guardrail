#![cfg(windows)]

use std::io;
use std::path::{Path, PathBuf};

use guardrail_core::{
    Backend, Error, FsExplanation, FsRight, Result, SandboxChild, SandboxCommand, SandboxConfig,
    canonicalize_for_explain, explain,
};

use crate::acl::{self, Applied};
use crate::appcontainer::AppContainer;
use crate::{job, process};

/// The Windows sandbox backend.
pub struct WindowsBackend {
    config: SandboxConfig,
    applied: Applied,
    appcontainer: AppContainer,
}

impl WindowsBackend {
    /// Create a new Windows backend.
    pub fn new(config: SandboxConfig) -> Result<Self> {
        let mut applied = acl::apply(&config.fs).map_err(|err| Error::confinement("acl", err))?;
        let granted = std::mem::take(&mut applied.capabilities);
        let appcontainer = AppContainer::create(&config, granted)
            .map_err(|err| Error::confinement("appcontainer", err))?;
        Ok(Self {
            config,
            applied,
            appcontainer,
        })
    }

    /// The allowed paths that the child cannot reach all the same, and why.
    ///
    /// Granting a path changes its permissions, which takes its owner or an
    /// administrator. A path that is neither the user's to change nor open to
    /// every AppContainer already, such as a toolchain an administrator
    /// installed outside `C:\Program Files`, stays closed. That costs the child
    /// what it wanted there and nothing else, so it is not an error; a deny rule
    /// that cannot be applied is.
    pub fn ungranted(&self) -> &[(PathBuf, io::Error)] {
        &self.applied.ungranted
    }
}

impl Backend for WindowsBackend {
    /// AppContainer and Job Objects exist on every Windows version this crate
    /// compiles for (std itself requires Windows 10+), so support is
    /// unconditional.
    fn probe_support() -> Result<()> {
        Ok(())
    }

    fn spawn(&self, command: SandboxCommand) -> Result<SandboxChild> {
        let job = job::create(&self.config)?;
        process::launch(
            command,
            &self.config.env,
            job,
            &self.appcontainer,
            &self.applied.restricting,
        )
    }

    fn explain(&self, path: &Path, right: FsRight) -> Result<FsExplanation> {
        let path = canonicalize_for_explain(path)
            .map_err(|err| Error::confinement("policy-explain", err))?;
        Ok(explain(&self.applied.fs, &path, right))
    }
}
