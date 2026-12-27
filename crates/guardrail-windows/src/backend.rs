#![cfg(windows)]

use std::io;
use std::path::{Path, PathBuf};

use guardrail_core::{
    Backend, Error, FsExplanation, FsRight, Result, SandboxChild, SandboxCommand, SandboxConfig,
    canonicalize_for_explain, explain,
};

use crate::acl::{self, Applied};
use crate::appcontainer::AppContainer;
use crate::process::Container;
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
        let mut appcontainer =
            AppContainer::create(&config).map_err(|err| Error::confinement("appcontainer", err))?;
        let mut applied = appcontainer
            .sids()
            .and_then(|others| acl::apply(&config.fs, config.windows_skip_ungranted, &others))
            .map_err(|err| Error::confinement("acl", err))?;
        appcontainer.extend(std::mem::take(&mut applied.capabilities));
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
    /// every sandbox already, such as a toolchain an administrator installed
    /// outside `C:\Program Files`, cannot be granted. It is an error unless
    /// [`SandboxConfig::windows_skip_ungranted`] is set, and listed here if so.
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
        let container = Container::App(&self.appcontainer);
        process::launch(command, &self.config.env, job, container)
    }

    fn explain(&self, path: &Path, right: FsRight) -> Result<FsExplanation> {
        let path = canonicalize_for_explain(path)
            .map_err(|err| Error::confinement("policy-explain", err))?;
        Ok(explain(&self.applied.fs, &path, right))
    }
}
