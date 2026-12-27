//! Run a command inside a `guardrail` sandbox described by a TOML policy file.
//!
//! ```text
//! guardrail-exec --config policy.toml -- cargo build --release
//! ```
//!
//! The policy file is a TOML serialization of [`SandboxConfig`] itself: its
//! keys are the library's own field names and its values the library's own
//! variant names, both in kebab-case. Every field is optional and falls back
//! to [`SandboxConfig::default`], so the empty policy grants no filesystem
//! access, no network, and an empty environment. An unknown key is an error
//! rather than being ignored, so a typo cannot silently drop part of a policy.
//!
//! ```toml
//! network = "outbound-only"       # "deny" (default) | "outbound-only" | "full"
//! linux-user-namespaces = "deny"  # "deny" (default) | "allow"
//!
//! # Rules apply in declaration order; for each right the last match wins.
//! # "execute-allow" does not imply "read-allow".
//! [[fs]]
//! read-allow = "/usr"
//! [[fs]]
//! execute-allow = "/usr/bin"
//! [[fs]]
//! write-allow = "/tmp/build"
//!
//! [limits]
//! memory-bytes = 1073741824
//! cpu-time-secs = 60
//! max-processes = 64
//!
//! # The only environment the child sees; the inherited one is cleared.
//! [env]
//! PATH = "/usr/bin"
//! ```
//!
//! Platform-specific fields (`linux-unix-sockets`, `darwin-sandbox-profiles`,
//! `windows-cache-namespace`, `windows-com`, `windows-instrumentation`,
//! `windows-skip-ungranted`) parse everywhere and are ignored by backends
//! that have no equivalent, so one policy file stays portable.
//!
//! On Windows, `--process-container` runs the command in the process container of
//! Windows 11 (`ProcessContainerBackend`) instead, or fails where there is none.
//!
//! The child inherits this process's working directory and standard streams.
//! Its environment is exactly the policy's `env` table, so on Windows a bare
//! program name resolves against that `PATH` and never the parent's.
//! `guardrail-exec` waits for the child, then exits with its status.

use std::error::Error;
use std::ffi::OsString;
use std::path::PathBuf;
use std::process::{ExitCode, ExitStatus};

use clap::Parser;
use guardrail::{Backend, PlatformBackend, SandboxCommand, SandboxConfig};

// `about` without a value takes the help text from the package description.
#[derive(Parser)]
#[command(version, about)]
struct Cli {
    /// TOML file describing the sandbox policy.
    #[arg(short, long, value_name = "FILE")]
    config: PathBuf,

    /// Use the process container of Windows 11.
    #[cfg(windows)]
    #[arg(long)]
    process_container: bool,

    /// Program to run confined, followed by its arguments.
    #[arg(last = true, required = true, value_name = "PROGRAM")]
    command: Vec<OsString>,
}

fn main() -> ExitCode {
    match run() {
        Ok(status) => std::process::exit(exit_code(status)),
        Err(error) => {
            eprintln!("guardrail-exec: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<ExitStatus, Box<dyn Error>> {
    let cli = Cli::parse();

    let policy = std::fs::read_to_string(&cli.config)
        .map_err(|error| format!("{}: {error}", cli.config.display()))?;
    let config: SandboxConfig =
        toml::from_str(&policy).map_err(|error| format!("{}: {error}", cli.config.display()))?;

    let mut argv = cli.command.into_iter();
    let mut command = SandboxCommand::new(argv.next().ok_or("no program to run")?);
    command.args = argv.collect();

    #[cfg(windows)]
    let backend: Box<dyn Backend> = match cli.process_container {
        true => Box::new(guardrail::ProcessContainerBackend::new(config)?),
        false => Box::new(PlatformBackend::new(config)?),
    };
    #[cfg(not(windows))]
    let backend = PlatformBackend::new(config)?;
    let mut child = backend.spawn(command)?;
    Ok(child.wait()?)
}

/// The child's own exit code, or — when a signal killed it and left no code —
/// the shell's `128 + signal`.
fn exit_code(status: ExitStatus) -> i32 {
    #[cfg(unix)]
    let code = {
        use std::os::unix::process::ExitStatusExt;
        status
            .code()
            .or_else(|| status.signal().map(|signal| 128 + signal))
    };
    #[cfg(not(unix))]
    let code = status.code();

    code.unwrap_or(1)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;

    #[test]
    fn a_normal_exit_forwards_the_child_code() {
        assert_eq!(exit_code(ExitStatus::from_raw(7 << 8)), 7);
    }

    #[test]
    fn a_signal_death_becomes_128_plus_the_signal() {
        assert_eq!(exit_code(ExitStatus::from_raw(9)), 137);
    }
}
