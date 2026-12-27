//! Windows backend for `guardrail`.
//!
//! On Windows this crate launches children suspended, assigns them to a Job
//! Object, places them in an AppContainer for filesystem/network confinement,
//! and resumes them only after all policy is installed.
//!
//! [`WindowsBackend`] makes the AppContainer itself, on every Windows.
//! [`ProcessContainerBackend`] has a recent Windows 11 make the sandbox; see
//! [Process container](#process-container). What the other sections say about
//! AppContainers, ACLs, and the host setup is about the former.
//!
//! Standard handles cross the process boundary through an inert, permanently
//! suspended helper process. Guardrail duplicates file, pipe, and device
//! handles into that isolated handle table and declares the helper as the
//! child's parent during creation, so those host copies stay non-inheritable.
//! Windows forbids duplicating console handles for another process, so a child
//! using a real console gets a launch-specific helper that inherits exactly
//! those console handles during its own creation. Every helper belongs to a
//! kill-on-close Job Object and never executes user code. Consequently, system
//! process inspectors report a helper—not the host—as a sandboxed child's
//! immediate parent.
//!
//! # IPC
//!
//! Windows has no configurable IPC knob. AppContainer baseline isolation
//! applies independently:
//!
//! * The child's token pairs the user's SIDs with the profile's package SID
//!   and its capability SIDs, and a securable object — named pipe, event,
//!   mutex, section, ALPC port, another process — is only accessible when its
//!   DACL grants access to both the user *and* the package or a capability.
//!   Ordinary objects carry no such grant, so other processes' IPC objects
//!   are unreachable by default. The child also runs at Low integrity level,
//!   which blocks writing to higher-integrity objects and sending window
//!   messages to higher-integrity windows.
//! * Named objects the child creates land in a per-AppContainer object
//!   directory, and its writable profile state lives under the profile's
//!   `AppData\Local\Packages\<profile>\AC` directory.
//!
//! Limits of that boundary:
//!
//! * The child is a Less-Privileged AppContainer (LPAC), so grants to
//!   `ALL APPLICATION PACKAGES` do not satisfy its AppContainer-side access
//!   check. What Windows keeps closed to an LPAC takes a capability: every
//!   child has `registryRead` (Winsock's catalog), network-enabled policies add
//!   `lpacCryptoServices`, `lpacIdentityServices` and the network capabilities,
//!   `windows_com` adds `lpacCom`, and `windows_instrumentation` adds
//!   `lpacInstrumentation`. Any host object that grants one of those
//!   capabilities can be reached when the user side also passes.
//! * ACEs and marks attach to the existing policy root object. If trusted host
//!   code deletes and recreates a denied root while the sandbox is active, the
//!   new object is not denied. A child that may write above a denied directory
//!   can rename one that it is in: the denial goes along, and does not cover what
//!   the child puts in the former place.
//! * Write rules include deletion: a write grant carries `DELETE` so the child
//!   can delete and rename within writable trees, and a write deny takes
//!   `DELETE` away too. `FILE_DELETE_CHILD` is never granted, so a write-denied
//!   descendant cannot be removed through its parent directory either. Write
//!   grants also carry `FILE_READ_ATTRIBUTES` (file metadata, not content):
//!   kernel32 file opens implicitly request it, so a write grant without it
//!   could not open existing files at all.
//! * Children sharing a namespace (`windows_cache_namespace`) share one package
//!   SID and profile directory, also across processes, so they reach each
//!   other's named objects and profile state. Their filesystem access stays
//!   that of their own policies.
//!
//! # Policy ACEs
//!
//! The capability in an ACE is made from its rule: the rights, the canonical
//! path, and the denials beneath it. A child has the access of a policy because
//! its token has the capabilities of that policy's rules, and no others. So
//! every sandbox with the same rule for a path shares one ACE there, whatever
//! else is in its policy, and only the first one on a host writes it.
//!
//! The access check of an AppContainer passes over ACEs that deny. A deny rule
//! beneath an allowed path therefore puts a *mark* on its tree, a resource
//! attribute that is inherited like an ACE, and the ACE of the allowed path has a
//! condition: it holds only where the mark is missing. A sandbox without the
//! deny rule has another ACE there, without the condition.
//!
//! * The first sandbox with a rule rewrites the permissions of the whole tree
//!   beneath its path. For 18,000 files that took 3 seconds, and 14 when Windows
//!   had not read them since it started. A later sandbox finds the ACE there. If
//!   writing was interrupted, the next one starts over.
//! * A file that was moved or hard-linked into a tree keeps the permissions of
//!   where it was, so building a sandbox walks the trees its policy lets the
//!   child write, and those it denies, and brings such files under the rule. A
//!   sandbox that is already built does not see them until another one is.
//! * The same holds for a tree that is moved away: a sandbox with a rule for its
//!   former path still reaches it where it is now.
//! * A path that Windows itself opens to every LPAC, such as `C:\Program Files`
//!   and most of what is in it, gets no ACE for a read or execute rule. It cannot
//!   be denied either: a deny rule for what every sandbox can open is an error,
//!   as is one for a file that has no DACL.
//! * An allowed path whose DACL this user may not change is an error, or stays
//!   closed with `windows_skip_ungranted`; [`WindowsBackend::ungranted`] then
//!   names it.
//! * ACEs, marks, and AppContainer profiles stay when a sandbox is dropped, since
//!   others may share them. `HKEY_CURRENT_USER\Software\guardrail` lists what was
//!   changed for this user, and [`cleanup_user`] removes all of it.
//!
//! # In-band denial contract
//!
//! [`guardrail_core::Backend::explain`] reports the filesystem rule that would decide a path;
//! Windows then reports the access check's native result to the child. For a
//! `std::io::Error`, inspect `raw_os_error()`:
//!
//! | Denial mechanism | Child observes |
//! | --- | --- |
//! | Filesystem ACL or AppContainer access check | `ERROR_ACCESS_DENIED` (`5`) |
//! | Named IPC object access check | `ERROR_ACCESS_DENIED` (`5`) |
//! | Winsock operation denied by the AppContainer network capability | `WSAEACCES` (`10013`) |
//!
//! These are child-side policy results, not parent-side errors while building
//! the AppContainer or launching the process. A denied network operation is
//! not a destination-name check and does not name the host; naming denied
//! hosts requires a proxy owned by the embedder.
//!
//! # Host setup (`guardrail-host-setup`)
//!
//! Some objects that every real workload touches are not the user's to grant.
//! `guardrail-host-setup --install <app>`, run once and elevated, opens them to
//! every sandbox, by an ACE for a capability that only tokens made here have:
//!
//! * `NUL`. Without it `cmd ... > nul` fails, and `go` and `git` abort on startup.
//! * The mount-point manager, which `GetFinalPathNameByHandleW` asks for the
//!   letter of a drive. Without it `std::fs::canonicalize` is access-denied
//!   everywhere, and git and jj "could not determine current directory".
//! * The roots of fixed drives and `C:\Users`, to pass through and look at, but
//!   not to list: tools look at every ancestor of their working directory. The
//!   user's own directories above an allowed path get the same ACE when a sandbox
//!   is built.
//! * Directories in `C:\Program Files`, down to `<vendor>\<program>`, that every
//!   user can read and run, but whose installer cut them off from the ACE that
//!   opens the rest of `C:\Program Files` to every LPAC. The one of Node.js does.
//!
//! Drivers make the devices anew at each boot, so a scheduled task applies the
//! setup again then, and to programs installed since. When no `<app>` that the
//! setup was installed for exists any longer, the task takes it all back and
//! removes itself. An uninstaller runs `guardrail-host-setup --uninstall <app>`,
//! unelevated, which calls [`cleanup_user`] and starts the task once `<app>` is
//! gone. `--check` says whether the machine is set up.
//!
//! # Known limitations for real workloads
//!
//! * Granting a large shared tree (a package store, another application's
//!   install root) for the first time briefly perturbs concurrent access-checks
//!   on it; grant the narrowest directory that works.
//! * The spawn environment starts empty. AppContainer process creation itself
//!   needs `SystemRoot`, `LOCALAPPDATA`, and `USERPROFILE` (missing them
//!   fails with `ERROR_ENVVAR_NOT_FOUND`), and points `LOCALAPPDATA`, `TEMP`,
//!   and `TMP` into the profile directory. Tools typically also want `PATH`,
//!   `PATHEXT` (PowerShell finds no program without it), `SystemDrive`,
//!   `ProgramFiles`, `ProgramData`, and a `USERPROFILE`, `APPDATA`, and `HOME`
//!   they can write.
//! * msys2-runtime binaries (`bash.exe`, `sh.exe`, `ls.exe` — the `usr\bin`
//!   half of Git for Windows) fail to initialize (`0xC0000142`): the runtime
//!   keeps its shared state in `\BaseNamedObjects\msys-2.0S5-…`, a directory an
//!   AppContainer may not create. `git.exe` itself (mingw) is unaffected; git
//!   features that shell out to `sh.exe`, such as shell hooks, are not usable.
//! * PowerShell 7 needs `windows_instrumentation`, and the .NET SDK's `dotnet`
//!   command `windows_com`.
//! * Python 3.12.4 and later give a directory made with mode `0o700`, as
//!   `tempfile.mkdtemp` does, a DACL of its own that names the user, but not the
//!   AppContainer. The child cannot enter what it made, so `pip install` and
//!   `python -m venv` fail. No capability passes that DACL. `uv venv`, and
//!   `uv pip install` of wheels, work. In a [process container](#process-container)
//!   all of it does.
//!
//! # Process container
//!
//! Windows 11 has a sandbox of its own since updates of August 2026 (24H2 from
//! build 26100.9278, 25H2 from 26200.9278, 26H1 from 28000.2804, and 26H2).
//! [`ProcessContainerBackend`] uses it. An application chooses it explicitly, and
//! can ask [`probe_support`](guardrail_core::Backend::probe_support) first: where
//! it is missing, building the backend is an error.
//!
//! Windows checks each access by path there, so permissions stay as they are.
//! Building one takes as long for a large tree as for an empty one, needs no host
//! setup, and leaves nothing: Windows removes the container's directory
//! (`LOCALAPPDATA`, `TEMP`) when the backend and its children are gone, or the
//! host is. Rules hold at once for files that are created or moved in later, and
//! programs can use files with permissions of their own, as Python makes them.
//!
//! * A path can be readable and executable, have all three rights, or have none.
//!   A policy that comes to anything else for the path of one of its rules is
//!   [`Error::Unsupported`](guardrail_core::Error::Unsupported): so
//!   `ReadAllow` takes an `ExecuteAllow`, and a `ReadDeny` beneath an allowed
//!   path takes an `ExecuteDeny` and a `WriteDeny`. So is making the root of a
//!   drive writable, which Windows does not apply to what is beneath it.
//! * The `windows_*` options are refused, since there is no choice about what they
//!   are for. Children can always use COM and event tracing, and each backend has
//!   a container of its own.
//! * The container is an AppContainer, but not an LPAC. So what Windows opens to
//!   `ALL APPLICATION PACKAGES` needs no rule, which is somewhat more than an LPAC
//!   can reach. Most is in `C:\Windows` and `C:\Program Files`, and to be read, but
//!   `C:\ProgramData\Microsoft\MapData` can be written too. A deny rule closes
//!   any of it.
//! * A rule is about a path, not about the file there. A denied file that also has
//!   a hard link in an allowed directory can be read by that name. The child cannot
//!   make such a link.
//! * With `NetworkPolicy::Deny`, children can still open sockets and reach each
//!   other by loopback, but nothing else. `NetworkPolicy::Full` includes the
//!   host's `127.0.0.1`, which the AppContainer of the other backend cannot reach.
//! * `SystemRoot` and `LOCALAPPDATA` must be in `env`, but not `USERPROFILE`.
//! * The host is the child's parent, since Windows passes no handles of a helper to
//!   such a child. While it is created, copies of its standard handles can be
//!   inherited from the host: another thread that starts a program at that moment,
//!   without a list of handles, passes them on to it.
//! * msys2-runtime binaries do not start here either.
//!
//! # Program resolution
//!
//! A program given with a path separator is passed to `CreateProcessW` as-is.
//! A bare name is resolved against the `PATH` entry of
//! [`SandboxConfig::env`](guardrail_core::SandboxConfig::env) — the only
//! environment the child sees — following `std::process::Command`'s
//! per-directory rules (`.exe` appended to extensionless names, empty entries
//! skipped). For bare-name resolution, every non-empty entry must be absolute;
//! a relative entry is an `InvalidInput` spawn error because resolving it would
//! consult the host's current-directory state. The host's own `PATH`, its
//! executable directory, the system directories, and the current directory are
//! never searched, so the sandbox configuration alone determines which binary
//! runs; a bare name absent from the configured `PATH` fails to spawn with a
//! `NotFound` error. Spawning a bare name like `cmd` therefore requires putting
//! the expanded system directory, such as `C:\Windows\System32`, in the
//! configured `PATH`.

#![cfg(windows)]

mod acl;
mod appcontainer;
mod backend;
mod dacl;
mod handle;
mod host;
mod job;
mod mark;
mod process;
mod process_container;
mod record;
mod sid;
mod tree;

use std::ffi::OsStr;
use std::io;
use std::path::Path;

pub use appcontainer::cleanup_namespace;
pub use backend::WindowsBackend;
#[doc(hidden)]
pub use host::known_folder;
pub use host::{apply_host_setup, missing_host_setup, revert_host_setup};
pub use process_container::ProcessContainerBackend;

use record::Record;

/// Remove everything guardrail has left on the host for this user: the ACEs and
/// marks of every policy, and every AppContainer profile with its directory.
///
/// Let every sandbox end first. Goes on after an error, returns the first, and
/// takes up again what is left when it is called anew.
///
/// A directory that was renamed since a policy was about it keeps its ACEs, which
/// no token can use without a policy for its former path.
pub fn cleanup_user() -> io::Result<()> {
    let clean = |path: &OsStr| match acl::clean(Path::new(path)) {
        Err(err) if err.kind() != io::ErrorKind::NotFound => Err(tree::at(Path::new(path), err)),
        _ => Record::Paths.remove(path),
    };
    let mut done: Vec<_> = Record::Paths
        .entries()?
        .iter()
        .map(|path| clean(path))
        .collect();
    let profiles = Record::Profiles.entries()?;
    done.extend(
        profiles
            .iter()
            .map(|profile| appcontainer::delete_profile(&profile.to_string_lossy())),
    );
    done.into_iter().collect::<io::Result<()>>()?;
    record::remove()
}
