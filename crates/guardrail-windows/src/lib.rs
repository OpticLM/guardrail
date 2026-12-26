//! Windows backend for `guardrail`.
//!
//! On Windows this crate launches children suspended, assigns them to a Job
//! Object, places them in an AppContainer for filesystem/network confinement,
//! and resumes them only after all policy is installed.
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
//!   child has `registryRead` (Winsock's catalog) and `lpacInstrumentation`
//!   (registering an ETW provider, without which PowerShell 7 crashes as it
//!   starts), network-enabled policies add `lpacCryptoServices`,
//!   `lpacIdentityServices` and the network capabilities, and
//!   `windows_com` adds `lpacCom`. Any host object that grants one of those
//!   capabilities can be reached when the user side also passes.
//! * AppContainer-side access checks do not honor deny ACEs, so allowing and
//!   denying go through different SIDs. An allow rule grants a capability SID,
//!   which the AppContainer-side check asks for. A deny rule denies a private
//!   SID that the child's token has as a restricting SID, which the
//!   conventional check asks for. An allow beneath a denied ancestor also grants
//!   the denied rights back to a restricting SID of its own — explicit ACEs
//!   precede inherited ACEs in the canonical DACL order, so the grant is
//!   consumed before the ancestor's inherited deny is reached. Both checks must
//!   pass, so a deny vetoes package and capability grants. Inheritable ACEs
//!   cover existing and future descendants of an existing policy root that
//!   participate in inheritance.
//! * A deny directory is rejected if its existing tree contains a reparse
//!   point, null DACL, or protected descendant DACL. This keeps inheritance
//!   fail-closed without traversing a junction target or snapshotting host
//!   security descriptors.
//! * ACLs attach to the existing policy root object. If trusted host code
//!   deletes and recreates that root while the sandbox is active, the new
//!   object is not protected by the old root's ACEs.
//! * Write rules include deletion: a write grant carries `DELETE` so the child
//!   can delete and rename within writable trees, and a write deny denies
//!   `DELETE` too. `FILE_DELETE_CHILD` is never granted, so a write-denied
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
//! The SID in an ACE of a rule is made from the rule: its effect, its rights,
//! and its canonical path. A child has the access of a policy because its token
//! has the SIDs of that policy's rules, and no others. So every sandbox with
//! the same rule for a path shares one ACE there, whatever else is in its
//! policy, and only the first one on a host writes it.
//!
//! * The first sandbox with a rule rewrites the DACLs of the whole tree beneath
//!   its path. For 18,000 files that took 3 seconds, and 14 when Windows had
//!   not read them since it started. A later sandbox finds the ACE there. If
//!   writing was interrupted, the next one starts over.
//! * A file that was moved or hard-linked into a tree keeps the DACL of where it
//!   was, so building a sandbox walks the trees its policy lets the child write,
//!   and those it denies, and brings such files under the rule. A sandbox that
//!   is already built does not see them until another one is.
//! * The same holds for a tree that is moved away: a sandbox with a rule for its
//!   former path still reaches it where it is now.
//! * ACEs are persistent host state and are never removed. They name SIDs that
//!   no token has except those guardrail makes, and [`cleanup_namespace`] leaves
//!   them alone, since other sandboxes may share them.
//! * A path that Windows itself opens to every LPAC, such as `C:\Program Files`
//!   and most of what is in it, gets no ACE for a read or execute rule.
//! * An allowed path whose DACL this user may not change stays closed, and
//!   [`WindowsBackend::ungranted`] names it. A deny rule that cannot be applied
//!   is an error.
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
//! Some objects a real workload touches sit outside anything a policy can
//! grant, because their security descriptors are system-owned. The
//! `guardrail-host-setup` binary (also exposed as library functions) applies
//! three grant families; without them the corresponding features degrade as
//! described. `--check` reports their presence unprivileged; applying needs
//! elevation.
//!
//! * **Null device** (`\Device\Null`): its default DACL grants no package SID
//!   and no restricting-SID write, so a sandboxed child cannot even open
//!   `NUL`. Symptoms without the grant: `cmd ... > nul` fails, `go` and `git`
//!   abort on startup. Resets on every boot — re-run the helper per boot (a
//!   scheduled boot task is the intended host).
//! * **Mount-point manager** (`\Device\MountPointManager`):
//!   `GetFinalPathNameByHandleW(VOLUME_NAME_DOS)` — behind
//!   `std::fs::canonicalize` and git's/jj's cwd resolution — queries it, and
//!   its DACL grants no package SID. Symptom without the grant: "could not
//!   determine current directory" from git/jj and `fs::canonicalize`
//!   access-denied everywhere. Resets on every boot.
//! * **System ancestor traverse grants**: sticky, non-inheritable
//!   traverse+stat ACEs (`FILE_EXECUTE | FILE_READ_ATTRIBUTES | READ_CONTROL
//!   | SYNCHRONIZE`, never `FILE_LIST_DIRECTORY`) for
//!   `ALL RESTRICTED APPLICATION PACKAGES` on fixed-drive roots and the
//!   user-profile parent. Tools stat every ancestor of their working
//!   directory (git repo discovery, `cmd`'s `dir`/`del`); user-profile
//!   ancestors carry no package ACEs at all. NTFS ACEs persist across
//!   reboots, so this part is one-time. The backend itself stamps the same
//!   grant best-effort on the *user-owned* ancestors of every allow root at
//!   policy application (unprivileged, idempotent, silently skipping roots it
//!   cannot write), so only the system-owned ancestors need the helper.
//!
//! Trade-off of all three: they widen what *any* AppContainer on the host can
//! reach — NUL read/write, mount-point DOS-name queries, and traverse/stat
//! (not list, not read) of the granted ancestor directories. None of them
//! weakens guardrail's own policy gates.
//!
//! # Known limitations for real workloads
//!
//! * Some installers cut their directory in `C:\Program Files` off from the ACEs
//!   that open it to every LPAC. The official one of Node.js does, and then only
//!   an administrator can grant the directory.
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
//! * TLS via schannel (`curl.exe`, PowerShell, .NET) needs a policy without deny
//!   rules: a deny takes a restricted token, and schannel serves no caller that
//!   has one (`SEC_E_NO_CREDENTIALS`). Programs that bring their own TLS, such as
//!   `git.exe` with OpenSSL, Node.js, and Python, are unaffected.
//! * The .NET SDK's `dotnet` command needs `windows_com`.
//! * Directories that Python 3.12.4 and later make with `tempfile.mkdtemp` admit
//!   only the user, not the AppContainer, so `pip install` and `venv` fail.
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
mod process;
mod sid;

pub use appcontainer::cleanup_namespace;
pub use backend::WindowsBackend;
pub use host::{
    configure_mount_point_manager_access, configure_null_device_write,
    configure_system_traverse_grants, mount_point_manager_access_configured,
    null_device_write_configured, revert_mount_point_manager_access, revert_null_device_write,
    revert_system_traverse_grants, system_traverse_grants_configured,
};
