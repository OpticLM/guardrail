//! The process container of Windows 11: a sandbox that Windows makes from a
//! description of what its processes may reach.
//!
//! Its functions are exports of `processmodel.dll` that Microsoft documents only
//! by its own use of them, in <https://github.com/microsoft/mxc>. What is here
//! about the calls and the description's layout is from `secenv.rs` and
//! `ProcessSecurityEnvironment.fbs` there.

#![cfg(windows)]

use std::collections::BTreeSet;
use std::ffi::c_void;
use std::path::Path;
use std::sync::Arc;
use std::{io, mem, ptr};

use flatbuffers::{FlatBufferBuilder, UnionWIPOffset, WIPOffset};
use guardrail_core::{
    Backend, Error, FsAccess, FsExplanation, FsRight, NetworkPolicy, Result, SandboxChild,
    SandboxCommand, SandboxConfig, canonicalize_for_explain, explain,
};
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows_sys::core::{HRESULT, PCSTR, s, w};

use crate::appcontainer::hresult;
use crate::process::Container;
use crate::{acl, job, process};

const STAGE: &str = "process container";

/// The backend for the process container of Windows 11, which leaves the
/// permissions of files as they are.
///
/// See the [crate documentation](crate#process-container) for what it needs, and
/// what differs from [`WindowsBackend`](crate::WindowsBackend).
pub struct ProcessContainerBackend {
    config: SandboxConfig,
    environment: Arc<Environment>,
}

impl ProcessContainerBackend {
    /// Create a process container.
    ///
    /// It is [`Error::Unsupported`] on a machine without them, for a policy that
    /// they cannot express, and with any of the `windows_*` options, which are
    /// about the AppContainer of the other backend.
    pub fn new(mut config: SandboxConfig) -> Result<Self> {
        let options = [
            (
                "windows_cache_namespace",
                config.windows_cache_namespace.is_some(),
            ),
            ("windows_com", config.windows_com),
            ("windows_instrumentation", config.windows_instrumentation),
            ("windows_skip_ungranted", config.windows_skip_ungranted),
        ];
        if let Some((option, _)) = options.into_iter().find(|(_, set)| *set) {
            return Err(Error::Unsupported(format!(
                "a process container does not take the option {option}"
            )));
        }
        let functions = Functions::load()?;
        config.fs =
            acl::canonical_policy(&config.fs).map_err(|err| Error::confinement(STAGE, err))?;
        let environment = Environment::create(&functions, &describe(&config)?)
            .map_err(|err| Error::confinement(STAGE, err))?;
        Ok(Self {
            config,
            environment: Arc::new(environment),
        })
    }
}

impl Backend for ProcessContainerBackend {
    /// Whether this Windows has process containers. Updates of Windows 11 from
    /// August 2026 on brought them.
    fn probe_support() -> Result<()> {
        Functions::load().map(|_| ())
    }

    fn spawn(&self, command: SandboxCommand) -> Result<SandboxChild> {
        let job = job::create(&self.config)?;
        let container = Container::Process(&self.environment);
        process::launch(command, &self.config.env, job, container)
    }

    fn explain(&self, path: &Path, right: FsRight) -> Result<FsExplanation> {
        let path = canonicalize_for_explain(path)
            .map_err(|err| Error::confinement("policy-explain", err))?;
        Ok(explain(&self.config.fs, &path, right))
    }
}

type Create = unsafe extern "system" fn(*const c_void, u32, u32, *mut HANDLE) -> HRESULT;
type Close = unsafe extern "system" fn(HANDLE);
type QuerySupport = unsafe extern "system" fn(*mut u64) -> HRESULT;
type IsVersionSupported = unsafe extern "system" fn(u32, *mut u8, *mut u32) -> HRESULT;

struct Functions {
    create: Create,
    close: Close,
}

impl Functions {
    /// Get the functions, if they are there and take the description made here.
    fn load() -> Result<Self> {
        const MAJOR_VERSION: u32 = 1;
        const SUPPORTS_DENIED_PATHS: u64 = 1;
        let unsupported = |reason: io::Error| {
            Error::Unsupported(format!("this Windows has no process containers: {reason}"))
        };

        // SAFETY: the types are those of the exports.
        let create: Create =
            unsafe { export(s!("CreateProcessSecurityEnvironment")) }.map_err(unsupported)?;
        // SAFETY: as above.
        let close: Close =
            unsafe { export(s!("CloseProcessSecurityEnvironment")) }.map_err(unsupported)?;
        // SAFETY: as above.
        let query: QuerySupport =
            unsafe { export(s!("QueryProcessSecurityEnvironmentSupport")) }.map_err(unsupported)?;
        // SAFETY: as above.
        let version: IsVersionSupported =
            unsafe { export(s!("IsProcessSecurityEnvironmentVersionSupported")) }
                .map_err(unsupported)?;

        let (mut available, mut minor, mut supported) = (0, 0, 0);
        // SAFETY: valid out-pointers.
        hresult(unsafe { version(MAJOR_VERSION, &mut available, &mut minor) })
            .map_err(unsupported)?;
        // SAFETY: a valid out-pointer.
        hresult(unsafe { query(&mut supported) }).map_err(unsupported)?;
        if available == 0 || supported & SUPPORTS_DENIED_PATHS == 0 {
            return Err(unsupported(io::Error::other(format!(
                "they do not take version {MAJOR_VERSION} of the description, with denied paths"
            ))));
        }
        Ok(Self { create, close })
    }
}

/// Get an export of `processmodel.dll`, which stays loaded.
///
/// # Safety
///
/// `F` is the type of the function pointer.
unsafe fn export<F: Copy>(name: PCSTR) -> io::Result<F> {
    // SAFETY: the name is nul-terminated.
    let library = unsafe {
        LoadLibraryExW(
            w!("processmodel.dll"),
            ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if library.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a loaded library, and a nul-terminated name.
    let function = unsafe { GetProcAddress(library, name) };
    let function = function.ok_or_else(io::Error::last_os_error)?;
    // SAFETY: both are function pointers.
    Ok(unsafe { mem::transmute_copy(&function) })
}

/// A process container. Windows removes it, with the directory and the registry
/// keys that it has for its processes, when it is closed or its owner ends.
pub(crate) struct Environment {
    handle: HANDLE,
    close: Close,
}

// SAFETY: the handle is of the process, not of a thread, and nothing changes what
// it refers to until it is closed.
unsafe impl Send for Environment {}
// SAFETY: as above.
unsafe impl Sync for Environment {}

impl Environment {
    fn create(functions: &Functions, description: &[u8]) -> io::Result<Self> {
        let mut handle = ptr::null_mut();
        // SAFETY: a description of the given length, and a valid out-pointer.
        hresult(unsafe {
            (functions.create)(
                description.as_ptr().cast(),
                description.len() as u32,
                0,
                &mut handle,
            )
        })?;
        Ok(Self {
            handle,
            close: functions.close,
        })
    }

    pub(crate) fn handle(&self) -> HANDLE {
        self.handle
    }
}

impl Drop for Environment {
    fn drop(&mut self) {
        // SAFETY: the handle is open, and not used after this.
        unsafe { (self.close)(self.handle) };
    }
}

/// Describe the container of a canonical policy.
fn describe(config: &SandboxConfig) -> Result<Vec<u8>> {
    // Offsets in the tables of the FlatBuffer.
    const VERSION: u16 = 4;
    const CAPABILITIES: u16 = 6;
    const READ_WRITE: u16 = 12;
    const READ_ONLY: u16 = 14;
    const DENIED: u16 = 16;
    const NETWORK: u16 = 18;
    const NETWORK_EGRESS: u16 = 6;
    const NETWORK_PEER: u16 = 8;
    const EGRESS_DEFAULT: u16 = 4;
    // A struct of two u16, major before minor.
    const VERSION_1_0: u32 = 1;
    const ALLOW: i8 = 1;

    let (capabilities, peer) = match config.network {
        NetworkPolicy::Deny => (None, None),
        NetworkPolicy::OutboundOnly => (Some("internetClient"), None),
        // The peer stands for the programs of the host at 127.0.0.1.
        NetworkPolicy::Full => (
            Some("internetClient,internetClientServer,privateNetworkClientServer,networkLoopback"),
            Some("MXC-Loopback"),
        ),
    };
    let access = Access::of(&config.fs)?;

    let mut buffer = FlatBufferBuilder::new();
    let capabilities = capabilities.map(|names| buffer.create_string(names));
    let peer = peer.map(|peer| buffer.create_string(peer));
    let paths = [
        (READ_WRITE, access.read_write),
        (READ_ONLY, access.read_only),
        (DENIED, access.denied),
    ]
    .map(|(field, paths)| {
        let paths: Vec<_> = paths
            .iter()
            .map(|path| buffer.create_string(path))
            .collect();
        (field, buffer.create_vector(&paths))
    });

    let egress = buffer.start_table();
    if config.network != NetworkPolicy::Deny {
        buffer.push_slot_always(EGRESS_DEFAULT, ALLOW);
    }
    let egress = buffer.end_table(egress);

    let network = buffer.start_table();
    buffer.push_slot_always(NETWORK_EGRESS, egress);
    if let Some(peer) = peer {
        buffer.push_slot_always(NETWORK_PEER, peer);
    }
    let network = buffer.end_table(network);

    let root = buffer.start_table();
    buffer.push_slot_always(VERSION, VERSION_1_0);
    if let Some(capabilities) = capabilities {
        buffer.push_slot_always(CAPABILITIES, capabilities);
    }
    for (field, paths) in paths {
        buffer.push_slot_always(field, paths);
    }
    buffer.push_slot_always(NETWORK, network);
    let root: WIPOffset<UnionWIPOffset> = buffer.end_table(root).as_union_value();
    buffer.finish(root, Some("PSEC"));
    Ok(buffer.finished_data().to_vec())
}

/// The paths of a policy, by the access that they and what is beneath them have.
///
/// Windows goes by the nearest of these paths above a file, whichever list it is
/// in. That is the policy's own answer: the rules that match a file are those that
/// match the nearest path that any rule names.
#[derive(Debug, Default, PartialEq)]
struct Access<'a> {
    read_write: Vec<&'a str>,
    read_only: Vec<&'a str>,
    denied: Vec<&'a str>,
}

impl<'a> Access<'a> {
    /// Sort the paths of a canonical policy.
    fn of(fs: &'a [FsAccess]) -> Result<Self> {
        let mut access = Self::default();
        let paths: BTreeSet<&Path> = fs.iter().map(acl::rule_path).collect();
        for path in paths {
            let unsupported = |what: String| {
                Error::Unsupported(format!("{}: a process container {what}", path.display()))
            };
            let name = path
                .to_str()
                .ok_or_else(|| unsupported("needs a path in Unicode".into()))?;
            let rights = [
                (FsRight::Read, "read"),
                (FsRight::Write, "write"),
                (FsRight::Execute, "execute"),
            ];
            let allowed = rights.map(|(right, _)| explain(fs, path, right).allowed);
            match allowed {
                [true, true, true] if path.parent().is_none() => {
                    return Err(unsupported(
                        "can make the root of a drive writable, but not what is beneath it".into(),
                    ));
                }
                [true, true, true] => access.read_write.push(name),
                [true, false, true] => access.read_only.push(name),
                [false, false, false] => access.denied.push(name),
                _ => {
                    let given = rights.iter().zip(allowed).filter(|(_, allowed)| *allowed);
                    let given: Vec<_> = given.map(|((_, name), _)| *name).collect();
                    return Err(unsupported(format!(
                        "cannot allow {} alone, only read and execute, all three rights, or none",
                        given.join(" and ")
                    )));
                }
            }
        }
        Ok(access)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use guardrail_core::FsAccess::*;

    #[test]
    fn a_path_has_the_access_of_the_last_rules_that_match_it() {
        let mut fs = all(r"C:\work");
        fs.push(WriteDeny(r"C:\work\tools".into()));
        fs.extend(none(r"C:\work\secret"));
        fs.extend(all(r"C:\work\secret\open"));
        // Overridden by the rules for the directory above it.
        let mut overridden = none(r"C:\work\secret");
        overridden.extend(fs.clone());
        overridden.splice(0..0, none(r"C:\work\tools\bin"));

        let expected = Access {
            read_write: vec![r"C:\work", r"C:\work\secret\open"],
            read_only: vec![r"C:\work\tools"],
            denied: vec![r"C:\work\secret"],
        };
        assert_eq!(Access::of(&fs).unwrap(), expected);
        let mut overridden = Access::of(&overridden).unwrap();
        assert_eq!(
            overridden.read_only,
            [r"C:\work\tools", r"C:\work\tools\bin"]
        );
        overridden.read_only.pop();
        assert_eq!(overridden, expected);
    }

    #[test]
    fn what_cannot_be_expressed_is_refused() {
        let refusal = |fs: &[FsAccess]| Access::of(fs).unwrap_err().to_string();
        let path = r"C:\work";

        assert!(refusal(&[ReadAllow(path.into())]).contains(r"C:\work: "));
        assert!(refusal(&[ReadAllow(path.into())]).contains("cannot allow read alone"));
        assert!(
            refusal(&[ReadAllow(path.into()), WriteAllow(path.into())])
                .contains("cannot allow read and write alone")
        );
        let mut hidden = all(path);
        hidden.push(ReadDeny(r"C:\work\secret".into()));
        assert!(refusal(&hidden).contains(r"C:\work\secret: "));
        assert!(refusal(&all(r"\\?\C:\")).contains("root of a drive"));

        let root = [
            ReadAllow(r"\\?\C:\".into()),
            ExecuteAllow(r"\\?\C:\".into()),
        ];
        assert_eq!(Access::of(&root).unwrap().read_only, [r"\\?\C:\"]);
    }

    fn all(path: &str) -> Vec<FsAccess> {
        vec![
            ReadAllow(path.into()),
            WriteAllow(path.into()),
            ExecuteAllow(path.into()),
        ]
    }

    fn none(path: &str) -> Vec<FsAccess> {
        vec![
            ReadDeny(path.into()),
            WriteDeny(path.into()),
            ExecuteDeny(path.into()),
        ]
    }
}
