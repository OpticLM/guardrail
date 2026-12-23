//! Filesystem confinement via the Landlock LSM plus mount masking.
//!
//! Landlock denies *everything* not explicitly allowed, including loading and
//! executing the target binary and its shared libraries — but its rules are
//! purely additive grants, so a deny rule beneath an allowed parent cannot be
//! expressed as Landlock rules without freezing the directory's contents at
//! compile time. The backend therefore compiles ordered allow/deny rules into
//! two cooperating layers:
//!
//! * the Landlock ruleset grants exactly the allow-rule paths whose final
//!   ordered effect is Allow — wholesale, so entries created at any later
//!   time are covered;
//! * every deny that falls beneath a covering grant becomes a mount mask
//!   (see [`crate::ns`]) glued over the denied path inside a per-spawn user +
//!   mount namespace, which stays faithful to the ordered policy no matter
//!   when files appear on either side.
//!
//! One policy shape has no faithful encoding: denying *read* on a path while
//! write or execute stays allowed there (a hidden path cannot remain
//! writable). Compilation fails with [`Error::Unsupported`] instead of
//! approximating.
//!
//! Both layers are applied through descriptors *pinned at compile time*, never
//! by re-resolving a path string later — see [`Pin`].

use std::collections::BTreeSet;
use std::ffi::{CStr, CString};
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use landlock::{ABI, Access, AccessFs, BitFlags, make_bitflags};

use guardrail_core::{
    Error, FsAccess, FsRight, NetworkPolicy, Result, UserNamespacePolicy, explain as core_explain,
};

use crate::{ipc, net, ns};

// Stable Landlock UAPI values through ABI v2. The private IPC-mount rules
// allow every V2 read/write/create/remove/refer right, but not Execute.
const LANDLOCK_RULE_PATH_BENEATH: libc::c_uint = 1;
const LANDLOCK_RULE_NET_PORT: libc::c_uint = 2;
const PRIVATE_IPC_ACCESS_FS: u64 = 0x3ffe;
const LANDLOCK_PERMISSION_NAMESPACE_USE: u64 = 1 << 0;

#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
    quiet_access_fs: u64,
    quiet_access_net: u64,
    quiet_scoped: u64,
    handled_permissions: u64,
}

#[repr(C)]
struct LandlockNetPortAttr {
    allowed_access: u64,
    port: u64,
}

#[repr(C, packed)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: libc::c_int,
}

/// A rule path pinned to the inode it resolved to when the policy was
/// compiled.
///
/// Rule paths are canonicalized and opened exactly once, in [`compile`] — that
/// is, in `LinuxBackend::new`. Resolving the path string again at spawn time
/// would make the policy follow the *name* rather than the inode it was
/// compiled against: a sandboxed child that may write a directory on the way
/// to a policy path could move that directory aside between two spawns and
/// leave a symlink or a decoy in its place, so the next spawn's grant or mask
/// landed on an inode of the child's choosing — widening a grant or missing a
/// deny.
///
/// The two layers consume the pin differently, because [`prepare`] runs in the
/// parent while the masks are installed in the child:
///
/// * Landlock rules are built pre-fork, so they use `fd` directly and never
///   resolve the path a second time;
/// * the child unshares its own mount namespace first, and the mount syscalls
///   reject a descriptor belonging to another namespace, so it re-resolves the
///   path and checks the result against [`Pin::identity`] before masking it —
///   a redirected path fails the spawn rather than masking the wrong inode.
///   Keeping `fd` open for the backend's lifetime is what makes that check
///   sound: the pinned inode cannot be freed and its number recycled beneath
///   a decoy.
///
/// The consequence to be aware of: replacing a policy path after the backend
/// is constructed does not re-point the policy. The sandbox keeps confining
/// the inode the policy was validated against.
#[derive(Debug)]
struct Pin {
    path: PathBuf,
    fd: OwnedFd,
}

impl Pin {
    /// The `(device, inode)` this path resolved to when it was pinned.
    fn identity(&self) -> Result<(libc::dev_t, libc::ino_t)> {
        // SAFETY: `stat` is a plain C struct; an all-zero value is a valid
        // initial state for `fstat` to overwrite.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: the descriptor is owned by `self` and `st` is a valid
        // out-pointer for the duration of the call.
        if unsafe { libc::fstat(self.fd.as_raw_fd(), &mut st) } != 0 {
            return Err(Error::confinement(
                "landlock",
                std::io::Error::last_os_error(),
            ));
        }
        Ok((st.st_dev, st.st_ino))
    }
}

#[derive(Debug)]
pub(crate) struct CompiledRules {
    pub(crate) normalized: Vec<FsAccess>,
    /// Every distinct rule path, and every directory the mount plan holds in
    /// place on the way to one.
    pins: Vec<Pin>,
    read_paths: BTreeSet<PathBuf>,
    write_paths: BTreeSet<PathBuf>,
    execute_paths: BTreeSet<PathBuf>,
    pub(crate) mount_plan: ns::MountPlan,
}

impl CompiledRules {
    /// Keep the pins alive for the backend's lifetime: the child's masking
    /// checks a re-resolved path against [`Pin::identity`], and an open
    /// descriptor is what stops the pinned inode from being freed and its
    /// number reused by a decoy.
    #[cfg(test)]
    fn pin_count(&self) -> usize {
        self.pins.len()
    }
}

/// Compile ordered filesystem allow/deny rules into positive Landlock paths
/// and a mount-masking plan for deny-under-allow boundaries.
///
/// This runs in the parent before `fork()`, so policy compilation errors
/// remain structured [`Error::Confinement`] / [`Error::Unsupported`] values
/// instead of being collapsed into a `pre_exec` spawn failure. It is also
/// where every rule path is pinned (see [`Pin`]).
pub(crate) fn compile(rules: &[FsAccess]) -> Result<CompiledRules> {
    let normalized = normalize_rules(rules)?;
    let mut pins = Vec::new();
    pin_paths(&mut pins, normalized.iter().map(rule_path))?;
    let read_paths = allow_roots(&normalized, FsRight::Read);
    let write_paths = allow_roots(&normalized, FsRight::Write);
    let execute_paths = allow_roots(&normalized, FsRight::Execute);
    let mount_plan = plan_masks(
        &normalized,
        &mut pins,
        &read_paths,
        &write_paths,
        &execute_paths,
    )?;
    Ok(CompiledRules {
        normalized,
        pins,
        read_paths,
        write_paths,
        execute_paths,
        mount_plan,
    })
}

/// Open one `O_PATH` descriptor per distinct path in `paths` that `pins` does
/// not hold yet.
fn pin_paths<'a>(pins: &mut Vec<Pin>, paths: impl Iterator<Item = &'a Path>) -> Result<()> {
    for path in paths.collect::<BTreeSet<_>>() {
        if pins.iter().any(|pin| pin.path == path) {
            continue;
        }
        let c_path = mount_cstring(path)?;
        // SAFETY: the path is NUL-terminated and the flags are scalar.
        let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(Error::confinement(
                "landlock",
                std::io::Error::last_os_error(),
            ));
        }
        pins.push(Pin {
            path: path.to_path_buf(),
            // SAFETY: `fd` was just returned by a successful `open` and is
            // owned by nothing else.
            fd: unsafe { OwnedFd::from_raw_fd(fd) },
        });
    }
    Ok(())
}

/// The pin of `path`. Every path reaching this was pinned: a rule path before
/// the mount plan was made, a held directory as it was.
fn pin_of<'a>(pins: &'a [Pin], path: &Path) -> &'a Pin {
    pins.iter()
        .find(|pin| pin.path == path)
        .expect("every path the policy names is pinned")
}

/// The masking target for a rule path: the path the child re-resolves in its
/// own mount namespace, plus the identity that resolution must produce.
fn target_for(pins: &[Pin], path: &Path) -> Result<ns::Target> {
    let (dev, ino) = pin_of(pins, path).identity()?;
    Ok(ns::Target {
        path: mount_cstring(path)?,
        dev,
        ino,
    })
}

/// `LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON`: also log the domain's denials
/// after `execve`. Landlock ABI v7+; older kernels reject it with `EINVAL`.
const LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON: libc::c_uint = 1 << 1;

/// Flags for `landlock_restrict_self(2)`: the logging flag only when the
/// policy opted in to auditing and the kernel understands it.
pub(crate) const fn restrict_self_flags(audited: bool, abi: i32) -> libc::c_uint {
    if audited && abi >= 7 {
        LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON
    } else {
        0
    }
}

/// ABI 12 adds category permissions after the three fields used by older
/// kernels. With no namespace rule, a handled namespace permission denies
/// every namespace type by default.
pub(crate) const fn handled_permissions(policy: UserNamespacePolicy, abi: i32) -> u64 {
    match policy {
        UserNamespacePolicy::Deny if abi >= 12 => LANDLOCK_PERMISSION_NAMESPACE_USE,
        _ => 0,
    }
}

/// A Landlock ruleset built in the parent with all host-path rules. The child
/// adds only its newly mounted private IPC filesystems before enforcement.
#[derive(Debug)]
pub(crate) struct PreparedRuleset {
    fd: OwnedFd,
}

impl PreparedRuleset {
    pub(crate) fn new(fd: OwnedFd) -> Self {
        Self { fd }
    }

    /// Add a path-beneath rule while the ruleset is still being assembled in
    /// the parent. The descriptor identifies the pinned inode or a parent
    /// opened for a socket grant; no path is re-resolved here.
    pub(crate) fn add_path_rule(
        &self,
        parent_fd: RawFd,
        allowed_access: u64,
        stage: &'static str,
    ) -> Result<()> {
        let attr = LandlockPathBeneathAttr {
            allowed_access,
            parent_fd,
        };
        // SAFETY: both descriptors are live, attr has the packed path-beneath
        // UAPI layout, and flags must be zero.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                self.fd.as_raw_fd(),
                LANDLOCK_RULE_PATH_BENEATH,
                &attr,
                0 as libc::c_uint,
            )
        };
        if rc != 0 {
            return Err(Error::confinement(stage, std::io::Error::last_os_error()));
        }
        Ok(())
    }

    /// Add a network-port rule while the ruleset is still being assembled in
    /// the parent.
    pub(crate) fn add_net_port(
        &self,
        allowed_access: u64,
        port: u64,
        stage: &'static str,
    ) -> Result<()> {
        let attr = LandlockNetPortAttr {
            allowed_access,
            port,
        };
        // SAFETY: the ruleset descriptor is live, attr has the stable
        // network-port UAPI layout, and flags must be zero.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                self.fd.as_raw_fd(),
                LANDLOCK_RULE_NET_PORT,
                &attr,
                0 as libc::c_uint,
            )
        };
        if rc != 0 {
            return Err(Error::confinement(stage, std::io::Error::last_os_error()));
        }
        Ok(())
    }

    /// Add the child-private `/dev/mqueue` and `/dev/shm` hierarchies to this
    /// spawn's ruleset. Called after both filesystems are mounted but before
    /// the ruleset is enforced, so these rules identify the private mounts
    /// rather than their hidden host counterparts. Only raw syscalls are used
    /// in the post-fork child.
    pub(crate) fn allow_private_ipc(&self) -> std::io::Result<()> {
        for path in [c"/dev/mqueue", c"/dev/shm"] {
            self.allow_private_ipc_path(path)?;
        }
        Ok(())
    }

    fn allow_private_ipc_path(&self, path: &CStr) -> std::io::Result<()> {
        // SAFETY: path is NUL-terminated and flags are scalar.
        let path_fd = unsafe {
            libc::open(
                path.as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if path_fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let attr = LandlockPathBeneathAttr {
            allowed_access: PRIVATE_IPC_ACCESS_FS,
            parent_fd: path_fd,
        };
        // SAFETY: the ruleset fd and path fd are live, attr has the packed
        // kernel UAPI layout, and flags must be zero.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                self.fd.as_raw_fd(),
                LANDLOCK_RULE_PATH_BENEATH,
                &attr,
                0 as libc::c_uint,
            )
        };
        let result = if rc == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        };
        // SAFETY: path_fd was opened above and is owned here.
        unsafe { libc::close(path_fd) };
        result
    }

    /// Enforce the ruleset on the calling thread. Called inside `pre_exec` in
    /// the freshly forked child: a single raw `landlock_restrict_self(2)` over
    /// the parent-built descriptor, so the child never runs library code that
    /// may allocate or take a lock. Requires `NO_NEW_PRIVS` (set earlier in
    /// `pre_exec`).
    ///
    /// A zero return from the kernel guarantees the ruleset is active, so the
    /// silent `NotEnforced` downgrade the landlock crate can report cannot
    /// happen through this path: the syscall either enforces or errors, and an
    /// error aborts the spawn.
    ///
    /// `flags` comes from [`restrict_self_flags`].
    pub(crate) fn restrict_self(&self, flags: libc::c_uint) -> std::io::Result<()> {
        // SAFETY: scalar args only; the fd is owned by self and stays open for
        // the duration of the call.
        let rc =
            unsafe { libc::syscall(libc::SYS_landlock_restrict_self, self.fd.as_raw_fd(), flags) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
}

/// Build the one Landlock ruleset for a spawn in the parent before `fork()`.
/// The descriptor combines filesystem grants, optional network bind rights,
/// and the ABI-selected IPC scopes. The child adds its private IPC
/// filesystems with raw syscalls, then enforces the result with
/// [`PreparedRuleset::restrict_self`]. Building everything else here keeps
/// allocation, host-path opening, and error formatting out of the
/// `pre_exec` closure, which the [`pre_exec` contract] requires under
/// multithreaded parents such as Node.
///
/// Every handled bit is selected for the runtime ABI before the ruleset is
/// created. Landlock rejects a ruleset containing a bit newer than the kernel
/// with `EINVAL`; in particular, regular filesystem grants never receive the
/// ABI v9 `RESOLVE_UNIX` bit. ABI 12 namespace restrictions use the extended
/// ruleset attribute; older kernels receive only its three-field prefix.
///
/// [`pre_exec` contract]: std::os::unix::process::CommandExt::pre_exec
pub(crate) fn prepare(
    rules: &CompiledRules,
    network: NetworkPolicy,
    ipc_policy: &ipc::Policy,
    user_namespaces: UserNamespacePolicy,
) -> Result<PreparedRuleset> {
    // Pin ABI v2 (Linux 5.19+): its `Refer` right is required for write
    // grants to honor cross-directory rename and link, which the portable
    // `WriteAllow` contract promises (issue #24). Kernels without v2 fail the
    // hard requirement below and in `support::probe_required_features` —
    // they are unsupported rather than silently less capable.
    let fs_abi = ABI::V2;
    let abi = ipc_policy.abi();
    let handled_access_net = net::handled_access(network, abi)?;
    let attr = LandlockRulesetAttr {
        handled_access_fs: AccessFs::from_all(fs_abi).bits() | ipc_policy.handled_access_fs(),
        handled_access_net,
        scoped: ipc_policy.scoped(),
        quiet_access_fs: 0,
        quiet_access_net: 0,
        quiet_scoped: 0,
        handled_permissions: handled_permissions(user_namespaces, abi),
    };
    let attr_size = if abi >= 12 {
        size_of::<LandlockRulesetAttr>()
    } else {
        3 * size_of::<u64>()
    };
    // SAFETY: attr has the stable Landlock UAPI layout and every access bit
    // was selected for the runtime ABI above. Older kernels receive only the
    // three-field prefix they understand; newer kernels receive zero quiet
    // fields and the ABI 12 permission bit.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &attr,
            attr_size,
            0 as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(Error::confinement(
            "landlock",
            std::io::Error::last_os_error(),
        ));
    }
    // SAFETY: a successful landlock_create_ruleset returns a new owned fd.
    let ruleset = PreparedRuleset::new(unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) });

    add_pinned_rules(
        &ruleset,
        &rules.pins,
        &rules.read_paths,
        access_for_right(FsRight::Read, fs_abi),
    )?;
    add_pinned_rules(
        &ruleset,
        &rules.pins,
        &rules.write_paths,
        access_for_right(FsRight::Write, fs_abi),
    )?;
    add_pinned_rules(
        &ruleset,
        &rules.pins,
        &rules.execute_paths,
        access_for_right(FsRight::Execute, fs_abi),
    )?;
    ipc_policy.add_rules(&ruleset)?;
    net::add_rules(&ruleset, network, abi)?;

    Ok(ruleset)
}

const RIGHTS: [FsRight; 3] = [FsRight::Read, FsRight::Write, FsRight::Execute];

// Rights as a bitset, so a path's combined situation across the three
// independent rights stays one integer.
const READ_BIT: u8 = 0b001;
const WRITE_BIT: u8 = 0b010;
const EXEC_BIT: u8 = 0b100;
const ALL_RIGHTS: u8 = 0b111;

fn right_bit(right: FsRight) -> u8 {
    match right {
        FsRight::Read => READ_BIT,
        FsRight::Write => WRITE_BIT,
        FsRight::Execute => EXEC_BIT,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuleEffect {
    Allow,
    Deny,
}

fn normalize_rules(rules: &[FsAccess]) -> Result<Vec<FsAccess>> {
    rules
        .iter()
        .map(|rule| {
            let path = std::fs::canonicalize(rule_path(rule))
                .map_err(|err| Error::confinement("landlock", err))?;
            Ok(with_rule_path(rule, path))
        })
        .collect()
}

fn with_rule_path(rule: &FsAccess, path: PathBuf) -> FsAccess {
    match rule {
        FsAccess::ReadAllow(_) => FsAccess::ReadAllow(path),
        FsAccess::ReadDeny(_) => FsAccess::ReadDeny(path),
        FsAccess::WriteAllow(_) => FsAccess::WriteAllow(path),
        FsAccess::WriteDeny(_) => FsAccess::WriteDeny(path),
        FsAccess::ExecuteAllow(_) => FsAccess::ExecuteAllow(path),
        FsAccess::ExecuteDeny(_) => FsAccess::ExecuteDeny(path),
    }
}

fn rule_path(rule: &FsAccess) -> &Path {
    match rule {
        FsAccess::ReadAllow(path)
        | FsAccess::ReadDeny(path)
        | FsAccess::WriteAllow(path)
        | FsAccess::WriteDeny(path)
        | FsAccess::ExecuteAllow(path)
        | FsAccess::ExecuteDeny(path) => path,
    }
}

fn rule_right(rule: &FsAccess) -> FsRight {
    match rule {
        FsAccess::ReadAllow(_) | FsAccess::ReadDeny(_) => FsRight::Read,
        FsAccess::WriteAllow(_) | FsAccess::WriteDeny(_) => FsRight::Write,
        FsAccess::ExecuteAllow(_) | FsAccess::ExecuteDeny(_) => FsRight::Execute,
    }
}

fn rule_effect(rule: &FsAccess) -> RuleEffect {
    match rule {
        FsAccess::ReadAllow(_) | FsAccess::WriteAllow(_) | FsAccess::ExecuteAllow(_) => {
            RuleEffect::Allow
        }
        FsAccess::ReadDeny(_) | FsAccess::WriteDeny(_) | FsAccess::ExecuteDeny(_) => {
            RuleEffect::Deny
        }
    }
}

/// The Landlock grants for `right`: every allow-rule path whose final ordered
/// effect is still Allow. Grants are wholesale — deny boundaries beneath them
/// are enforced by mount masks, not by shrinking the grant. An allow whose
/// parent directory is allowed the same right adds nothing to the grant that
/// covers the parent, so it is no root of its own.
fn allow_roots(rules: &[FsAccess], right: FsRight) -> BTreeSet<PathBuf> {
    let allowed = |path: &Path| core_explain(rules, path, right).allowed;
    rules
        .iter()
        .filter(|rule| rule_right(rule) == right && rule_effect(rule) == RuleEffect::Allow)
        .map(rule_path)
        .filter(|path| allowed(path) && !path.parent().is_some_and(allowed))
        .map(Path::to_path_buf)
        .collect()
}

/// Whether the sandbox could rename `dir`. `rename(2)` is mediated by
/// Landlock's `Refer` right on the *parent* directory — which every write
/// grant carries — so a directory is movable exactly when write is finally
/// allowed one level up.
fn renameable_by_the_sandbox(rules: &[FsAccess], dir: &Path) -> bool {
    dir.parent()
        .is_some_and(|parent| core_explain(rules, parent, FsRight::Write).allowed)
}

/// The directories the sandbox could rename to relocate a policy path, each to
/// be held in place by a mount of its own.
///
/// Masks and grants are bound to inodes, not names, so within one sandbox a
/// rename changes nothing: a mount travels with the directory it is glued to,
/// and a spawn whose target stopped naming its compiled inode is refused. But
/// the rename outlives the process. A child could move a directory aside, leave
/// a decoy at the old name, and wait — a later run compiles this same policy
/// against the rewritten tree, and its grant or mask lands on the decoy while
/// the real data sits beside it under the surrounding allow rule. Pinning
/// inside one process cannot see that, and persisting inode identity across
/// runs would break on every legitimate `git checkout` or editor rewrite.
///
/// A policy path is safe when neither it nor any directory above it can be
/// renamed by the sandbox, which holds when each is either a mount point
/// (renaming one fails with `EBUSY`) or sits where the policy grants no write
/// on its parent. Every other one is returned here, and becomes a mount point
/// by being bound over itself, with every right it had.
fn relocatable_directories(
    rules: &[FsAccess],
    planned: &[Planned],
    grants: [&BTreeSet<PathBuf>; 3],
) -> BTreeSet<PathBuf> {
    let mounted: BTreeSet<&Path> = planned
        .iter()
        .filter(|entry| entry.is_mount())
        .map(Planned::path)
        .collect();

    // Everything the policy identifies by path and must still identify next
    // run: the Landlock grant roots and every masked deny boundary.
    grants
        .into_iter()
        .flatten()
        .map(PathBuf::as_path)
        .chain(mounted.iter().copied())
        .flat_map(Path::ancestors)
        .filter(|dir| !mounted.contains(dir) && renameable_by_the_sandbox(rules, dir))
        .map(Path::to_path_buf)
        .collect()
}

/// How a rule path already processed shapes the paths beneath it.
#[derive(Debug)]
enum Special {
    /// Hidden by a tmpfs / empty-file overmount; nothing beneath is visible
    /// unless re-attached.
    Hide,
    /// Re-attached clone: a fresh mount, so masks above no longer apply;
    /// `restricted` holds rights stripped again on top of the clone.
    Exposed { restricted: u8 },
    /// A recursive read-only / noexec self-bind stripping `rights`.
    Restricted { rights: u8 },
}

/// What the mask chain above `path` does to it: whether it is hidden (and by
/// which hide root), and which rights the restricting binds strip.
struct MaskContext {
    hidden: bool,
    hide_root: Option<PathBuf>,
    blocked: u8,
}

fn mask_context(specials: &[(PathBuf, Special)], path: &Path) -> MaskContext {
    let mut blocked = 0;
    // `specials` is in processing order (ancestors first), so reverse
    // iteration visits the nearest ancestor first.
    for (candidate, special) in specials.iter().rev() {
        if candidate.as_path() == path || !path.starts_with(candidate) {
            continue;
        }
        match special {
            Special::Hide => {
                return MaskContext {
                    hidden: true,
                    hide_root: Some(candidate.clone()),
                    blocked,
                };
            }
            Special::Exposed { restricted } => {
                // A fresh clone mount: masks above it are irrelevant.
                return MaskContext {
                    hidden: false,
                    hide_root: None,
                    blocked: blocked | restricted,
                };
            }
            Special::Restricted { rights } => blocked |= rights,
        }
    }
    MaskContext {
        hidden: false,
        hide_root: None,
        blocked,
    }
}

/// Mount operations planned per rule path, before depth-ordering and CString
/// conversion.
#[derive(Debug)]
enum Planned {
    HideDir(PathBuf),
    HideFile(PathBuf),
    SkeletonDir(PathBuf),
    SkeletonFile(PathBuf),
    Attach {
        slot: usize,
        path: PathBuf,
    },
    Restrict {
        path: PathBuf,
        rights: u8,
        recursive: bool,
    },
}

impl Planned {
    fn path(&self) -> &Path {
        match self {
            Planned::HideDir(path)
            | Planned::HideFile(path)
            | Planned::SkeletonDir(path)
            | Planned::SkeletonFile(path)
            | Planned::Attach { path, .. }
            | Planned::Restrict { path, .. } => path,
        }
    }

    /// Whether this operation installs a mount at its path. Renaming a mount
    /// point fails with `EBUSY`, so a mount on the way to a policy path is
    /// what keeps the sandbox from relocating it — see
    /// [`relocatable_directories`]. Skeletons are plain entries
    /// created inside a hiding tmpfs, not mounts.
    fn is_mount(&self) -> bool {
        match self {
            Planned::HideDir(_)
            | Planned::HideFile(_)
            | Planned::Attach { .. }
            | Planned::Restrict { .. } => true,
            Planned::SkeletonDir(_) | Planned::SkeletonFile(_) => false,
        }
    }

    /// Ordering among operations at the same depth and path: masks first,
    /// then the skeleton they contain, then attachments, then restrictions
    /// layered on top of an attachment.
    fn rank(&self) -> u8 {
        match self {
            Planned::HideDir(_) | Planned::HideFile(_) => 0,
            Planned::SkeletonDir(_) | Planned::SkeletonFile(_) => 1,
            Planned::Attach { .. } => 2,
            Planned::Restrict { .. } => 3,
        }
    }
}

/// Compile the deny-under-allow boundaries of the ordered policy into a
/// [`ns::MountPlan`]. Rule paths are processed ancestors-first; each path
/// where the final effect denies a right that a Landlock grant would allow
/// gets a mask, and each path the policy re-allows beneath a mask gets its
/// real subtree cloned and attached back.
///
/// Masks and clone sources are emitted as [`ns::Target`]s carrying the pinned
/// inode identity, so the child installs them on the inodes the policy was
/// compiled against or refuses to spawn. The skeleton and attach operations
/// stay plain paths: they target entries *inside* a hiding tmpfs this plan
/// mounts, which has no compile-time inode to pin. A swapped path prefix can
/// therefore still misplace a re-allowed subtree, but not reveal a masked one
/// — the hide itself is verified, and the Landlock grant for the re-allowed
/// path is pinned too, so a misplaced attachment is reachable only where the
/// policy already allowed it.
fn plan_masks(
    rules: &[FsAccess],
    pins: &mut Vec<Pin>,
    read_grants: &BTreeSet<PathBuf>,
    write_grants: &BTreeSet<PathBuf>,
    execute_grants: &BTreeSet<PathBuf>,
) -> Result<ns::MountPlan> {
    let grants_for = |right| match right {
        FsRight::Read => read_grants,
        FsRight::Write => write_grants,
        FsRight::Execute => execute_grants,
    };

    // Unique rule paths in component order: ancestors before descendants.
    let paths: BTreeSet<&Path> = rules.iter().map(rule_path).collect();

    let mut specials: Vec<(PathBuf, Special)> = Vec::new();
    let mut planned: Vec<Planned> = Vec::new();
    let mut clone_sources: Vec<PathBuf> = Vec::new();
    let mut skeleton_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    let mut sealed_hides: BTreeSet<PathBuf> = BTreeSet::new();

    for &path in &paths {
        let is_dir = std::fs::symlink_metadata(path)
            .map_err(|err| Error::confinement("landlock", err))?
            .is_dir();

        let mut allowed = 0u8;
        let mut denied_covered = 0u8;
        for right in RIGHTS {
            if core_explain(rules, path, right).allowed {
                // A final Allow always sits beneath (or on) a grant root, so
                // Landlock permits it; nothing to check.
                allowed |= right_bit(right);
            } else if grants_for(right).iter().any(|g| path.starts_with(g)) {
                // A final Deny only needs enforcement when a grant would
                // otherwise cover the path.
                denied_covered |= right_bit(right);
            }
        }

        let context = mask_context(&specials, path);
        let blocked = if context.hidden {
            ALL_RIGHTS
        } else {
            context.blocked
        };

        // Re-attach the real subtree when the policy allows a right here that
        // the mask chain above blocks.
        let attached = allowed & blocked != 0;
        if attached {
            if context.hidden {
                if denied_covered & READ_BIT != 0 {
                    return Err(Error::Unsupported(format!(
                        "cannot enforce this ordered policy on Linux: `{}` \
                         re-allows write or execute beneath a read-denied \
                         parent, and re-exposing it would also re-expose the \
                         read access the policy denies; re-allow read on it \
                         too, or move it out of the read-denied subtree",
                        path.display()
                    )));
                }
                let hide_root = context
                    .hide_root
                    .as_deref()
                    .expect("hidden context carries its hide root");
                let mut ancestor = path.parent();
                while let Some(dir) = ancestor {
                    if dir == hide_root {
                        break;
                    }
                    skeleton_dirs.insert(dir.to_path_buf());
                    ancestor = dir.parent();
                }
                if is_dir {
                    skeleton_dirs.insert(path.to_path_buf());
                } else {
                    planned.push(Planned::SkeletonFile(path.to_path_buf()));
                }
                sealed_hides.insert(hide_root.to_path_buf());
            }
            let slot = clone_sources.len();
            clone_sources.push(path.to_path_buf());
            planned.push(Planned::Attach {
                slot,
                path: path.to_path_buf(),
            });
            specials.push((path.to_path_buf(), Special::Exposed { restricted: 0 }));
        }

        // Rights that remain reachable at this path but are denied: attach
        // reset the mask chain, otherwise whatever it blocks needs no second
        // mask.
        let residual = if attached {
            denied_covered
        } else {
            denied_covered & !blocked
        };
        if residual == 0 {
            continue;
        }
        if residual & READ_BIT != 0 {
            if allowed & (WRITE_BIT | EXEC_BIT) != 0 {
                return Err(Error::Unsupported(format!(
                    "cannot enforce this ordered policy on Linux: read is \
                     denied at `{}` while write or execute stays allowed \
                     there, and a hidden path cannot remain writable or \
                     executable; deny write/execute on it too, or drop the \
                     read deny",
                    path.display()
                )));
            }
            planned.push(if is_dir {
                Planned::HideDir(path.to_path_buf())
            } else {
                Planned::HideFile(path.to_path_buf())
            });
            specials.push((path.to_path_buf(), Special::Hide));
        } else {
            planned.push(Planned::Restrict {
                path: path.to_path_buf(),
                rights: residual,
                recursive: is_dir,
            });
            if attached {
                if let Some((_, Special::Exposed { restricted })) = specials.last_mut() {
                    *restricted |= residual;
                }
            } else {
                specials.push((path.to_path_buf(), Special::Restricted { rights: residual }));
            }
        }
    }

    for dir in &skeleton_dirs {
        planned.push(Planned::SkeletonDir(dir.clone()));
    }

    // Every mask is known now, and with them which directories on the way to a
    // policy path are still free to move.
    let held =
        relocatable_directories(rules, &planned, [read_grants, write_grants, execute_grants]);
    pin_paths(pins, held.iter().map(PathBuf::as_path))?;
    for path in held {
        planned.push(Planned::Restrict {
            recursive: is_directory(&pin_of(pins, &path).fd)?,
            path,
            rights: 0,
        });
    }

    planned.sort_by(|a, b| {
        let key = |p: &Planned| (p.path().components().count(), p.rank());
        key(a).cmp(&key(b)).then_with(|| a.path().cmp(b.path()))
    });

    let ops = planned
        .iter()
        .map(|entry| {
            Ok(match entry {
                Planned::HideDir(path) => {
                    let seal_later = sealed_hides.contains(path);
                    ns::MaskOp::HideDir {
                        target: target_for(pins, path)?,
                        // Traversal-only when re-allowed descendants are
                        // attached inside; fully closed otherwise.
                        mode: CString::from(if seal_later { c"0111" } else { c"0" }),
                        seal_later,
                    }
                }
                Planned::HideFile(path) => ns::MaskOp::HideFile {
                    target: target_for(pins, path)?,
                },
                Planned::SkeletonDir(path) => ns::MaskOp::SkeletonDir {
                    path: mount_cstring(path)?,
                },
                Planned::SkeletonFile(path) => ns::MaskOp::SkeletonFile {
                    path: mount_cstring(path)?,
                },
                Planned::Attach { slot, path } => ns::MaskOp::Attach {
                    slot: *slot,
                    path: mount_cstring(path)?,
                },
                Planned::Restrict {
                    path,
                    rights,
                    recursive,
                } => {
                    let mut attr_set = 0;
                    if rights & WRITE_BIT != 0 {
                        attr_set |= ns::MOUNT_ATTR_RDONLY;
                    }
                    if rights & EXEC_BIT != 0 {
                        attr_set |= ns::MOUNT_ATTR_NOEXEC;
                    }
                    ns::MaskOp::Restrict {
                        target: target_for(pins, path)?,
                        attr_set,
                        recursive: *recursive,
                    }
                }
            })
        })
        .collect::<Result<Vec<_>>>()?;

    Ok(ns::MountPlan {
        clone_sources: clone_sources
            .iter()
            .map(|path| target_for(pins, path))
            .collect::<Result<Vec<_>>>()?,
        ops,
        seal_readonly: sealed_hides
            .iter()
            .map(|p| mount_cstring(p))
            .collect::<Result<Vec<_>>>()?,
    })
}

fn mount_cstring(path: &Path) -> Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|err| Error::confinement("mount masking", err))
}

/// Grant `access` beneath each allow root, identifying the root by its pinned
/// descriptor rather than re-opening its path. Non-directory pins receive the
/// subset of rights valid for files, matching Landlock's path-beneath rule
/// compatibility behavior without relying on a second ruleset object.
fn add_pinned_rules(
    ruleset: &PreparedRuleset,
    pins: &[Pin],
    paths: &BTreeSet<PathBuf>,
    access: BitFlags<AccessFs>,
) -> Result<()> {
    for path in paths {
        let pin = pin_of(pins, path);
        let access = if is_directory(&pin.fd)? {
            access
        } else {
            access & make_bitflags!(AccessFs::{ReadFile | WriteFile | Execute})
        };
        ruleset.add_path_rule(pin.fd.as_raw_fd(), access.bits(), "landlock")?;
    }
    Ok(())
}

fn is_directory(fd: &OwnedFd) -> Result<bool> {
    // SAFETY: `stat` is a plain C struct; an all-zero value is a valid
    // initial state for `fstat` to overwrite.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: the descriptor is live and `stat` remains valid for the call.
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut stat) } != 0 {
        return Err(Error::confinement(
            "landlock",
            std::io::Error::last_os_error(),
        ));
    }
    Ok((stat.st_mode & libc::S_IFMT) == libc::S_IFDIR)
}

fn access_for_right(right: FsRight, abi: ABI) -> BitFlags<AccessFs> {
    match right {
        FsRight::Read => read_access(),
        FsRight::Write => AccessFs::from_write(abi),
        FsRight::Execute => execute_access(),
    }
}

fn read_access() -> BitFlags<AccessFs> {
    make_bitflags!(AccessFs::{ReadFile | ReadDir})
}

fn execute_access() -> BitFlags<AccessFs> {
    make_bitflags!(AccessFs::{Execute})
}

#[cfg(test)]
mod tests {
    use super::*;

    impl CompiledRules {
        /// The mask target a plan carries for `path`.
        fn target(&self, path: &Path) -> ns::Target {
            target_for(&self.pins, &canon(path)).unwrap()
        }
    }

    fn canon(path: &Path) -> PathBuf {
        std::fs::canonicalize(path).unwrap()
    }

    #[test]
    fn restrict_self_flags_follow_opt_in_and_abi() {
        assert_eq!(restrict_self_flags(false, 12), 0);
        assert_eq!(restrict_self_flags(true, 6), 0);
        assert_eq!(restrict_self_flags(true, 7), 1 << 1);
        assert_eq!(restrict_self_flags(true, 12), 1 << 1);
    }

    #[test]
    fn namespace_permission_is_abi_gated() {
        assert_eq!(size_of::<LandlockRulesetAttr>(), 7 * size_of::<u64>());
        assert_eq!(handled_permissions(UserNamespacePolicy::Deny, 11), 0);
        assert_eq!(
            handled_permissions(UserNamespacePolicy::Deny, 12),
            LANDLOCK_PERMISSION_NAMESPACE_USE
        );
        assert_eq!(handled_permissions(UserNamespacePolicy::Allow, 12), 0);
    }

    fn c(path: &Path) -> CString {
        mount_cstring(&canon(path)).unwrap()
    }

    #[test]
    fn allow_parent_deny_child_grants_parent_and_hides_child() {
        let temp = tempfile::tempdir().unwrap();
        let public = temp.path().join("public.txt");
        let secret = temp.path().join("secret.txt");
        std::fs::write(&public, b"public").unwrap();
        std::fs::write(&secret, b"secret").unwrap();

        let compiled = compile(&[
            FsAccess::ReadAllow(temp.path().into()),
            FsAccess::ReadDeny(secret.clone()),
        ])
        .unwrap();

        // The parent is granted wholesale — future siblings are covered.
        assert_eq!(compiled.read_paths, BTreeSet::from([canon(temp.path())]));
        assert_eq!(
            compiled.mount_plan.ops,
            vec![ns::MaskOp::HideFile {
                target: compiled.target(&secret),
            }]
        );
        assert!(compiled.mount_plan.clone_sources.is_empty());
        assert!(compiled.mount_plan.seal_readonly.is_empty());
    }

    #[test]
    fn allow_parent_deny_child_allow_grandchild_attaches_grandchild() {
        let temp = tempfile::tempdir().unwrap();
        let child = temp.path().join("child");
        let grandchild = child.join("grandchild.txt");
        let other = child.join("other.txt");
        std::fs::create_dir(&child).unwrap();
        std::fs::write(&grandchild, b"grandchild").unwrap();
        std::fs::write(&other, b"other").unwrap();

        let compiled = compile(&[
            FsAccess::ReadAllow(temp.path().into()),
            FsAccess::ReadDeny(child.clone()),
            FsAccess::ReadAllow(grandchild.clone()),
        ])
        .unwrap();

        assert_eq!(
            compiled.read_paths,
            BTreeSet::from([canon(temp.path()), canon(&grandchild)])
        );
        assert_eq!(
            compiled.mount_plan.clone_sources,
            vec![compiled.target(&grandchild)]
        );
        assert_eq!(
            compiled.mount_plan.ops,
            vec![
                ns::MaskOp::HideDir {
                    target: compiled.target(&child),
                    mode: CString::from(c"0111"),
                    seal_later: true,
                },
                // Skeletons and attachments land inside the tmpfs mounted
                // above, which has no compile-time inode to pin.
                ns::MaskOp::SkeletonFile {
                    path: c(&grandchild)
                },
                ns::MaskOp::Attach {
                    slot: 0,
                    path: c(&grandchild)
                },
            ]
        );
        assert_eq!(compiled.mount_plan.seal_readonly, vec![c(&child)]);
    }

    #[test]
    fn write_deny_under_write_allow_restricts_readonly() {
        let temp = tempfile::tempdir().unwrap();
        let locked = temp.path().join("locked");
        std::fs::create_dir(&locked).unwrap();

        let compiled = compile(&[
            FsAccess::ReadAllow(temp.path().into()),
            FsAccess::WriteAllow(temp.path().into()),
            FsAccess::WriteDeny(locked.clone()),
        ])
        .unwrap();

        assert_eq!(
            compiled.mount_plan.ops,
            vec![ns::MaskOp::Restrict {
                target: compiled.target(&locked),
                attr_set: ns::MOUNT_ATTR_RDONLY,
                recursive: true,
            }]
        );
    }

    #[test]
    fn write_and_execute_deny_combine_into_one_restrict() {
        let temp = tempfile::tempdir().unwrap();
        let locked = temp.path().join("locked");
        std::fs::create_dir(&locked).unwrap();

        let compiled = compile(&[
            FsAccess::WriteAllow(temp.path().into()),
            FsAccess::ExecuteAllow(temp.path().into()),
            FsAccess::WriteDeny(locked.clone()),
            FsAccess::ExecuteDeny(locked.clone()),
        ])
        .unwrap();

        assert_eq!(
            compiled.mount_plan.ops,
            vec![ns::MaskOp::Restrict {
                target: compiled.target(&locked),
                attr_set: ns::MOUNT_ATTR_RDONLY | ns::MOUNT_ATTR_NOEXEC,
                recursive: true,
            }]
        );
    }

    /// The operation that holds `path` in place: a bind over itself that
    /// strips nothing.
    fn held(compiled: &CompiledRules, path: &Path) -> ns::MaskOp {
        ns::MaskOp::Restrict {
            target: compiled.target(path),
            attr_set: 0,
            recursive: true,
        }
    }

    #[test]
    fn a_movable_directory_above_a_deny_is_held_in_place() {
        let temp = tempfile::tempdir().unwrap();
        let vault = temp.path().join("vault");
        let locked = vault.join("locked");
        std::fs::create_dir_all(&locked).unwrap();

        // `vault` is inside the write grant, so the sandbox could rename it and
        // stage a decoy that a later run of this policy would mask instead.
        let compiled = compile(&[
            FsAccess::ReadAllow(temp.path().into()),
            FsAccess::WriteAllow(temp.path().into()),
            FsAccess::WriteDeny(locked.clone()),
        ])
        .unwrap();

        assert_eq!(
            compiled.mount_plan.ops,
            vec![
                held(&compiled, &vault),
                ns::MaskOp::Restrict {
                    target: compiled.target(&locked),
                    attr_set: ns::MOUNT_ATTR_RDONLY,
                    recursive: true,
                }
            ]
        );
    }

    #[test]
    fn deny_beneath_a_denied_directory_is_supported() {
        let temp = tempfile::tempdir().unwrap();
        let vault = temp.path().join("vault");
        let locked = vault.join("locked");
        std::fs::create_dir_all(&locked).unwrap();

        // Denying write on `vault` too makes it a mount point, which cannot be
        // renamed (EBUSY) — so nothing on the way to `locked` can move.
        let compiled = compile(&[
            FsAccess::ReadAllow(temp.path().into()),
            FsAccess::WriteAllow(temp.path().into()),
            FsAccess::WriteDeny(vault.clone()),
            FsAccess::WriteDeny(locked),
        ])
        .unwrap();

        // Only `vault` needs a mask: the recursive read-only bind already
        // covers everything beneath it.
        assert_eq!(
            compiled.mount_plan.ops,
            vec![ns::MaskOp::Restrict {
                target: compiled.target(&vault),
                attr_set: ns::MOUNT_ATTR_RDONLY,
                recursive: true,
            }]
        );
    }

    #[test]
    fn deny_directly_beneath_its_write_grant_is_supported() {
        let temp = tempfile::tempdir().unwrap();
        let locked = temp.path().join("locked");
        std::fs::create_dir(&locked).unwrap();

        // The shape real policies use (`WriteAllow(project)` +
        // `WriteDeny(project/.git)`): moving the grant root needs rights on
        // its parent, which this policy never grants.
        let compiled = compile(&[
            FsAccess::ReadAllow(temp.path().into()),
            FsAccess::WriteAllow(temp.path().into()),
            FsAccess::WriteDeny(locked.clone()),
        ])
        .unwrap();

        assert_eq!(
            compiled.mount_plan.ops,
            vec![ns::MaskOp::Restrict {
                target: compiled.target(&locked),
                attr_set: ns::MOUNT_ATTR_RDONLY,
                recursive: true,
            }]
        );
    }

    #[test]
    fn an_allow_root_inside_a_write_grant_is_held_in_place() {
        let temp = tempfile::tempdir().unwrap();
        let work = temp.path().join("work");
        let sub = work.join("sub");
        std::fs::create_dir_all(&sub).unwrap();

        // The sandbox could rename `sub`, so a later run's Landlock grant would
        // be issued over whatever the name points at by then.
        let compiled =
            compile(&[FsAccess::ReadAllow(sub.clone()), FsAccess::WriteAllow(work)]).unwrap();

        assert_eq!(compiled.mount_plan.ops, vec![held(&compiled, &sub)]);
    }

    #[test]
    fn an_allow_its_parent_already_carries_is_no_root_and_needs_no_mount() {
        let temp = tempfile::tempdir().unwrap();
        let bin = temp.path().join("node_modules/.bin");
        std::fs::create_dir_all(&bin).unwrap();

        let compiled = compile(&[
            FsAccess::ReadAllow(bin),
            FsAccess::ReadAllow(temp.path().into()),
            FsAccess::WriteAllow(temp.path().into()),
        ])
        .unwrap();

        assert_eq!(compiled.read_paths, BTreeSet::from([canon(temp.path())]));
        assert!(compiled.mount_plan.is_empty());
    }

    #[test]
    fn a_policy_that_grants_no_write_holds_nothing() {
        let temp = tempfile::tempdir().unwrap();
        let work = temp.path().join("work");
        let sub = work.join("sub");
        std::fs::create_dir_all(&sub).unwrap();

        // Without a write grant the sandbox cannot rename anything.
        let compiled = compile(&[FsAccess::ReadAllow(work), FsAccess::ExecuteAllow(sub)]).unwrap();

        assert!(compiled.mount_plan.is_empty());
    }

    #[test]
    fn every_rule_path_is_pinned_once() {
        let temp = tempfile::tempdir().unwrap();
        let locked = temp.path().join("locked");
        std::fs::create_dir(&locked).unwrap();

        let compiled = compile(&[
            FsAccess::ReadAllow(temp.path().into()),
            FsAccess::WriteAllow(temp.path().into()),
            FsAccess::WriteDeny(locked.clone()),
        ])
        .unwrap();

        // Two distinct paths across three rules: pins are per path, not per
        // rule.
        let paths: Vec<&Path> = compiled.pins.iter().map(|pin| pin.path.as_path()).collect();
        assert_eq!(paths, vec![canon(temp.path()), canon(&locked)]);
        assert_eq!(compiled.pin_count(), 2);

        // Each pin records the identity the child must re-observe, and the
        // descriptor stays open so that inode cannot be recycled.
        let identity = compiled.target(&locked);
        let meta = std::fs::metadata(&locked).unwrap();
        use std::os::unix::fs::MetadataExt;
        assert_eq!((identity.dev, identity.ino), (meta.dev(), meta.ino()));
    }

    #[test]
    fn read_deny_with_covered_write_allow_is_unsupported() {
        let temp = tempfile::tempdir().unwrap();
        let secret = temp.path().join("secret");
        std::fs::create_dir(&secret).unwrap();

        let result = compile(&[
            FsAccess::ReadAllow(temp.path().into()),
            FsAccess::WriteAllow(temp.path().into()),
            FsAccess::ReadDeny(secret),
        ]);

        assert!(matches!(result, Err(Error::Unsupported(_))));
    }

    #[test]
    fn write_reallow_beneath_read_denied_parent_is_unsupported() {
        let temp = tempfile::tempdir().unwrap();
        let secret = temp.path().join("secret");
        let inner = secret.join("inner");
        std::fs::create_dir_all(&inner).unwrap();

        let result = compile(&[
            FsAccess::ReadAllow(temp.path().into()),
            FsAccess::ReadDeny(secret),
            FsAccess::WriteAllow(inner),
        ]);

        assert!(matches!(result, Err(Error::Unsupported(_))));
    }

    #[test]
    fn deny_parent_allow_child_grants_child_without_masks() {
        let temp = tempfile::tempdir().unwrap();
        let child = temp.path().join("child");
        let sibling = temp.path().join("sibling");
        std::fs::create_dir(&child).unwrap();
        std::fs::create_dir(&sibling).unwrap();

        let compiled = compile(&[
            FsAccess::ReadDeny(temp.path().into()),
            FsAccess::ReadAllow(child.clone()),
        ])
        .unwrap();

        // The deny has no covering grant: default-deny already enforces it.
        assert_eq!(compiled.read_paths, BTreeSet::from([canon(&child)]));
        assert!(compiled.mount_plan.is_empty());
    }

    #[test]
    fn uncovered_deny_needs_no_mask() {
        let temp = tempfile::tempdir().unwrap();
        let unrelated = tempfile::tempdir().unwrap();

        let compiled = compile(&[
            FsAccess::ReadAllow(temp.path().into()),
            FsAccess::ReadDeny(unrelated.path().into()),
        ])
        .unwrap();

        assert!(compiled.mount_plan.is_empty());
    }

    #[test]
    fn allow_deny_allow_same_path_final_effect_is_allow() {
        let temp = tempfile::tempdir().unwrap();
        let compiled = compile(&[
            FsAccess::ReadAllow(temp.path().into()),
            FsAccess::ReadDeny(temp.path().into()),
            FsAccess::ReadAllow(temp.path().into()),
        ])
        .unwrap();

        assert_eq!(compiled.read_paths, BTreeSet::from([canon(temp.path())]));
        assert!(compiled.mount_plan.is_empty());
    }

    #[test]
    fn allow_deny_same_path_final_effect_is_deny() {
        let temp = tempfile::tempdir().unwrap();
        let compiled = compile(&[
            FsAccess::ReadAllow(temp.path().into()),
            FsAccess::ReadDeny(temp.path().into()),
        ])
        .unwrap();

        assert!(compiled.read_paths.is_empty());
        assert!(compiled.mount_plan.is_empty());
    }

    #[test]
    fn missing_rule_path_fails_closed_during_normalization() {
        let temp = tempfile::tempdir().unwrap();
        let missing = temp.path().join("future-secret");

        let result = compile(&[
            FsAccess::ReadAllow(temp.path().into()),
            FsAccess::ReadDeny(missing),
        ]);

        assert!(matches!(
            result,
            Err(Error::Confinement {
                stage: "landlock",
                ..
            })
        ));
    }

    #[test]
    fn write_access_uses_write_only_rights() {
        let write = access_for_right(FsRight::Write, ABI::V2);

        assert_eq!(write, AccessFs::from_write(ABI::V2));
        // Cross-directory rename/link (issue #24) rides on the v2 Refer right.
        assert!(write.contains(AccessFs::Refer));
        assert!(!write.intersects(read_access()));
        assert!(!write.intersects(execute_access()));
    }
}
