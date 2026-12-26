//! The ACEs of a filesystem policy, and keeping the host in line with them.
//!
//! An allow rule needs an inheritable allow ACE on its root, and a deny rule an
//! inheritable deny ACE. Each ACE names a SID made from the root's path and the
//! rights the ACE is about, and a child's token carries the SIDs of its own
//! policy's ACEs. An ACE therefore means nothing to a sandbox without that rule,
//! and sandboxes that have a rule in common share its ACE.
//!
//! ACEs stay on the host when a sandbox is dropped. Writing one rewrites the
//! DACL of everything beneath its root, which takes seconds for a large tree;
//! the next sandbox with the rule finds the work done.

#![cfg(windows)]

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs::DirEntry;
use std::io;
use std::num::NonZero;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::thread;

use guardrail_core::{FsAccess, FsRight, explain};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_APPEND_DATA, FILE_ATTRIBUTE_REPARSE_POINT, FILE_EXECUTE, FILE_GENERIC_EXECUTE,
    FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_READ_EA,
    FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FILE_WRITE_EA, READ_CONTROL,
};

use crate::dacl::{self, Ace, Dacl, Reach};
use crate::host;
use crate::sid::Sid;

/// A policy whose ACEs are on the host.
#[derive(Debug, Default)]
pub(crate) struct Applied {
    /// The policy's rules in their order, with canonical paths.
    pub(crate) fs: Vec<FsAccess>,
    /// Capabilities that make the allow ACEs hold for a token.
    pub(crate) capabilities: Vec<Sid>,
    /// Restricting SIDs that make the deny ACEs hold for a token, and with them
    /// the exceptions beneath. Empty without a deny rule.
    pub(crate) restricting: Vec<Sid>,
    /// Allowed paths, as the policy has them, that stay closed because their
    /// DACL could not be written.
    pub(crate) ungranted: Vec<(PathBuf, io::Error)>,
}

/// Bring the host in line with the policy `fs`.
pub(crate) fn apply(fs: &[FsAccess]) -> io::Result<Applied> {
    // Of sandboxes built at once that share a rule, only the first is to write
    // its ACE.
    static APPLYING: Mutex<()> = Mutex::new(());
    let _one_at_a_time = APPLYING.lock().unwrap_or_else(PoisonError::into_inner);

    let mut applied = Applied {
        fs: canonical_policy(fs)?,
        ..Applied::default()
    };
    let rules = effective_rules(&applied.fs);
    for (root, rights) in rights_by_root(&rules) {
        match rights.apply(root) {
            Ok(aces) => {
                let restricting = aces.reallow.into_iter().chain(aces.deny);
                applied.capabilities.extend(aces.allow.map(|ace| ace.sid));
                applied.restricting.extend(restricting.map(|ace| ace.sid));
            }
            // Without its allow ACE a path stays closed. Without its deny ACE
            // it might stay open.
            Err(err) if rights.deny == 0 => {
                let rule = applied
                    .fs
                    .iter()
                    .position(|rule| split_rule(rule).0 == root);
                let declared = rule.map_or(root, |index| split_rule(&fs[index]).0);
                applied.ungranted.push((declared.to_owned(), err));
            }
            Err(err) => return Err(at(root, err)),
        }
    }

    // Tools stat or traverse every ancestor of their working directory
    // (git repo discovery, cmd's dir/del), and directories outside the
    // granted trees carry no ACE for the child. Stamp sticky non-inheritable
    // traverse grants on each allow root's ancestors, best-effort: the
    // user-owned chain succeeds; system roots (drive roots, C:\Users)
    // need the elevated `guardrail-host-setup` run and are skipped here.
    // The grants target a Windows-defined group SID, are idempotent, and
    // are deliberately never removed.
    let ancestors: BTreeSet<&Path> = rules
        .iter()
        .filter(|rule| rule.effect == RuleEffect::Allow)
        .flat_map(|rule| rule.path.ancestors().skip(1))
        .collect();
    for ancestor in ancestors {
        let _ = host::grant_traverse(ancestor);
    }

    Ok(applied)
}

/// The rights a policy allows and denies at one of its roots.
///
/// Allowing is up to the AppContainer's access check, which ignores deny ACEs.
/// Denying is up to the check of a token's restricting SIDs, which also has to
/// pass. An allow beneath a denied ancestor gives the denied rights back to a
/// restricting SID of its own: explicit ACEs precede inherited ACEs in canonical
/// DACL order, so that this grant is consumed before the ancestor's inherited
/// deny can veto.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Rights {
    allow: u32,
    reallow: u32,
    deny: u32,
}

/// The ACEs that give one root its [`Rights`].
#[derive(Debug, Default, PartialEq, Eq)]
struct Aces {
    allow: Option<Ace>,
    reallow: Option<Ace>,
    deny: Option<Ace>,
}

impl Rights {
    /// Bring `root` and everything beneath it in line. Returns the ACEs that do
    /// it.
    fn apply(self, root: &Path) -> io::Result<Aces> {
        let aces = self.aces(root)?;
        let wanted: Vec<Ace> = [&aces.allow, &aces.reallow, &aces.deny]
            .into_iter()
            .flatten()
            .cloned()
            .collect();
        if wanted.is_empty() {
            return Ok(aces);
        }

        let denied = self.deny != 0;
        if !holds(root, &wanted)? {
            if denied {
                tend(root, &[], denied)?;
            }
            // Writing a tree can be interrupted. Until the mark is gone, what
            // the root has says nothing about its descendants.
            let mark = [unfinished()?];
            dacl::revise(root, Reach::Object, &[], &mark)?;
            dacl::revise(root, Reach::Subtree, &[], &wanted)?;
            dacl::revise(root, Reach::Object, &mark, &[])?;
        } else if denied || self.allow & FILE_WRITE_DATA != 0 {
            tend(root, &wanted, denied)?;
        }
        Ok(aces)
    }

    fn aces(self, root: &Path) -> io::Result<Aces> {
        let name = |effect: &str, mask: u32| {
            let mut name = OsString::from(format!("guardrail {effect} {mask:#x} "));
            name.push(root);
            name
        };
        let Self {
            allow,
            reallow,
            deny,
        } = self;
        let mut aces = Aces::default();
        if allow != 0 && !open_to_every_lpac(root, allow)? {
            aces.allow = Some(Ace::allow(Sid::capability(&name("allow", allow))?, allow));
        }
        if reallow != 0 {
            let sid = Sid::private(&name("reallow", reallow))?;
            aces.reallow = Some(Ace::allow(sid, reallow));
        }
        if deny != 0 {
            aces.deny = Some(Ace::deny(Sid::private(&name("deny", deny))?, deny));
        }
        Ok(aces)
    }
}

/// Whether Windows itself opens `root` to every LPAC, as it does with
/// `C:\Program Files`. Such directories are often not the user's to change.
fn open_to_every_lpac(root: &Path, mask: u32) -> io::Result<bool> {
    let every_lpac = Sid::parse(host::ALL_RESTRICTED_APPLICATION_PACKAGES)?;
    Dacl::read(root)?.allows(&every_lpac, mask, root.is_dir())
}

/// Whether `root` has `aces`, and everything beneath it was given them.
fn holds(root: &Path, aces: &[Ace]) -> io::Result<bool> {
    let present = Dacl::read(root)?.explicit()?;
    Ok(aces.iter().all(|ace| present.contains(ace)) && !present.contains(&unfinished()?))
}

/// The ACE of a root whose descendants are being written. It allows nothing:
/// no token has its SID.
fn unfinished() -> io::Result<Ace> {
    let sid = Sid::private("guardrail unfinished".as_ref())?;
    Ok(Ace::allow(sid, READ_CONTROL))
}

/// Have whatever beneath `root` lacks one of `aces` inherit anew: a file that was
/// moved into the tree, or hard-linked, still has the DACL of where it was.
///
/// Something that cannot inherit stays closed in an allowed tree, and is passed
/// by. In a denied tree it would stay open, and is an error.
fn tend(root: &Path, aces: &[Ace], denied: bool) -> io::Result<()> {
    let heed = |err: io::Error| match err.kind() {
        io::ErrorKind::NotFound => Ok(()),
        _ if denied => Err(err),
        _ => Ok(()),
    };
    let list = |dir: &Path, deeper: &mut Vec<PathBuf>| {
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            match lacks_nothing(&entry, aces) {
                Ok(true) if entry.file_type()?.is_dir() => deeper.push(entry.path()),
                Ok(_) => {}
                Err(err) => heed(err)?,
            }
        }
        Ok(())
    };
    let list_each = &|dirs: &[PathBuf]| {
        let mut deeper = Vec::new();
        for dir in dirs {
            list(dir, &mut deeper).or_else(heed)?;
        }
        io::Result::Ok(deeper)
    };

    let threads = thread::available_parallelism().map_or(1, NonZero::get);
    let mut level = Vec::from_iter(root.is_dir().then(|| root.to_owned()));
    while !level.is_empty() {
        let share = level.len().div_ceil(threads);
        let deeper: io::Result<Vec<_>> = thread::scope(|scope| {
            let workers: Vec<_> = level
                .chunks(share)
                .map(|dirs| scope.spawn(move || list_each(dirs)))
                .collect();
            workers
                .into_iter()
                .map(|worker| worker.join().unwrap())
                .collect()
        });
        level = deeper?.concat();
    }
    Ok(())
}

/// Whether `entry` had all of `aces`. If not, it and everything beneath it now
/// do. An error if it cannot inherit them.
fn lacks_nothing(entry: &DirEntry, aces: &[Ace]) -> io::Result<bool> {
    let path = entry.path();
    let refuse = |what: &str| {
        let message = format!(
            "Windows filesystem deny tree contains a {what}: {}",
            path.display()
        );
        Err(io::Error::new(io::ErrorKind::InvalidInput, message))
    };
    if entry.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return refuse("reparse point");
    }
    let dacl = Dacl::read(&path)?;
    if dacl.is_null() {
        return refuse("null DACL");
    }
    if dacl.is_protected(&path)? {
        return refuse("protected DACL");
    }
    for ace in aces {
        if !dacl.names(&ace.sid)? {
            dacl::revise(&path, Reach::Subtree, &[], &[])?;
            return Ok(false);
        }
    }
    Ok(true)
}

/// Canonicalize every declared rule while preserving declaration order and
/// rule indices for policy explanation.
fn canonical_policy(fs: &[FsAccess]) -> io::Result<Vec<FsAccess>> {
    fs.iter()
        .map(|rule| {
            let (path, _, effect) = split_rule(rule);
            if effect == RuleEffect::Deny {
                validate_no_reparse_components(path).map_err(|err| at(path, err))?;
            }
            let canonical = std::fs::canonicalize(path).map_err(|err| at(path, err))?;
            Ok(with_rule_path(rule, canonical))
        })
        .collect()
}

/// `err`, which came of something done to `path`, saying so.
fn at(path: &Path, err: io::Error) -> io::Error {
    io::Error::new(err.kind(), format!("{}: {err}", path.display()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuleEffect {
    Allow,
    Deny,
}

/// A rule that decides a right at its own path.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Rule {
    path: PathBuf,
    right: FsRight,
    effect: RuleEffect,
}

/// The rules of a canonical policy that no later rule overrides.
fn effective_rules(fs: &[FsAccess]) -> Vec<Rule> {
    let mut rules = Vec::new();
    for rule in fs {
        let (path, right, effect) = split_rule(rule);
        let rule = Rule {
            path: path.to_path_buf(),
            right,
            effect,
        };
        if explain(fs, path, right).allowed == (effect == RuleEffect::Allow)
            && !rules.contains(&rule)
        {
            rules.push(rule);
        }
    }
    rules
}

fn rights_by_root(rules: &[Rule]) -> BTreeMap<&Path, Rights> {
    let mut roots: BTreeMap<&Path, Rights> = BTreeMap::new();
    for rule in rules {
        let rights = roots.entry(&rule.path).or_default();
        match rule.effect {
            RuleEffect::Allow => {
                rights.allow |= allow_mask(rule.right);
                if shadowed_by_deny(rules, rule) {
                    rights.reallow |= deny_mask(rule.right);
                }
            }
            RuleEffect::Deny => rights.deny |= deny_mask(rule.right),
        }
    }
    roots
}

/// Whether an inherited guardrail deny for the same right reaches this allow
/// root from a strict ancestor. Such an allow needs an explicit re-allow grant
/// so the inherited deny never fires for the granted bits.
fn shadowed_by_deny(rules: &[Rule], allow: &Rule) -> bool {
    rules.iter().any(|rule| {
        rule.effect == RuleEffect::Deny
            && rule.right == allow.right
            && allow.path != rule.path
            && allow.path.starts_with(&rule.path)
    })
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

fn validate_no_reparse_components(path: &Path) -> io::Result<()> {
    for ancestor in std::path::absolute(path)?.ancestors() {
        let metadata = std::fs::symlink_metadata(ancestor)?;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "Windows filesystem deny path crosses a reparse point: {}",
                    ancestor.display()
                ),
            ));
        }
    }
    Ok(())
}

fn split_rule(rule: &FsAccess) -> (&Path, FsRight, RuleEffect) {
    match rule {
        FsAccess::ReadAllow(path) => (path, FsRight::Read, RuleEffect::Allow),
        FsAccess::ReadDeny(path) => (path, FsRight::Read, RuleEffect::Deny),
        FsAccess::WriteAllow(path) => (path, FsRight::Write, RuleEffect::Allow),
        FsAccess::WriteDeny(path) => (path, FsRight::Write, RuleEffect::Deny),
        FsAccess::ExecuteAllow(path) => (path, FsRight::Execute, RuleEffect::Allow),
        FsAccess::ExecuteDeny(path) => (path, FsRight::Execute, RuleEffect::Deny),
    }
}

fn allow_mask(right: FsRight) -> u32 {
    match right {
        FsRight::Read => FILE_GENERIC_READ,
        // DELETE makes write grants cover deletion and renaming.
        // FILE_DELETE_CHILD is never granted: it would let the child remove
        // write-denied entries through their parent directory.
        // FILE_READ_ATTRIBUTES rides along because kernel32 file opens
        // (CreateFileW, MoveFileExW) implicitly request it, so a write grant
        // without it cannot open existing files at all. It exposes metadata
        // only, exactly as FILE_GENERIC_EXECUTE already does.
        FsRight::Write => FILE_GENERIC_WRITE | DELETE | FILE_READ_ATTRIBUTES,
        FsRight::Execute => FILE_GENERIC_EXECUTE,
    }
}

fn deny_mask(right: FsRight) -> u32 {
    match right {
        FsRight::Read => FILE_READ_DATA | FILE_READ_EA | FILE_READ_ATTRIBUTES,
        FsRight::Write => {
            FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES | DELETE
        }
        FsRight::Execute => FILE_EXECUTE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dacl::tests::{drop_inherited, inherits, temp_dir};
    use windows_sys::Win32::Storage::FileSystem::{SYNCHRONIZE, WRITE_DAC};

    #[test]
    fn rights_are_independent() {
        assert_eq!(allow_mask(FsRight::Read), FILE_GENERIC_READ);
        assert_eq!(
            file_specific_rights(allow_mask(FsRight::Read)),
            FILE_READ_DATA | FILE_READ_EA | FILE_READ_ATTRIBUTES
        );
        assert_eq!(
            allow_mask(FsRight::Write),
            FILE_GENERIC_WRITE | DELETE | FILE_READ_ATTRIBUTES
        );
        assert_eq!(
            file_specific_rights(allow_mask(FsRight::Write)),
            FILE_WRITE_DATA
                | FILE_APPEND_DATA
                | FILE_WRITE_EA
                | FILE_WRITE_ATTRIBUTES
                | DELETE
                | FILE_READ_ATTRIBUTES
        );
        assert_eq!(
            deny_mask(FsRight::Write),
            FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES | DELETE
        );
        assert_eq!(allow_mask(FsRight::Execute), FILE_GENERIC_EXECUTE);
        assert_eq!(
            file_specific_rights(allow_mask(FsRight::Execute)),
            FILE_EXECUTE | FILE_READ_ATTRIBUTES
        );
    }

    #[test]
    fn a_root_has_the_rights_of_all_its_rules() {
        let rules = [
            rule("root", FsRight::Read, RuleEffect::Allow),
            rule("root", FsRight::Write, RuleEffect::Allow),
            rule("root/secret", FsRight::Read, RuleEffect::Deny),
            rule("root/secret", FsRight::Write, RuleEffect::Deny),
            rule("root/secret/shown", FsRight::Read, RuleEffect::Allow),
        ];

        assert_eq!(
            rights_by_root(&rules),
            BTreeMap::from([
                (
                    Path::new("root"),
                    Rights {
                        allow: allow_mask(FsRight::Read) | allow_mask(FsRight::Write),
                        ..Rights::default()
                    },
                ),
                (
                    Path::new("root/secret"),
                    Rights {
                        deny: deny_mask(FsRight::Read) | deny_mask(FsRight::Write),
                        ..Rights::default()
                    },
                ),
                (
                    Path::new("root/secret/shown"),
                    Rights {
                        allow: allow_mask(FsRight::Read),
                        reallow: deny_mask(FsRight::Read),
                        ..Rights::default()
                    },
                ),
            ])
        );
    }

    #[test]
    fn policies_share_the_ace_of_a_rule_they_have_in_common() {
        let [shared, other] = ["shared", "other"].map(temp_dir);
        let first = apply(&[FsAccess::ReadAllow(shared.clone())]).unwrap();
        let aces = Dacl::read(&shared).unwrap().explicit().unwrap();

        let second = apply(&[
            FsAccess::ReadAllow(other.clone()),
            FsAccess::ReadAllow(shared.clone()),
        ])
        .unwrap();
        assert!(second.capabilities.contains(&first.capabilities[0]));
        assert_eq!(second.capabilities.len(), 2);
        assert_eq!(Dacl::read(&shared).unwrap().explicit().unwrap(), aces);

        let writing = apply(&[FsAccess::WriteAllow(shared.clone())]).unwrap();
        assert_ne!(writing.capabilities, first.capabilities);

        for dir in [shared, other] {
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn only_a_deny_rule_restricts_the_token() {
        let root = temp_dir("restricts");
        let secret = root.join("secret");
        std::fs::write(&secret, "").unwrap();

        let allow = FsAccess::ReadAllow(root.clone());
        assert!(
            apply(std::slice::from_ref(&allow))
                .unwrap()
                .restricting
                .is_empty()
        );
        let denying = apply(&[allow, FsAccess::ReadDeny(secret)]).unwrap();
        assert_eq!(denying.restricting.len(), 1);

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn a_tree_that_is_only_read_is_written_once() {
        let root = temp_dir("once");
        let child = root.join("child");
        std::fs::write(&child, "").unwrap();
        let policy = [FsAccess::ReadAllow(root.clone())];
        apply(&policy).unwrap();
        assert!(inherits(&child));

        drop_inherited(&child);
        apply(&policy).unwrap();

        assert!(!inherits(&child));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn a_tree_whose_writing_was_interrupted_is_written_again() {
        let root = temp_dir("interrupted");
        let child = root.join("child");
        std::fs::write(&child, "").unwrap();
        let policy = [FsAccess::ReadAllow(root.clone())];
        apply(&policy).unwrap();
        let aces = Dacl::read(&root).unwrap().explicit().unwrap();

        drop_inherited(&child);
        dacl::revise(&root, Reach::Object, &[], &[unfinished().unwrap()]).unwrap();
        apply(&policy).unwrap();

        assert!(inherits(&child));
        assert_eq!(Dacl::read(&root).unwrap().explicit().unwrap(), aces);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn what_is_moved_into_a_tree_comes_under_its_rule() {
        let rules: [fn(PathBuf) -> FsAccess; 2] = [FsAccess::ReadDeny, FsAccess::WriteAllow];
        for (rule, auto_inherited) in rules
            .into_iter()
            .flat_map(|rule| [(rule, true), (rule, false)])
        {
            let [root, outside] = ["moved", "outside"].map(temp_dir);
            std::fs::create_dir_all(root.join("deep/er")).unwrap();
            std::fs::create_dir(outside.join("dir")).unwrap();
            std::fs::write(outside.join("dir/file"), "").unwrap();
            if auto_inherited {
                dacl::revise(&outside, Reach::Subtree, &[], &[]).unwrap();
            }
            let policy = [rule(root.clone())];
            let applied = apply(&policy).unwrap();
            let sid = applied.capabilities.iter().chain(&applied.restricting);
            let [sid] = Vec::from_iter(sid)[..] else {
                panic!("one rule has one SID");
            };

            let moved = root.join("deep/er/dir");
            std::fs::rename(outside.join("dir"), &moved).unwrap();
            let covered = |path: &Path| Dacl::read(path).unwrap().names(sid).unwrap();
            assert!(!covered(&moved.join("file")));
            apply(&policy).unwrap();

            assert!(covered(&moved));
            assert!(covered(&moved.join("file")));
            for dir in [root, outside] {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
    }

    #[test]
    fn a_path_that_windows_opens_to_every_lpac_needs_no_ace() {
        let system = system_file();
        let applied = apply(&[
            FsAccess::ReadAllow(system.clone()),
            FsAccess::ExecuteAllow(system),
        ])
        .unwrap();

        assert!(applied.capabilities.is_empty());
        assert!(applied.ungranted.is_empty());
    }

    #[test]
    fn a_path_that_is_not_the_users_to_change_stays_closed_but_must_not_stay_open() {
        let root = temp_dir("ungranted");
        let system = system_file();
        let applied = apply(&[
            FsAccess::WriteAllow(system.clone()),
            FsAccess::ReadAllow(root.clone()),
        ])
        .unwrap();
        assert_eq!(applied.capabilities.len(), 1);
        let [(path, err)] = &applied.ungranted[..] else {
            panic!("one path is not granted");
        };
        assert_eq!(*path, system);
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        let err = apply(&[FsAccess::WriteDeny(system)]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("cmd.exe"));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn compiler_keeps_parent_allow_and_child_deny() {
        let root = temp_dir("allow-deny");
        let child = root.join("child");
        std::fs::create_dir(&child).unwrap();
        let root_canonical = std::fs::canonicalize(&root).unwrap();
        let child_canonical = std::fs::canonicalize(&child).unwrap();

        let entries = compile(&[FsAccess::ReadAllow(root.clone()), FsAccess::ReadDeny(child)]);

        assert_eq!(
            entries,
            vec![
                Rule {
                    path: root_canonical,
                    right: FsRight::Read,
                    effect: RuleEffect::Allow,
                },
                Rule {
                    path: child_canonical,
                    right: FsRight::Read,
                    effect: RuleEffect::Deny,
                },
            ]
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn compiler_keeps_nested_reallow_and_marks_the_shadow() {
        let root = temp_dir("nested-reallow");
        let child = root.join("child");
        std::fs::create_dir(&child).unwrap();
        let root_canonical = std::fs::canonicalize(&root).unwrap();
        let child_canonical = std::fs::canonicalize(&child).unwrap();

        let entries = compile(&[FsAccess::ReadDeny(root.clone()), FsAccess::ReadAllow(child)]);

        assert_eq!(
            entries,
            vec![
                Rule {
                    path: root_canonical,
                    right: FsRight::Read,
                    effect: RuleEffect::Deny,
                },
                Rule {
                    path: child_canonical,
                    right: FsRight::Read,
                    effect: RuleEffect::Allow,
                },
            ]
        );
        assert!(shadowed_by_deny(&entries, &entries[1]));
        assert!(!shadowed_by_deny(&entries, &entries[0]));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn compiler_obeys_later_same_path_rule() {
        let root = temp_dir("same-path");
        let canonical = std::fs::canonicalize(&root).unwrap();

        let entries = compile(&[
            FsAccess::ReadAllow(root.clone()),
            FsAccess::ReadDeny(root.clone()),
            FsAccess::ReadAllow(root.clone()),
        ]);

        assert_eq!(
            entries,
            vec![Rule {
                path: canonical,
                right: FsRight::Read,
                effect: RuleEffect::Allow,
            }]
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn compiler_drops_child_deny_overridden_by_later_parent_allow() {
        let root = temp_dir("overridden-child");
        let child = root.join("child");
        std::fs::create_dir(&child).unwrap();
        let canonical = std::fs::canonicalize(&root).unwrap();

        let entries = compile(&[
            FsAccess::ReadAllow(root.clone()),
            FsAccess::ReadDeny(child),
            FsAccess::ReadAllow(root.clone()),
        ]);

        assert_eq!(
            entries,
            vec![Rule {
                path: canonical,
                right: FsRight::Read,
                effect: RuleEffect::Allow,
            }]
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn a_deny_rule_takes_a_canonical_path() {
        let root = std::fs::canonicalize(temp_dir("canonical")).unwrap();

        let entries = compile(&[FsAccess::ReadDeny(root.clone())]);

        assert_eq!(entries[0].path, root);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn nested_rules_for_independent_rights_are_supported() {
        let root = temp_dir("independent-rights");
        let child = root.join("child");
        std::fs::create_dir(&child).unwrap();

        let entries = compile(&[
            FsAccess::ReadDeny(root.clone()),
            FsAccess::WriteAllow(child),
        ]);

        assert_eq!(entries.len(), 2);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn a_descendant_that_is_not_the_users_to_change_alone_stays_closed() {
        for rule in [FsAccess::ReadAllow, FsAccess::WriteAllow] {
            let root = temp_dir("foreign");
            let [dir, foreign, sibling] = ["dir", "dir/foreign", "sibling"].map(|at| root.join(at));
            std::fs::create_dir(&dir).unwrap();
            for file in [&foreign, &sibling] {
                std::fs::write(file, "").unwrap();
            }
            lock(&foreign);

            for _ in 0..2 {
                let applied = apply(&[rule(root.clone())]).unwrap();
                assert_eq!(applied.ungranted.len(), 0);
                let [sid] = &applied.capabilities[..] else {
                    panic!("one rule has one SID");
                };
                assert_eq!(
                    [&dir, &foreign, &sibling]
                        .map(|path| Dacl::read(path).unwrap().names(sid).unwrap()),
                    [true, false, true]
                );
            }
            let _ = std::fs::remove_dir_all(root);
        }
    }

    /// Has nobody, not even its owner, change the DACL of the object at `path`.
    fn lock(path: &Path) {
        let everyone = Sid::parse("S-1-1-0").unwrap();
        let owner_rights = Sid::parse("S-1-3-4").unwrap();
        let aces = [
            Ace::deny(everyone, WRITE_DAC),
            Ace::allow(owner_rights, FILE_GENERIC_READ),
        ];
        dacl::revise(path, Reach::Object, &[], &aces).unwrap();
        dacl::revise(path, Reach::Object, &[], &[]).unwrap_err();
    }

    fn compile(fs: &[FsAccess]) -> Vec<Rule> {
        effective_rules(&canonical_policy(fs).unwrap())
    }

    /// A file that everybody can run, and only TrustedInstaller can change.
    fn system_file() -> PathBuf {
        PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join(r"System32\cmd.exe")
    }

    fn rule(path: impl Into<PathBuf>, right: FsRight, effect: RuleEffect) -> Rule {
        Rule {
            path: path.into(),
            right,
            effect,
        }
    }

    fn file_specific_rights(rights: u32) -> u32 {
        rights & !(READ_CONTROL | SYNCHRONIZE)
    }
}
