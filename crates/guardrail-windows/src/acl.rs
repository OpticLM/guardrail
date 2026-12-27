//! The ACEs of a filesystem policy, and keeping the host in line with them.
//!
//! An allow rule needs an inheritable ACE on its root. The ACE names a capability
//! made from the root's path and the rights the ACE is about, and a child's token
//! has the capabilities of its own policy's ACEs. An ACE therefore means nothing
//! to a sandbox without that rule, and sandboxes that have a rule in common share
//! its ACE.
//!
//! A deny rule beneath the root of an allow rule needs a mark on its own root, and
//! the ACE of the allow rule then holds only where the mark is missing. Which
//! marks it asks for is part of what its capability is made from.
//!
//! All of this stays on the host when a sandbox is dropped. Writing it rewrites
//! the permissions of everything beneath a root, which takes seconds for a large
//! tree; the next sandbox with the rule finds the work done.

#![cfg(windows)]

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};

use guardrail_core::{FsAccess, FsRight, explain};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_APPEND_DATA, FILE_EXECUTE, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ,
    FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_READ_EA, FILE_WRITE_ATTRIBUTES,
    FILE_WRITE_DATA, FILE_WRITE_EA, READ_CONTROL,
};

use crate::dacl::{self, Ace, Dacl, Reach};
use crate::host;
use crate::mark::{self, Mark};
use crate::record::Record;
use crate::sid::Sid;
use crate::tree::{at, walk};

/// A policy whose ACEs are on the host.
#[derive(Debug, Default)]
pub(crate) struct Applied {
    /// The policy's rules in their order, with canonical paths.
    pub(crate) fs: Vec<FsAccess>,
    /// Capabilities that make the ACEs hold for a token.
    pub(crate) capabilities: Vec<Sid>,
    /// Allowed paths, as the policy has them, that stay closed because their
    /// DACL could not be written.
    pub(crate) ungranted: Vec<(PathBuf, io::Error)>,
}

/// Put what the policy `fs` needs on the host, for tokens that also have the
/// SIDs `others`. An allow rule that cannot be granted is passed by with
/// `skip_ungranted`, and an error without.
pub(crate) fn apply(fs: &[FsAccess], skip_ungranted: bool, others: &[Sid]) -> io::Result<Applied> {
    let mut applied = Applied {
        fs: canonical_policy(fs)?,
        ..Applied::default()
    };
    let rules = effective_rules(&applied.fs);
    let denials = denials(&rules)?;
    let grants = grants(&rules, &denials)?;

    // Before the grants, so that nothing beneath a denial is open for a moment.
    for denial in &denials {
        let guarded = grants.iter().any(|grant| denial.guards(grant));
        if guarded && !denial.mark.is_with(&Dacl::stored(denial.root)?)? {
            Record::Paths.add(denial.root.as_os_str())?;
        }
        walk(denial.root, |path, directory| {
            denial.close(path, directory, &grants, others)
        })?;
    }
    for grant in &grants {
        match grant.apply() {
            Ok(()) => applied.capabilities.push(grant.ace.sid.clone()),
            Err(err) if skip_ungranted => {
                let same_root = |rule: &FsAccess| split_rule(rule).0 == grant.root;
                let index = applied.fs.iter().position(same_root);
                let declared = index.and_then(|index| fs.get(index));
                let path = declared.map_or(grant.root, |rule| split_rule(rule).0);
                if !applied.ungranted.iter().any(|(known, _)| known == path) {
                    applied.ungranted.push((path.to_owned(), err));
                }
            }
            Err(err) => return Err(at(grant.root, err)),
        }
    }

    // Tools stat or traverse every ancestor of their working directory
    // (git repo discovery, cmd's dir/del), and directories outside the
    // granted trees carry no ACE for the child. The user's own directories are
    // opened for that here; drive roots and C:\Users are not the user's to
    // change, and need the elevated `guardrail-host-setup`.
    let ancestors: BTreeSet<&Path> = grants
        .iter()
        .flat_map(|grant| grant.root.ancestors().skip(1))
        .collect();
    let traverse = host::traverse()?;
    for ancestor in ancestors {
        if let Ok(false) = host::granted(ancestor, &traverse) {
            Record::Paths.add(ancestor.as_os_str())?;
            if host::grant(ancestor, &traverse).is_err() {
                Record::Paths.remove(ancestor.as_os_str())?;
            }
        }
    }

    Ok(applied)
}

/// Take everything that policies put on the object at `path`, and beneath it,
/// off again.
pub(crate) fn clean(path: &Path) -> io::Result<()> {
    if mark::remove(path)? {
        // One that was moved into the tree has the mark of its own.
        walk(path, |path, _| mark::remove(path).map(|_| ()))?;
    }
    let explicit = Dacl::read(path)?.explicit()?;
    if explicit.iter().any(|ace| ace.sid.is_own()) {
        dacl::revise(path, |ace| !ace.sid.is_own(), &[])?;
    }
    Ok(())
}

/// The rights that all allow rules with one root, and the same denials beneath
/// it, allow there.
#[derive(Debug)]
struct Grant<'a> {
    root: &'a Path,
    ace: Ace,
}

impl Grant<'_> {
    /// Bring the root and everything beneath it in line.
    fn apply(&self) -> io::Result<()> {
        let Self { root, ace } = self;
        if open_to_every_sandbox(root, ace.mask)? {
            return Ok(());
        }
        let unfinished = unfinished()?;
        let present = Dacl::read(root)?.explicit()?;
        let has = |wanted: &Ace| present.iter().any(|ace| ace.is(wanted));
        if !has(ace) || has(&unfinished) {
            Record::Paths.add(root.as_os_str())?;
            dacl::revise(
                root,
                |ace| !ace.is(&unfinished),
                std::slice::from_ref(&unfinished),
            )?;
            dacl::revise(root, |other| !other.is(ace), std::slice::from_ref(ace))?;
            dacl::revise(root, |ace| !ace.is(&unfinished), &[])
        } else if ace.mask & FILE_WRITE_DATA != 0 {
            // A file that was moved into the tree, or hard-linked, still has the
            // DACL of where it was.
            #[expect(clippy::unused_result_ok, reason = "what cannot inherit stays closed")]
            walk(root, |path, _| {
                let dacl = Dacl::stored(path)?;
                match dacl.is_null() || dacl.names(&ace.sid)? || dacl.is_protected()? {
                    true => Ok(()),
                    false => dacl::inherit(path),
                }
            })
            .ok();
            Ok(())
        } else {
            Ok(())
        }
    }
}

/// Says that a tree is being written, which can be interrupted: until it is gone,
/// what the root has says nothing about its descendants. It allows nothing,
/// since no token has its SID.
fn unfinished() -> io::Result<Ace> {
    let sid = Sid::own("unfinished".as_ref())?;
    Ok(Ace::new(sid, READ_CONTROL, Reach::Object))
}

/// The rights that all deny rules with one root deny there.
#[derive(Debug)]
struct Denial<'a> {
    root: &'a Path,
    mask: u32,
    mark: Mark,
}

impl Denial<'_> {
    /// Whether the mark is what keeps `grant` off this root.
    fn guards(&self, grant: &Grant) -> bool {
        grant.ace.unless.contains(&self.mark)
    }

    /// Make sure that the object at `path`, which is the root or beneath it, is
    /// closed to a token that has the SIDs of `grants` and `others`, but for what
    /// an allow rule opens beneath the root.
    fn close(
        &self,
        path: &Path,
        directory: bool,
        grants: &[Grant],
        others: &[Sid],
    ) -> io::Result<()> {
        let refuse = |why: &str| Err(io::Error::new(io::ErrorKind::InvalidInput, why));
        let mut dacl = Dacl::stored(path)?;
        if dacl.is_null() {
            return refuse("a denied path without a DACL is open to everyone");
        }

        // What was moved here from another root still has the ACE of that root.
        for Grant { root, ace } in grants {
            if ace.mask & self.mask != 0 && !path.starts_with(root) && dacl.names(&ace.sid)? {
                dacl::revise(path, |other| other.sid != ace.sid, &[])?;
                dacl::inherit(path)?;
                dacl = Dacl::stored(path)?;
                if dacl.names(&ace.sid)? {
                    return refuse("a denied path has the entry of an allowed one");
                }
            }
        }

        if grants.iter().any(|grant| self.guards(grant)) && !self.mark.is_with(&dacl)? {
            let marked = self.mark.put(path);
            // One whose permissions are not the user's to change has not got the
            // ACE that the mark is for, unless it was there first.
            for grant in grants.iter().filter(|grant| self.guards(grant)) {
                if marked.is_err() && dacl.names(&grant.ace.sid)? {
                    return marked;
                }
            }
        }

        let (here, beneath) = dacl.rights(others)?;
        let here = match directory {
            // To traverse a directory shows nothing of it.
            true => here & !FILE_EXECUTE,
            false => here,
        };
        if (here | beneath) & self.mask != 0 {
            return refuse("a denied path is open to every sandbox");
        }
        Ok(())
    }
}

/// Whether Windows itself opens `root` to every LPAC, as it does with
/// `C:\Program Files`, or the host setup opens it to every sandbox. Such
/// directories are often not the user's to change.
fn open_to_every_sandbox(root: &Path, mask: u32) -> io::Result<bool> {
    let everyone = [
        Sid::parse(host::ALL_RESTRICTED_APPLICATION_PACKAGES)?,
        host::every_sandbox()?,
    ];
    let (here, beneath) = Dacl::read(root)?.rights(&everyone)?;
    Ok(here & mask == mask && (!root.is_dir() || beneath & mask == mask))
}

fn denials(rules: &[Rule]) -> io::Result<Vec<Denial<'_>>> {
    let mut masks: BTreeMap<&Path, u32> = BTreeMap::new();
    for rule in rules {
        if rule.effect == RuleEffect::Deny {
            *masks.entry(&rule.path).or_default() |= deny_mask(rule.right);
        }
    }
    let denial = |(root, mask)| {
        let mark = Mark::of(&named(format!("deny {mask:#x} "), root))?;
        Ok(Denial { root, mask, mark })
    };
    masks.into_iter().map(denial).collect()
}

fn grants<'a>(rules: &'a [Rule], denials: &[Denial]) -> io::Result<Vec<Grant<'a>>> {
    let mut masks: BTreeMap<(&Path, Vec<Mark>), u32> = BTreeMap::new();
    for rule in rules {
        if rule.effect == RuleEffect::Deny {
            continue;
        }
        let beneath = |denial: &&Denial| {
            denial.mask & deny_mask(rule.right) != 0
                && denial.root != rule.path
                && denial.root.starts_with(&rule.path)
        };
        let unless = denials.iter().filter(beneath);
        let unless = unless.map(|denial| denial.mark.clone()).collect();
        *masks.entry((&rule.path, unless)).or_default() |= allow_mask(rule.right);
    }
    let grant = |((root, unless), mask): ((&'a Path, Vec<Mark>), u32)| {
        let marks: String = unless.iter().map(|mark| format!("{mark} ")).collect();
        let sid = Sid::own(&named(format!("allow {mask:#x} unless {marks}"), root))?;
        let ace = Ace {
            unless,
            ..Ace::new(sid, mask, Reach::Subtree)
        };
        Ok(Grant { root, ace })
    };
    masks.into_iter().map(grant).collect()
}

fn named(what: String, root: &Path) -> OsString {
    let mut name = OsString::from(what);
    name.push(root);
    name
}

/// Canonicalize every declared rule while preserving declaration order and
/// rule indices for policy explanation.
pub(crate) fn canonical_policy(fs: &[FsAccess]) -> io::Result<Vec<FsAccess>> {
    fs.iter()
        .map(|rule| {
            let (path, _, _) = split_rule(rule);
            let canonical = std::fs::canonicalize(path).map_err(|err| at(path, err))?;
            Ok(with_rule_path(rule, canonical))
        })
        .collect()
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

pub(crate) fn rule_path(rule: &FsAccess) -> &Path {
    split_rule(rule).0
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

/// What a right is about, apart from the metadata and the waiting that each of
/// [`allow_mask`]'s allows.
fn deny_mask(right: FsRight) -> u32 {
    match right {
        FsRight::Read => FILE_READ_DATA | FILE_READ_EA,
        FsRight::Write => {
            FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES | DELETE
        }
        FsRight::Execute => FILE_EXECUTE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dacl::sddl_ace;
    use crate::dacl::tests::{drop_inherited, inherits, put, state, temp_dir};
    use std::slice;
    use windows_sys::Win32::Storage::FileSystem::SYNCHRONIZE;

    #[test]
    fn rights_are_independent() {
        assert_eq!(allow_mask(FsRight::Read), FILE_GENERIC_READ);
        assert_eq!(
            file_specific_rights(allow_mask(FsRight::Read)),
            deny_mask(FsRight::Read) | FILE_READ_ATTRIBUTES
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
    fn a_right_is_granted_apart_when_it_is_denied_apart() {
        let root = temp_dir("apart");
        let [hidden, kept, shown] = ["hidden", "kept", "hidden/shown"].map(|name| {
            let dir = root.join(name);
            std::fs::create_dir(&dir).unwrap();
            dir
        });
        let rules = compile(&[
            FsAccess::ReadAllow(root.clone()),
            FsAccess::ExecuteAllow(root.clone()),
            FsAccess::WriteAllow(root.clone()),
            FsAccess::ReadDeny(hidden.clone()),
            FsAccess::ExecuteDeny(hidden.clone()),
            FsAccess::WriteDeny(hidden.clone()),
            FsAccess::WriteDeny(kept.clone()),
            FsAccess::ReadAllow(shown.clone()),
        ]);
        let denials = denials(&rules).unwrap();
        let mut grants: Vec<_> = grants(&rules, &denials)
            .unwrap()
            .into_iter()
            .map(|grant| {
                let guarded = denials.iter().filter(|denial| denial.guards(&grant));
                let guarded: Vec<_> = guarded.map(|denial| denial.root.to_owned()).collect();
                (grant.root.to_owned(), grant.ace.mask, guarded)
            })
            .collect();
        grants.sort();

        let run = allow_mask(FsRight::Read) | allow_mask(FsRight::Execute);
        let mut expected = [
            (root.clone(), run, vec![hidden.clone()]),
            (root.clone(), allow_mask(FsRight::Write), vec![hidden, kept]),
            (shown, allow_mask(FsRight::Read), vec![]),
        ];
        expected.sort();
        assert_eq!(grants, expected);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn policies_share_the_ace_of_a_rule_they_have_in_common() {
        let [shared, other] = ["shared", "other"].map(temp_dir);
        let first = grant(&[FsAccess::ReadAllow(shared.clone())]);
        let before = state(&shared);

        let second = grant(&[
            FsAccess::ReadAllow(other.clone()),
            FsAccess::ReadAllow(shared.clone()),
        ]);
        assert!(second.capabilities.contains(&first.capabilities[0]));
        assert_eq!(second.capabilities.len(), 2);
        assert_eq!(state(&shared), before);

        let writing = grant(&[FsAccess::WriteAllow(shared.clone())]);
        assert_ne!(writing.capabilities, first.capabilities);

        for dir in [shared, other] {
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn a_tree_that_is_only_read_is_written_once() {
        let root = temp_dir("once");
        let child = root.join("child");
        std::fs::write(&child, "").unwrap();
        let policy = [FsAccess::ReadAllow(root.clone())];
        grant(&policy);
        assert!(inherits(&child));

        drop_inherited(&child);
        grant(&policy);

        assert!(!inherits(&child));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn a_tree_whose_writing_was_interrupted_is_written_again() {
        let root = temp_dir("interrupted");
        let child = root.join("child");
        std::fs::write(&child, "").unwrap();
        let policy = [FsAccess::ReadAllow(root.clone())];
        grant(&policy);
        let before = state(&root);

        drop_inherited(&child);
        dacl::revise(&root, |_| true, &[unfinished().unwrap()]).unwrap();
        grant(&policy);

        assert!(inherits(&child));
        assert_eq!(state(&root), before);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn what_is_moved_into_a_tree_comes_under_its_rule() {
        for (denied, auto_inherited) in [(true, true), (true, false), (false, true), (false, false)]
        {
            let [root, outside] = ["moved", "outside"].map(temp_dir);
            let to = root.join("deep");
            std::fs::create_dir(&to).unwrap();
            std::fs::create_dir(outside.join("dir")).unwrap();
            std::fs::write(outside.join("dir/file"), "").unwrap();
            if auto_inherited {
                dacl::inherit(&outside).unwrap();
            }
            let mut policy = vec![FsAccess::WriteAllow(root.clone())];
            if denied {
                policy.push(FsAccess::WriteDeny(to.clone()));
            }
            let [sid] = &grant(&policy).capabilities[..] else {
                panic!("one root has one SID");
            };
            let mark = Mark::of(&named(
                format!("deny {:#x} ", deny_mask(FsRight::Write)),
                &to,
            ))
            .unwrap();

            let moved = to.join("dir");
            std::fs::rename(outside.join("dir"), &moved).unwrap();
            let file = moved.join("file");
            let covered = |path: &Path| Dacl::read(path).unwrap().names(sid).unwrap();
            let marked = |path: &Path| mark.is_with(&Dacl::stored(path).unwrap()).unwrap();
            assert!(!covered(&file) && !marked(&file));
            grant(&policy);

            for path in [&moved, &file] {
                assert!(covered(path));
                assert_eq!(marked(path), denied);
            }
            for dir in [root, outside] {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
    }

    #[test]
    fn what_is_moved_from_an_allowed_root_into_a_denied_one_is_closed() {
        let [open, secret] = ["open", "secret"].map(temp_dir);
        let policy = [
            FsAccess::ReadAllow(open.clone()),
            FsAccess::ReadDeny(secret.clone()),
        ];
        let file = open.join("file");
        std::fs::write(&file, "").unwrap();
        let [sid] = &grant(&policy).capabilities[..] else {
            panic!("one root has one SID");
        };
        let names = |path: &Path| Dacl::read(path).unwrap().names(sid).unwrap();

        let moved = secret.join("file");
        std::fs::rename(&file, &moved).unwrap();
        assert!(names(&moved));
        grant(&policy);
        assert!(!names(&moved));

        // What was a root itself has the ACE for its own.
        let moved = secret.join("root");
        std::fs::rename(&open, &moved).unwrap();
        std::fs::create_dir(&open).unwrap();
        assert!(names(&moved));
        grant(&policy);
        assert!(!names(&moved) && names(&open));

        for dir in [open, secret] {
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn a_denied_path_must_not_be_open_to_every_sandbox() {
        let root = temp_dir("open");
        let file = root.join("file");
        std::fs::write(&file, "").unwrap();
        let every = Sid::parse(host::ALL_RESTRICTED_APPLICATION_PACKAGES).unwrap();
        let policy = [FsAccess::ReadDeny(root.clone())];
        let deny = || apply(&policy, false, slice::from_ref(&every));
        let open = |path: &Path, mask, reach| {
            let ace = Ace::new(every.clone(), mask, reach);
            dacl::revise(path, |_| true, &[ace]).unwrap();
        };

        deny().unwrap();
        open(&root, FILE_EXECUTE, Reach::Object);
        deny().unwrap();
        open(&file, FILE_READ_DATA, Reach::Object);
        let err = deny().unwrap_err();
        assert!(err.to_string().contains("file: a denied path is open"));

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn cleaning_leaves_a_tree_as_it_was() {
        let root = temp_dir("clean");
        let secret = root.join("secret");
        std::fs::create_dir(&secret).unwrap();
        let file = secret.join("file");
        std::fs::write(&file, "").unwrap();
        // Windows sets a bit of the DACL's control the first time it writes one.
        dacl::inherit(&root).unwrap();
        let all = || [&root, &secret, &file].map(|path| state(path));
        let before = all();
        grant(&[
            FsAccess::ReadAllow(root.clone()),
            FsAccess::ReadDeny(secret.clone()),
        ]);
        grant(&[FsAccess::WriteAllow(secret.clone())]);
        assert_ne!(all(), before);

        let recorded = Record::Paths.entries().unwrap();
        for path in [&root, &secret] {
            assert!(recorded.contains(&path.clone().into_os_string()));
            clean(path).unwrap();
            Record::Paths.remove(path.as_os_str()).unwrap();
        }

        assert_eq!(all(), before);
        for path in [&root, &secret, &file] {
            assert!(!mark::remove(path).unwrap());
        }
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn a_path_that_windows_opens_to_every_lpac_needs_no_ace() {
        let system = system_file();
        let before = state(&system);
        grant(&[
            FsAccess::ReadAllow(system.clone()),
            FsAccess::ExecuteAllow(system.clone()),
        ]);
        assert_eq!(state(&system), before);
    }

    #[test]
    fn a_path_that_is_not_the_users_to_change_is_an_error_or_skipped() {
        let root = temp_dir("ungranted");
        let system = system_file();
        let policy = [
            FsAccess::WriteAllow(system.clone()),
            FsAccess::ReadAllow(root.clone()),
        ];

        let err = apply(&policy, false, &[]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("cmd.exe"));

        let applied = apply(&policy, true, &[]).unwrap();
        assert_eq!(applied.capabilities.len(), 1);
        let [(path, err)] = &applied.ungranted[..] else {
            panic!("one path is not granted");
        };
        assert_eq!(*path, system);
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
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
    fn compiler_keeps_nested_reallow() {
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
                let [sid] = &grant(&[rule(root.clone())]).capabilities[..] else {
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
        let aces = ["D:(D;;WD;;;WD)", "D:(A;;FR;;;OW)"].map(|ace| sddl_ace(ace).unwrap());
        put(path, &aces);
        dacl::revise(path, |_| true, &[]).unwrap_err();
    }

    fn grant(fs: &[FsAccess]) -> Applied {
        apply(fs, false, &[]).unwrap()
    }

    fn compile(fs: &[FsAccess]) -> Vec<Rule> {
        effective_rules(&canonical_policy(fs).unwrap())
    }

    /// A file that everybody can run, and only TrustedInstaller can change.
    fn system_file() -> PathBuf {
        PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join(r"System32\cmd.exe")
    }

    fn file_specific_rights(rights: u32) -> u32 {
        rights & !(READ_CONTROL | SYNCHRONIZE)
    }
}
