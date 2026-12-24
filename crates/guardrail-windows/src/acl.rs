//! The ACEs of a filesystem policy, and keeping the host in line with them.
//!
//! ACEs are durable host state, deliberately **not** removed when a sandbox is
//! dropped: an app restart with an unchanged policy must not re-propagate
//! inheritable ACEs over a large tree. The per-namespace manifest
//! ([`crate::manifest`]) records what was last applied.
//!
//! A policy is first reduced, in memory, to the ACEs each of its roots ought to
//! have. Every root whose manifest or whose DACL says otherwise is then written
//! once, whether the policy is new, changed, or found damaged; the others are
//! left alone. [`remove`] is the same with a policy that has no roots.

#![cfg(windows)]

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};

pub(crate) use guardrail_core::FsRight;
use guardrail_core::{Error, FsAccess, Result, WindowsAclVerification, explain as core_explain};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_APPEND_DATA, FILE_ATTRIBUTE_REPARSE_POINT, FILE_EXECUTE, FILE_GENERIC_EXECUTE,
    FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_READ_EA,
    FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FILE_WRITE_EA,
};

use crate::appcontainer::Principals;
use crate::dacl::{self, Ace, Dacl, Reach};

/// The ACEs a policy asks of each of its roots. Allow rules grant the package
/// SID; deny rules deny the filesystem SID; an allow beneath a same-right deny
/// ancestor additionally grants the denied bits to the re-allow SID — explicit
/// ACEs precede inherited ACEs in canonical DACL order, so that grant is
/// consumed before the ancestor's inherited deny can veto.
fn aces_by_root<'a>(entries: &'a [Rule], principals: &Principals) -> BTreeMap<&'a Path, Vec<Ace>> {
    let mut roots: BTreeMap<&Path, Vec<Ace>> = BTreeMap::new();
    for entry in entries {
        let aces = roots.entry(&entry.path).or_default();
        match entry.effect {
            RuleEffect::Allow => {
                aces.push(Ace::allow(
                    principals.package.clone(),
                    allow_mask(entry.right),
                ));
                if shadowed_by_deny(entries, entry) {
                    aces.push(Ace::allow(
                        principals.reallow.clone(),
                        deny_mask(entry.right),
                    ));
                }
            }
            RuleEffect::Deny => aces.push(Ace::deny(
                principals.filesystem.clone(),
                deny_mask(entry.right),
            )),
        }
    }
    roots
        .into_iter()
        .map(|(root, aces)| (root, merged(aces)))
        .collect()
}

/// One ACE per SID and effect, which is how Windows stores them too.
fn merged(aces: Vec<Ace>) -> Vec<Ace> {
    let mut masks = BTreeMap::new();
    for Ace { sid, deny, mask } in aces {
        *masks.entry((sid, deny)).or_default() |= mask;
    }
    masks
        .into_iter()
        .map(|((sid, deny), mask)| Ace { sid, deny, mask })
        .collect()
}

/// Canonicalize every declared rule while preserving declaration order and
/// rule indices for policy explanation.
pub(crate) fn canonical_policy(fs: &[FsAccess]) -> io::Result<Vec<FsAccess>> {
    fs.iter()
        .map(|rule| {
            let (path, _, effect) = split_rule(rule);
            if effect == RuleEffect::Deny {
                validate_no_reparse_components(path)?;
            }
            let path = std::fs::canonicalize(path)?;
            Ok(with_rule_path(rule, path))
        })
        .collect()
}

pub(crate) fn canonical_rules_from_policy(fs: &[FsAccess]) -> io::Result<Vec<Rule>> {
    compile_entries_from_policy(fs)
}

/// Marker owned by the cache proving the namespace's ACEs are applied. ACEs
/// are persistent host state — nothing is stripped on drop.
#[derive(Debug)]
pub(crate) struct AclGuard(());

impl AclGuard {
    /// Bring on-disk ACL state in line with `entries`. `previous` is the loaded
    /// manifest. Returns the guard; the caller persists the manifest
    /// afterwards.
    pub(crate) fn apply(
        entries: &[Rule],
        previous: Option<&[Rule]>,
        principals: &Principals,
        verification: WindowsAclVerification,
    ) -> Result<Self> {
        reconcile(entries, previous, principals, verification)
            .map_err(|err| Error::confinement("acl", err))?;

        // Tools stat or traverse every ancestor of their working directory
        // (git repo discovery, cmd's dir/del), and directories outside the
        // granted trees carry no package ACEs. Stamp sticky non-inheritable
        // traverse grants on each allow root's ancestors, best-effort: the
        // user-owned chain succeeds; system roots (drive roots, C:\Users)
        // need the elevated `guardrail-host-setup` run and are skipped here.
        // The grants target a Windows-defined group SID, are idempotent, and
        // are deliberately never removed.
        let ancestors: BTreeSet<&Path> = entries
            .iter()
            .filter(|entry| entry.effect == RuleEffect::Allow)
            .flat_map(|entry| entry.path.ancestors().skip(1))
            .collect();
        for ancestor in ancestors {
            let _ = crate::host::grant_traverse(ancestor);
        }

        Ok(Self(()))
    }
}

/// Take every ACE of the policy recorded as `previous` off the host.
pub(crate) fn remove(previous: &[Rule], principals: &Principals) -> io::Result<()> {
    reconcile(
        &[],
        Some(previous),
        principals,
        WindowsAclVerification::None,
    )
}

fn reconcile(
    entries: &[Rule],
    previous: Option<&[Rule]>,
    principals: &Principals,
    verification: WindowsAclVerification,
) -> io::Result<()> {
    let wanted = aces_by_root(entries, principals);
    let recorded = aces_by_root(previous.unwrap_or_default(), principals);
    if previous == Some(entries) && verified(&wanted, principals, verification)? {
        return Ok(());
    }

    let mut outdated = Vec::new();
    let roots: BTreeSet<&Path> = recorded.keys().chain(wanted.keys()).copied().collect();
    for root in roots {
        // None at all for a root that left the policy.
        let aces = wanted.get(root).map_or(&[][..], Vec::as_slice);
        // An interrupted write can leave a root right and its descendants
        // wrong. Only the manifest, stored after everything is written, vouches
        // for the descendants.
        let vouched = recorded.get(root).is_some_and(|recorded| recorded == aces);
        if !vouched || !holds(root, aces, principals)? {
            outdated.push((root, aces));
        }
    }

    for (root, aces) in &outdated {
        if aces.iter().any(|ace| ace.deny) {
            validate_deny_tree(root)?;
        }
    }
    let every_right: Vec<Ace> = principals
        .all()
        .into_iter()
        .flat_map(|sid| {
            [
                Ace::allow(sid.clone(), u32::MAX),
                Ace::deny(sid.clone(), u32::MAX),
            ]
        })
        .collect();
    for (root, aces) in outdated {
        match dacl::revise(root, Reach::Subtree, &every_right, aces) {
            // A root that left the policy may have left the disk too.
            Err(err) if aces.is_empty() && err.kind() == io::ErrorKind::NotFound => {}
            written => written?,
        }
    }
    Ok(())
}

/// Whether the roots that `verification` selects hold their ACEs.
fn verified(
    wanted: &BTreeMap<&Path, Vec<Ace>>,
    principals: &Principals,
    verification: WindowsAclVerification,
) -> io::Result<bool> {
    for (root, aces) in wanted {
        let selected = match verification {
            WindowsAclVerification::None => false,
            WindowsAclVerification::DenyRoots => aces.iter().any(|ace| ace.deny),
            WindowsAclVerification::AllRoots => true,
        };
        if selected && !holds(root, aces, principals)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Whether `aces` are all that `root` itself has for the sandbox principals.
fn holds(root: &Path, aces: &[Ace], principals: &Principals) -> io::Result<bool> {
    let dacl = match Dacl::read(root) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        dacl => dacl?,
    };
    let mut present = dacl.explicit()?;
    present.retain(|ace| principals.all().contains(&&ace.sid));
    Ok(merged(present) == aces)
}

fn validate_deny_tree(root: &Path) -> io::Result<()> {
    let mut pending = vec![(root.to_owned(), true)];
    while let Some((path, is_root)) = pending.pop() {
        let metadata = std::fs::symlink_metadata(&path)?;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "Windows filesystem deny tree contains a reparse point: {}",
                    path.display()
                ),
            ));
        }

        let dacl = Dacl::read(&path)?;
        if dacl.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "Windows filesystem deny tree contains a null DACL: {}",
                    path.display()
                ),
            ));
        }
        if !is_root && dacl.is_protected()? {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "Windows filesystem deny tree contains a protected DACL: {}",
                    path.display()
                ),
            ));
        }

        if metadata.is_dir() {
            for child in std::fs::read_dir(&path)? {
                pending.push((child?.path(), false));
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RuleEffect {
    Allow,
    Deny,
}

/// One canonical final-effect rule: the manifest and diff unit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Rule {
    pub(crate) path: PathBuf,
    pub(crate) right: FsRight,
    pub(crate) effect: RuleEffect,
}

#[cfg(test)]
fn compile_entries(fs: &[FsAccess]) -> io::Result<Vec<Rule>> {
    let rules = canonical_policy(fs)?;
    compile_entries_from_policy(&rules)
}

fn compile_entries_from_policy(rules: &[FsAccess]) -> io::Result<Vec<Rule>> {
    let mut entries = Vec::new();

    for rule in rules {
        let (path, right, effect) = split_rule(rule);
        let entry = Rule {
            path: path.to_path_buf(),
            right,
            effect,
        };
        if core_explain(rules, path, right).allowed == (effect == RuleEffect::Allow)
            && !entries.contains(&entry)
        {
            entries.push(entry);
        }
    }

    Ok(entries)
}

/// Whether an inherited guardrail deny for the same right reaches this allow
/// root from a strict ancestor. Such an allow needs an explicit re-allow grant
/// so the inherited deny never fires for the granted bits.
fn shadowed_by_deny(entries: &[Rule], allow: &Rule) -> bool {
    entries.iter().any(|entry| {
        entry.effect == RuleEffect::Deny
            && entry.right == allow.right
            && allow.path != entry.path
            && allow.path.starts_with(&entry.path)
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
    use windows_sys::Win32::Storage::FileSystem::{READ_CONTROL, SYNCHRONIZE};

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
    fn a_root_gets_one_ace_per_principal_and_effect() {
        let principals = principals();
        let Principals {
            package,
            filesystem,
            reallow,
        } = &principals;
        let rules = [
            rule("root", FsRight::Read, RuleEffect::Allow),
            rule("root", FsRight::Write, RuleEffect::Allow),
            rule("root/secret", FsRight::Read, RuleEffect::Deny),
            rule("root/secret", FsRight::Write, RuleEffect::Deny),
            rule("root/secret/shown", FsRight::Read, RuleEffect::Allow),
        ];

        let mut shown = vec![
            Ace::allow(package.clone(), allow_mask(FsRight::Read)),
            Ace::allow(reallow.clone(), deny_mask(FsRight::Read)),
        ];
        shown.sort_by(|a, b| a.sid.cmp(&b.sid));
        assert_eq!(
            aces_by_root(&rules, &principals),
            BTreeMap::from([
                (
                    Path::new("root"),
                    vec![Ace::allow(
                        package.clone(),
                        allow_mask(FsRight::Read) | allow_mask(FsRight::Write),
                    )],
                ),
                (
                    Path::new("root/secret"),
                    vec![Ace::deny(
                        filesystem.clone(),
                        deny_mask(FsRight::Read) | deny_mask(FsRight::Write),
                    )],
                ),
                (Path::new("root/secret/shown"), shown),
            ])
        );
    }

    #[test]
    fn an_unchanged_policy_writes_nothing_even_when_every_root_is_checked() {
        let root = temp_dir("unchanged");
        let child = root.join("child");
        std::fs::write(&child, "").unwrap();
        let rules = [
            rule(root.as_path(), FsRight::Read, RuleEffect::Allow),
            rule(root.as_path(), FsRight::Write, RuleEffect::Allow),
        ];
        apply(&rules, None);

        drop_inherited(&child);
        apply(&rules, Some(&rules));

        assert!(!inherits(&child));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn a_changed_policy_writes_only_the_roots_it_changes() {
        let [kept, changed] = ["kept", "changed"].map(temp_dir);
        let child = kept.join("child");
        std::fs::write(&child, "").unwrap();
        let before = [
            rule(kept.as_path(), FsRight::Read, RuleEffect::Allow),
            rule(changed.as_path(), FsRight::Read, RuleEffect::Allow),
        ];
        let after = [
            rule(kept.as_path(), FsRight::Read, RuleEffect::Allow),
            rule(changed.as_path(), FsRight::Write, RuleEffect::Allow),
        ];
        apply(&before, None);

        drop_inherited(&child);
        apply(&after, Some(&before));

        assert!(!inherits(&child));
        let write = [Ace::allow(principals().package, allow_mask(FsRight::Write))];
        assert!(holds(&changed, &write, &principals()).unwrap());
        for root in [kept, changed] {
            let _ = std::fs::remove_dir_all(root);
        }
    }

    #[test]
    fn descendants_are_written_again_until_a_manifest_vouches_for_them() {
        let root = temp_dir("interrupted");
        let child = root.join("child");
        std::fs::write(&child, "").unwrap();
        let rules = [rule(root.as_path(), FsRight::Read, RuleEffect::Allow)];
        apply(&rules, None);

        drop_inherited(&child);
        apply(&rules, None);

        assert!(inherits(&child));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn compiler_keeps_parent_allow_and_child_deny() {
        let root = temp_dir("allow-deny");
        let child = root.join("child");
        std::fs::create_dir(&child).unwrap();
        let root_canonical = std::fs::canonicalize(&root).unwrap();
        let child_canonical = std::fs::canonicalize(&child).unwrap();

        let entries =
            compile_entries(&[FsAccess::ReadAllow(root.clone()), FsAccess::ReadDeny(child)])
                .unwrap();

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

        let entries =
            compile_entries(&[FsAccess::ReadDeny(root.clone()), FsAccess::ReadAllow(child)])
                .unwrap();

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

        let entries = compile_entries(&[
            FsAccess::ReadAllow(root.clone()),
            FsAccess::ReadDeny(root.clone()),
            FsAccess::ReadAllow(root.clone()),
        ])
        .unwrap();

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

        let entries = compile_entries(&[
            FsAccess::ReadAllow(root.clone()),
            FsAccess::ReadDeny(child),
            FsAccess::ReadAllow(root.clone()),
        ])
        .unwrap();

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

        let entries = compile_entries(&[FsAccess::ReadDeny(root.clone())]).unwrap();

        assert_eq!(entries[0].path, root);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn nested_rules_for_independent_rights_are_supported() {
        let root = temp_dir("independent-rights");
        let child = root.join("child");
        std::fs::create_dir(&child).unwrap();

        let entries = compile_entries(&[
            FsAccess::ReadDeny(root.clone()),
            FsAccess::WriteAllow(child),
        ])
        .unwrap();

        assert_eq!(entries.len(), 2);
        let _ = std::fs::remove_dir_all(root);
    }

    fn apply(rules: &[Rule], previous: Option<&[Rule]>) {
        let every_root = WindowsAclVerification::AllRoots;
        reconcile(rules, previous, &principals(), every_root).unwrap();
    }

    fn principals() -> Principals {
        Principals::derive("guardrail-acl-test", "acl-test").unwrap()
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
