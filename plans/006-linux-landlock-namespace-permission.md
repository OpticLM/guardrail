# 006 — Landlock ABI 12 namespace permission

On ABI 12+ (Linux 7.4), deny creating and joining namespaces with
`LANDLOCK_PERMISSION_NAMESPACE_USE` in the single domain from 005, instead of
with seccomp.

- On ABI 12+ this replaces the seccomp `CLONE_NEWUSER` and `setns` rules.
- It also replaces the `clone3` → `ENOSYS` rule, which exists only because
  seccomp cannot read `clone3`'s flags. Landlock checks inside the kernel, so
  `clone3` works again, and denials get Landlock records (`namespace_op=`).
- `io_uring` → `ENOSYS` serves the network policy, not namespaces; keep it.
- Keep the mount-machinery trap unless you can show it is unreachable: a host
  running as root keeps its capabilities inside its own user namespace.
- Below ABI 12 the seccomp path stays.
- Also check whether `LANDLOCK_PERMISSION_CAPABILITY_USE` can withhold
  `CAP_DAC_OVERRIDE`. If it can, read-denied masks on root hosts would refuse
  with `EACCES` instead of hiding. Report what you find; do not implement it.

## Outcome

Implemented 2026-12-02. On Landlock ABI 12+, the combined per-spawn ruleset
handles `LANDLOCK_PERMISSION_NAMESPACE_USE` without a namespace allow rule, so
all new namespace use is denied by Landlock. The seccomp `CLONE_NEWUSER`,
`setns`, and `clone3` fallback rules remain below ABI 12; the mount-machinery
trap remains under `UserNamespacePolicy::Deny` on every ABI. `io_uring` keeps
its independent `ENOSYS` fallback for non-full network policies.

ABI 12 leaves plain `clone3` available; only namespace-bearing `clone3` calls
are denied by the Landlock permission. `LANDLOCK_PERMISSION_CAPABILITY_USE`
can withhold `CAP_DAC_OVERRIDE`: the kernel documentation says capability use
is denied unless explicitly allowed, and `CAP_DAC_OVERRIDE` is capability 1.
That would make root-host read-deny masks return `EACCES`, but it is not
enabled because this plan explicitly defers capability restrictions.

Verification passed with the workspace and Linux backend test suites, all-target
Clippy with warnings denied, and the N-API debug build and tests.
