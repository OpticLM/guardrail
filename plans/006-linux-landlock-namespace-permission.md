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
