# 010 — Document the in-band denial contract

## Status

Implemented 2026-12-03.

What a sandboxed process sees on denial is the channel the model reads.
Document it as public contract, per platform, next to `explain` in the crate
docs and the napi README.

- **Linux,** after 006:
  - seccomp:
    - `EPERM` for the probed kernel interfaces.
    - `EAFNOSUPPORT` for denied socket families.
    - `ENOSYS` for io_uring when network is not `Full`, and for `clone3`
      below ABI 12 when user namespaces are denied.
    - `SIGSYS` for the trapped kernel surface.
  - Landlock namespace permission: `EPERM` when `linux_user_namespaces` is
    `Deny` on ABI 12+.
  - Landlock filesystem, network, or IPC access: `EACCES`.
  - Mount masks:
    - `EROFS` for write and execute denies.
    - `EACCES` for read denies on a non-root host.
    - `ENOENT` for a lookup inside a read-denied directory that has a
      re-allowed descendant.
    - On a root host, a read-denied path reads as empty, with no error.
- **macOS and Windows:** derive the same table from the backends and verify
  each entry on a native host.
- **Network:** a denied host is never named. Naming it needs a proxy the
  embedder owns.

## Outcome

Added the platform-specific in-band denial contract beside the filesystem
policy evaluator in the core and backend crate documentation, plus the same
cross-platform table to the N-API README. The contract distinguishes child
errno/signal results from parent-side setup errors, notes the root-host Linux
read-mask exception, and documents that denied network destinations are not
named.

The Linux entries are grounded in the seccomp actions and mount/Landlock
implementation and can be exercised by the native integration suite. The
macOS and Windows entries are documented from their Seatbelt and
AppContainer/ACL backends; this Linux workspace cannot run those native
integration suites, so their native verification remains with the existing
macOS and Windows CI jobs.
