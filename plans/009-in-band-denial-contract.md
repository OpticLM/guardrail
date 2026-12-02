# 009 — Document the in-band denial contract

What a sandboxed process sees on denial is the channel the model reads.
Document it as public contract, per platform, next to `explain` in the crate
docs and the napi README.

- **Linux,** after 006:
  - seccomp:
    - `EPERM` for the probed kernel interfaces.
    - `EAFNOSUPPORT` for denied socket families.
    - `ENOSYS` for io_uring, and for `clone3` below ABI 12.
    - `SIGSYS` for the trapped kernel surface.
  - Landlock: `EACCES`.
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
