# 008 — Per-spawn denial identity

## Status

Implemented 2026-12-02.

Each spawn gets an identity that the OS log carries, so a logged denial ties
back to the command that caused it. The case to separate is concurrent tool
calls on one reused `Sandbox`.

- **macOS:**
  - Generate a random id for each spawn and stamp it into that spawn's tags:
    `guardrail:<id>:fs[N]` and `guardrail:<id>:default`.
  - Expose the id on the child, in Rust and napi; it is absent on other
    platforms.
  - One predicate then selects one spawn:
    `sender == "Sandbox" AND eventMessage CONTAINS "guardrail:<id>:"`.
  - The profile becomes per spawn but is still built in the parent, before
    fork.
  - The id identifies, it does not authenticate: it must be unique, not
    secret.
- **Linux:** add no new carrier; the key already exists. A
  `LANDLOCK_DOMAIN` record's `pid` is the pid `spawn` returned, and its
  `domain=` appears on every access record of that spawn. Document that join.
  seccomp records carry only the pid of the process that was denied.
- **Windows:** nothing.
- A persistent shell is a single spawn, so per-command attribution inside it
  can only be done by time. Document this.

## Outcome

macOS now generates a 128-bit random hexadecimal id for every spawn. The
validated parent-built Seatbelt profile is materialized with
`guardrail:<id>:fs[N]` and `guardrail:<id>:default` tags immediately before
the fork, and the id is retained by `SandboxChild` and exposed as napi's
`child.denialId` (`null` on Linux and Windows). The macOS docs include the
per-spawn predicate and the persistent-shell limitation.

Linux documentation now describes joining a `LANDLOCK_DOMAIN` record's `pid`
to the returned child pid and using pid for seccomp records. Windows is
unchanged.

Verification passed:

- `cargo fmt --all`
- `cargo test --all-targets`
- `cargo check -p guardrail-macos --tests --target aarch64-apple-darwin`
- `cargo check -p guardrail-napi`
- `pnpm bundle` and `pnpm test` in `crates/guardrail-napi`
