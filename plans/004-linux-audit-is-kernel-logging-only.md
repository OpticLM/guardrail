# 004 — Linux auditing is kernel self-logging only

`linux_audit_denials` keeps one meaning: Landlock and seccomp record their own
denials. Remove everything else the denial-observability branch added on Linux.

- Delete the `personality(2)` marker, its seccomp pin, and its construction
  probe.
- Delete `linux_audit_group` everywhere.
- Why they go:
  - The marker names the class of process, not the sandbox.
  - Its only unique catch, mount-mask errnos, needs `-S all` exit rules that
    put every task on the host on the full audit path.
  - The pin changes sandbox semantics, and the backend fails on
    `LockPersonality=` and Docker hosts.
  - The pin guards a channel that leaks anyway: a nested Landlock domain
    created with flags 0 is silent after one `execve`.
  - The group needs a root host, where read-deny masks hide instead of
    refusing, so its main target never produces an error.
- Mount-mask denials then reach no kernel record. Say so where auditing is
  documented; their channel is the in-band errno (010).
- Correct the audit docs that remain. These facts are verified against Linux
  v7.4-rc4:
  - seccomp writes no records when the kernel boots with `audit=0`, lacks
    `CONFIG_AUDIT`, or has the action removed from
    `kernel.seccomp.actions_logged`.
  - A Landlock record comes with a `SYSCALL` record only for tasks that have
    an audit context: auditing was on when the task forked, and no
    `-a never,task` rule matched.
  - `denials=` counts only the denials where that domain was the youngest
    one that denied.
  - "The youngest layer decides" holds for Landlock only. For seccomp, the
    highest-precedence action decides, the newest filter wins ties, and KILL
    is always logged.

Done when no marker or group remains outside `plans/`, and both
`cargo test --all-targets` and the Linux suite pass.

## Outcome

Implemented 2026-12-02. Removed the personality marker and pin, the marker
construction probe, `linux_audit_group`, its N-API option, and their Linux
probe/tests. `linux_audit_denials` now directly controls Landlock and seccomp
self-logging. Updated the core, backend, crate, N-API, and README audit docs
with the kernel logging conditions, Landlock youngest-domain accounting, and
seccomp action precedence.

Verification passed:

- `cargo fmt --all -- --check`
- `cargo test --all-targets`
- `cargo test -p guardrail-linux --all-targets`
- `pnpm build:debug` and `pnpm test` in `crates/guardrail-napi`

The status row in `plans/README.md` was not edited because the repository
instructions designate that file as a historical record.
