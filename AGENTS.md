# AGENTS.md

## Philosophy

**KISS.** No glue code, no over-engineering. Each layer should be a faithful, thin implementation of its single intent — describe a policy, apply it, spawn the child. When a change tempts you to add indirection, abstraction, or a "flexible" extension point you weren't asked for, resist it.

**Ground every claim about library behavior.** Do not guess other crates behaves. When unsure, verify with the **context7** or **docs-rs** MCP servers before writing or asserting behavior. Read the crate's actual `src` and its docs rather than recalling from memory.

**Ask, don't assume.** When an instruction is ambiguous or a decision could go several ways, ask the user. Do not silently pick the approach *you* think is right and proceed. This applies to API shape, feature scope, and platform behavior.

**Comments say what the code cannot.** Record facts a reader could not see in the code: kernel and OS behavior, invariants, hazards. Do not narrate the process or restate intent; good code shows those itself.

**Plans are terse and linear.** Tasks live in `plans/` as numbered files run in order. A task gives the key points and the reasoning, and leaves out anything an agent can discover itself. `plans/README.md` and plans 001–003 are historical records; never edit them.

## Repository

`guardrail` is a cross-platform process-sandbox library. A single declarative policy (`guardrail-core`) is applied by per-OS backends (`guardrail-linux`, `guardrail-macos`, `guardrail-windows`), selected for Rust users by the `guardrail` facade crate, and exposed to Node via `guardrail-napi`.

VCS is **jj (Jujutsu)** colocated with git. Use `jj` for inspection (`jj status`, `jj diff`, `jj log`), not `git`. There is a jj VCS skill for agents as reference.

## Commit messages

Write commit messages in **scoped commits** form (https://scopedcommits.com/): the scope comes first, before the colon, then the description.

```
<scope>: <description>

[optional body]
[optional trailer(s)]
```

- **No Conventional Commits type prefixes.** The token before the colon is the scope, not a type — never `feat:`, `fix:`, `chore:`, `refactor:`. Write `core: remove SandboxBuilder`, not `refactor(core): remove SandboxBuilder`.
- **Scope is the area touched.** Prefer a crate or concern name: `core`, `linux`, `macos`, `windows`, `napi`, `facade` (the `guardrail` facade crate), `ci`, `docs`. A narrower sub-scope is fine when it's more informative than the crate (e.g. `acl:` for a Windows ACL change).
- Keep the description short, starting lowercase, with no trailing period — match the existing log (`core: deny rules`, `windows: fix deny behaviour`, `*.toml: tombi fmt`).

**Edge cases:**

- **Several areas touched** — comma-separate the scopes (`linux, macos:`) or pick the broader scope that covers them. Don't drop the scope.
- **Whole-tree / cross-cutting change** (formatting, deps, repo-wide docs or CI) — use `treewide`, or a file-pattern scope the repo already uses (`*.toml:`).
- **No single scope fits** — the commit is probably too broad; consider splitting it (jj makes this cheap with `jj split`).
- **Ticket reference** — put it in parentheses after the scope (`core (PROJ-123): ...`) or as a trailer in the body.
- **Breaking change** — scoped commits defines no `!` / `BREAKING CHANGE:` marker; call it out in the body instead.
- **Reverts and merges** — may take any form; the scope-first rule is for ordinary commits only.

This repo is jj, not git — set the message on the current change with `jj describe -m "scope: description"`.

## Commands

- In `crates/guardrail-napi`, use pnpm as the package manager, not npm.
- The default Rust test set is `cargo test --all-targets`, which covers `guardrail-core`, the `guardrail` facade, `guardrail-napi`, and the native backend selected by target-specific dependencies. Test a platform backend directly only on its native host with `cargo test -p guardrail-<os> --all-targets`.

## Architecture

**`guardrail-core` (platform-agnostic).** Defines all the public types and the contract backends implement.

**`guardrail` (facade).** Re-exports `guardrail-core` and exposes `PlatformBackend`, selected at build time with target-specific dependencies. Rust users should depend on this crate unless they intentionally need a backend crate directly.

**Platform backends.** Each implements `Backend` and applies confinement. Linux applies confinement inside `std::process::Command::pre_exec` (after fork, before exec). macOS keeps `pre_exec` async-signal-safe, then execs `/usr/bin/sandbox-exec` so Seatbelt profile parsing happens in a fresh single-threaded launcher. Windows launches the child suspended, installs policy (Job Object + AppContainer + ACL), then resumes.

- `guardrail-linux` — Landlock (fs, network, IPC domains), seccomp-BPF (network + kernel attack surface), mandatory per-spawn IPC/user/mount namespaces, `setrlimit` (resources), `NO_NEW_PRIVS` first. Seccomp is applied **last** so its filter doesn't interfere with Landlock's setup syscalls. Deny rules beneath allowed parents are enforced with mount masks inside the per-spawn user + mount namespace (see `guardrail-linux/src/ns.rs`), entered in `pre_exec` before Landlock — so the ordered policy stays live for files created after backend construction.
- `guardrail-macos` — Seatbelt (`/usr/bin/sandbox-exec`) + `setrlimit`. Profile generation and launcher argv/envp construction happen in the parent; the post-fork child performs only descriptor cleanup, rlimits, and `execve` into the launcher. The crate is native-only and tested on macOS. Seatbelt uses `(deny default)`, so a real binary often needs runtime grants (dyld paths, sysctl names) beyond the portable policy; the `darwin_sandbox_profiles` escape hatch + the crate-level tips doc are the answer — see `guardrail-macos/src/lib.rs`.
- `guardrail-windows` — AppContainer (fs/network), Job Object (process tree dies with the sandbox), ACL grants are *additive* (only ever append ACEs). The capability SID in an ACE is derived from its rule, and the child's token carries only those of its own policy's rules, so sandboxes share the ACE of a rule they have in common. AppContainer access checks ignore deny ACEs, so a deny rule marks its tree with a resource attribute and the ACE of the allowed path above holds only where the mark is missing. Whatever guardrail leaves on a host must be removable: paths and profiles are recorded in `HKCU\Software\guardrail` for `cleanup_user`, and `guardrail-host-setup` removes the elevated part with the last app it was installed for. Standard handles are inherited from an inert suspended helper process, keeping duplicable host handles non-inheritable; real console handles use a launch-specific helper because Windows only permits sharing them during process creation. Process inspectors therefore report a helper as the sandbox child's immediate parent. AppContainer baseline IPC isolation applies independently (see the crate docs for its access checks and limits). A second backend, `ProcessContainerBackend`, has Windows 11 make the sandbox (`processmodel.dll`, the API behind Microsoft's MXC) and touches no ACL. Applications choose it explicitly, it never falls back, and it refuses every policy that Windows cannot express exactly; it shares the launch and the Job Object with `WindowsBackend`, but not the helper, whose handles Windows does not pass to such a child.

**`guardrail-napi` (Node bindings).** One `spawn(command, args?, options?)` function plus a reusable `Sandbox`; `options` mirrors `SandboxConfig` fields (camelCase, see `SpawnOptions`). The backend comes from the Rust `guardrail::PlatformBackend` facade — each native binary targets exactly one OS (on Windows, `windowsProcessContainer` chooses the second backend), and all six supported binaries ship in the single `@opticlm/guardrail` package. stdin/stdout/stderr each accept per-spawn `'inherit'` (default) | `'pipe'` | `'ignore'`. The native layer exposes promise primitives (`wait`, `readStdout`/`readStderr`, `writeStdin`/`endStdin`), each serviced by a dedicated OS thread — never the libuv threadpool, which idle persistent children would starve. `napi build` generates `binding.mjs`, `binding.cjs`, and `binding.d.ts`; the single hand-written `index.ts` facade re-exports that surface while wrapping the child primitives into real Node `Readable`/`Writable` streams and memoizing status-only `wait()`. TypeScript checks the facade against `binding.d.ts`, then tsdown bundles each generated loader with it into the published `index.mjs`, `index.cjs`, and `index.d.ts`. The npm package contains those final files and the six native `.node` binaries.

**`guardrail-exec` (CLI).** `guardrail-exec --config policy.toml -- program args...`. The policy file is a TOML serialization of `SandboxConfig` itself, deserialized by `guardrail-core`'s off-by-default `serde` feature — the CLI defines **no** config types of its own (`--process-container` chooses the second Windows backend), so the file's vocabulary is the library's field and variant names in kebab-case. Every field is optional (container-level `serde(default)`) and unknown keys are rejected (`deny_unknown_fields`), so a typo fails loudly instead of silently dropping a rule. The command comes from argv after `--`, and the child inherits the parent's cwd and standard streams; the process then exits with the child's own status (`128 + signal` when a signal killed it). Keep it this thin: policy shape belongs in `guardrail-core`, not here.

## Testing conventions

- Every platform crate ships a `guardrail-<os>-probe` binary (`src/bin/`), a deterministic helper that exits `0` (allowed), `3` (denied — the expected sandboxed result), or `2` (usage error). Integration tests in `crates/guardrail-*/tests/` spawn the probe under a policy and assert the exit code. Locate the probe via the `CARGO_BIN_EXE_guardrail-<os>-probe` env var Cargo sets for tests — reuse this pattern when adding integration tests rather than depending on arbitrary system binaries.
- Platform-backend crates are native-only. Do not add non-target `Error::Unsupported` backend implementations just to make a foreign host compile them; normal consumers should reach the selected backend through `guardrail::PlatformBackend`.
