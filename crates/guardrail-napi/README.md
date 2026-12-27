# @opticlm/guardrail

Native Node.js bindings for the `guardrail` cross-platform process sandbox.

This package exposes a small API:

```js
import { Sandbox } from '@opticlm/guardrail'

const sandbox = await Sandbox.build({
  fs: [
    { kind: 'read-allow', path: '/usr' },
    { kind: 'execute-allow', path: '/usr' },
    { kind: 'read-allow', path: '/etc' },
    { kind: 'read-allow', path: '/run' },
    { kind: 'read-allow', path: '/dev/null' },
    { kind: 'write-allow', path: '/dev/null' },
    { kind: 'read-allow', path: '/tmp/work' },
    { kind: 'write-allow', path: '/tmp/work' },
    { kind: 'execute-allow', path: '/tmp/work' },
  ],
  network: 'deny', // 'deny' | 'outbound-only' | 'full'
  linuxUserNamespaces: 'deny', // Linux-only: 'deny' | 'allow'
  memoryLimitMb: 256,
  env: {
    PATH: '/usr/bin:/bin',
    HOME: '/tmp/work/home',
    TMPDIR: '/tmp/work/tmp',
    LANG: 'C.UTF-8',
    LC_ALL: 'C.UTF-8',
  },
})

const child = sandbox.spawn('/usr/bin/true')
const result = await child.wait()
// result: { code, signal, success }
```

`spawn(command, args, options)` is also available as a one-shot wrapper, but
`await Sandbox.build(options)` is preferred when running more than one command.

Standard streams are inherited by default. Pass per-spawn `stdin`/`stdout`/
`stderr` dispositions (`'inherit'` | `'pipe'` | `'ignore'`) to wire them up;
`'pipe'` attaches real Node streams to the child handle, exactly like
`child_process.spawn`:

```js
import { text } from 'node:stream/consumers'

const child = sandbox.spawn('/usr/bin/uname', ['-a'], { stdout: 'pipe' })
const [out, result] = await Promise.all([text(child.stdout), child.wait()])
console.log(out)
```

`wait()` resolves with exit status only and is memoized — await it as many
times as you like. Piped output is consumed from `child.stdout` /
`child.stderr` (`Readable`); `child.stdin` (`Writable`) feeds the child when
spawned with `stdin: 'pipe'`. See
[Streaming stdio for LLM tool loops](#streaming-stdio-for-llm-tool-loops) for
the interactive patterns.

## Explaining filesystem decisions

Use `sandbox.explain(path, right)` to ask which ordered filesystem rule the
backend uses for a path without spawning a child:

```js
const decision = sandbox.explain('/tmp/work/secrets.txt', 'read')
// { allowed: false, ruleIndex: 3 }
```

`right` is `'read'`, `'write'`, or `'execute'`. `ruleIndex` is zero-based in
the `fs` array, and is absent when the default deny decides the result. The
query is canonicalized like the backend's policy paths; a missing path uses
its longest existing ancestor and keeps the remaining suffix.

## In-band denial contract

`explain()` describes the filesystem policy decision. The child still sees the
native result of the mechanism that denied the operation; it is not converted
to one portable JavaScript error. For errors exposed by the child process, the
platform contract is:

| Platform | Denied operation | Child observes |
| --- | --- | --- |
| Linux | Seccomp probes (`bpf`, `perf_event_open`, and `userfaultfd`) | `EPERM` |
| Linux | Denied socket family | `EAFNOSUPPORT` |
| Linux | `io_uring` when `network` is not `'full'`, and `clone3` below Landlock ABI 12 when `linuxUserNamespaces` is `'deny'` | `ENOSYS` |
| Linux | Trapped kernel surface, including denied mount machinery | `SIGSYS` (the process terminates) |
| Linux | Landlock namespace permission when `linuxUserNamespaces` is `'deny'` | `EPERM` |
| Linux | Landlock filesystem, network, or IPC denial | `EACCES` |
| Linux | Mount-mask write or execute denial | `EROFS` |
| Linux | Mount-mask read denial on a non-root host | `EACCES` |
| Linux | Lookup below a read-denied directory with a re-allowed descendant | `ENOENT` |
| Linux | Read-denied path below an allowed parent on a root host | Empty file or directory, with no error |
| macOS | Generated Seatbelt filesystem, network, IPC, sysctl, or process-operation denial | `EPERM` (`Operation not permitted`) |
| Windows | Filesystem or named-object ACL/AppContainer denial | `ERROR_ACCESS_DENIED` (`5`) |
| Windows | Winsock operation denied by the AppContainer network capability | `WSAEACCES` (`10013`) |

The sandboxed program receives these values from its native APIs; the Node
binding does not parse or normalize them. Pipe `stderr` when the program
prints its native error, and use `wait()`'s signal field for `SIGSYS`.
Setup failures, imported/custom platform policy, and resource limits are
outside this table. A denied network operation is not a destination-name
check and does not name the host; naming denied hosts requires a proxy owned
by the embedder.

## Streaming stdio for LLM tool loops

The stdio surface is built for the agent use case: a host that spawns a
confined child, feeds it input incrementally, and reads output as it appears.
Guardrail stays at the plumbing level — `child.stdin` is a `Writable`,
`child.stdout` and `child.stderr` are `Readable`s (async-iterable,
`pipe()`-able) — so any protocol you would run over `child_process.spawn`
runs unchanged over a sandboxed child, and the framing between the LLM and
the child belongs to your application.

### Persistent shell

Spawn the platform shell once with all three streams piped and keep it for
the whole session. It is one process, so variables, functions, and the
working directory persist between commands, while the sandbox policy stays
enforced for everything the shell — or anything it starts — does:

```js
const sandbox = await Sandbox.build({ fs, env, network: 'deny' })
const shell = sandbox.spawn('/bin/sh', [], {
  stdin: 'pipe',
  stdout: 'pipe',
  stderr: 'ignore', // stderr is folded into stdout below
})
const exited = shell.wait() // resolves if the shell dies; memoized

// One transcript for the LLM: redirect the session's stderr into stdout.
shell.stdin.write('exec 2>&1\n')

shell.stdout.setEncoding('utf8')
// One iterator for the whole session; destroyOnReturn: false keeps the
// stream open between commands.
const output = shell.stdout.iterator({ destroyOnReturn: false })

// Frame each command with a sentinel so the loop knows where output ends.
let turn = 0
async function run(command) {
  const sentinel = `__guardrail_done_${turn++}_`
  shell.stdin.write(`${command}\necho ${sentinel}$?\n`)
  let seen = ''
  while (true) {
    const at = seen.indexOf(sentinel)
    const end = at === -1 ? -1 : seen.indexOf('\n', at)
    if (end !== -1) {
      return {
        output: seen.slice(0, at),
        exitCode: Number(seen.slice(at + sentinel.length, end)),
      }
    }
    const { value, done } = await output.next()
    if (done) throw new Error(`shell exited: ${JSON.stringify(await exited)}`)
    seen += value
  }
}

await run('FOO=hello')                      // state persists in the shell…
console.log(await run('echo "$FOO world"')) // …so later commands see it

shell.stdin.end() // EOF ends the session
console.log(await exited)
```

The LLM side of the loop is now trivial: hand `run()`'s output back to the
model, execute the next command it produces, and `kill()` — safe at any
time, even with `wait()` pending — when the session should die. On Windows
spawn `cmd` with `['/D', '/Q']` (or `pwsh`) instead of `/bin/sh`, framing
with `echo ${sentinel}%ERRORLEVEL%` (and per-command `2>&1`, since cmd has no
`exec`); the stream mechanics are identical.

Notes for long-lived children:

- These are pipes, not a PTY. Shells run non-interactively (no prompts, no
  job control), which is what a machine-driven loop wants; programs that
  insist on a terminal need a PTY layer, which guardrail does not provide.
- Backpressure is structural. A chunk is read only when you ask for one, so
  a child that outruns its consumer blocks on a full OS pipe (~64 KiB)
  instead of growing host memory. The reverse also holds: if you pipe a
  stream, read it — a child blocked on a full pipe never exits, so `wait()`
  without a reader deadlocks exactly like `child_process`.
- To cap a hostile child's output, count bytes as you read and kill on
  overrun:

  ```js
  let bytes = 0
  for await (const chunk of child.stdout) {
    bytes += chunk.length
    if (bytes > LIMIT) {
      child.kill()
      break
    }
    consume(chunk)
  }
  ```

- Each piped stream (and each pending `wait()`) is serviced by a dedicated
  native thread rather than Node's small libuv threadpool, so idle
  persistent shells do not starve `fs`/`dns` work in the host process.

## Linux Setup Guide

This section is Linux-specific. It was tested on Fedora Linux 44 with kernel
7.0.8 x86_64, Node 26.1.0, pnpm 11.15.1, Cargo 1.97.1, Go 1.26.5, Git 2.55.0,
jj 0.41.0, and GitHub CLI 2.94.0.

Guardrail is intentionally literal: the child sees only the filesystem,
network, resource limits, working directory, and environment you declare.
There is no inherited environment fallback.

### Baseline Policy

Start with one writable workspace root, one writable temp root, and read/execute
access to the system runtime:

```js
import { mkdir } from 'node:fs/promises'

await mkdir(workRoot, { recursive: true })
await mkdir(tmpRoot, { recursive: true })
await mkdir(`${workRoot}/home`, { recursive: true })
await mkdir(`${workRoot}/xdg-cache`, { recursive: true })
await mkdir(`${workRoot}/xdg-config`, { recursive: true })

const xdgCache = `${workRoot}/xdg-cache`
const xdgConfig = `${workRoot}/xdg-config`

const fs = [
  // Dynamic binaries, shells, system CLIs, libc, certificates, and locale data.
  { kind: 'read-allow', path: '/usr' },
  { kind: 'execute-allow', path: '/usr' },

  // Common runtime reads. Keep only paths that exist on your distribution.
  { kind: 'read-allow', path: '/etc' },
  { kind: 'read-allow', path: '/run' }, // DNS config may resolve here.
  { kind: 'read-allow', path: '/proc' },
  { kind: 'read-allow', path: '/sys' },
  { kind: 'read-allow', path: '/dev/urandom' },
  { kind: 'read-allow', path: '/dev/random' },
  { kind: 'read-allow', path: '/dev/null' },
  { kind: 'write-allow', path: '/dev/null' },

  // Your controlled area.
  { kind: 'read-allow', path: workRoot },
  { kind: 'write-allow', path: workRoot },
  { kind: 'execute-allow', path: workRoot },
  { kind: 'read-allow', path: tmpRoot },
  { kind: 'write-allow', path: tmpRoot },
  { kind: 'execute-allow', path: tmpRoot },
]

const env = {
  PATH: '/usr/bin:/bin',
  HOME: `${workRoot}/home`,
  TMPDIR: tmpRoot,
  LANG: 'C.UTF-8',
  LC_ALL: 'C.UTF-8',
}
```

Notes:

- Create every path you put in `fs` before calling `Sandbox.build()`. On Linux,
  Guardrail canonicalizes rule paths while building the Landlock policy, so a
  missing workspace, cache, or temp directory fails closed before the child is
  spawned.
- `execute-allow` does not imply `read-allow`. Most dynamic binaries need both
  for the executable, dynamic loader, and shared libraries.
- `write-allow` does not imply `read-allow`.
- Keep writable tool caches inside your controlled roots. Do not point
  `CARGO_HOME`, `GOCACHE`, `GOMODCACHE`, `PNPM_HOME`, npm cache, or XDG cache at
  your real home directory unless you intentionally want the sandboxed command
  to read or mutate those paths.
- Avoid overlapping writable grants unless you need a later deny/allow
  exception. A single writable parent such as `workRoot` is easier to reason
  about than separate writable grants for every child directory.
- To consume a command's output from the host, spawn it with
  `stdout: 'pipe'` / `stderr: 'pipe'` and read the returned Node streams
  (`await text(child.stdout)` from `node:stream/consumers` for exec-style
  collection). When the child is not fully trusted, count bytes as you read
  and `kill()` past a limit. For very large logs, redirecting into a file
  under `workRoot` remains cheaper than collecting in memory.

### Deny Rules and Their Limits

Landlock rules are additive grants, so a deny beneath an allowed parent cannot
be expressed as a Landlock rule. Guardrail enforces those boundaries with a
second layer instead: the allowed parent is granted wholesale, and each deny is
overmounted inside the child's private mount namespace — an empty read-only
filesystem for `read-deny`, a read-only or `noexec` bind for `write-deny` and
`execute-deny`. This is why entries created after `Sandbox.build()` still follow
the policy.

One policy shape has no faithful encoding on Linux, and `Sandbox.build()` (or
one-shot `spawn()`) throws rather than approximating it: denying read while
write or execute stays allowed. A hidden path cannot also be writable, so deny
the other rights on it too, or move it out of the read-denied subtree.

**Directories on the way to a policy path are held in place.** Masks and grants
are bound to the directory they were compiled against, not to its name, so
nothing can be redirected while a sandbox is alive. But the sandbox is not
alive forever, and a rename outlives it: a child that can rename a directory on
the way to a policy path may move it aside, leave a decoy at the old name, and
wait for the next run to compile the same policy against the rewritten tree —
protecting the decoy while the real data sits beside it under the surrounding
allow rule. So each directory the child could rename on the way to a policy
path is bound over itself. It keeps every right it had, but renaming a mount
point fails with `EBUSY`:

```js
// `vault` stays writable, and cannot be moved aside
{ kind: 'write-allow',  path: workRoot }
{ kind: 'write-deny',   path: `${workRoot}/vault/locked` }
```

A held directory is a mount boundary: the child cannot remove it, and renaming
or hard-linking a file across it fails with `EXDEV`, which tools such as `mv`
answer by copying. A deny rule directly beneath the writable root holds nothing
further, and neither does a policy that grants no write.

Rule paths are resolved once, when the sandbox is built. Replacing a policy
path afterwards does not re-point the policy — the sandbox keeps confining what
it validated — and a spawn whose denied path stopped naming that directory is
refused instead of confining the wrong one. Rebuild the sandbox to follow a
path you replaced deliberately.

### Coreutils

For tools such as `ls`, `cat`, and `grep`, the baseline policy is enough when
the target files live under `workRoot`:

```js
const sandbox = await Sandbox.build({
  fs,
  env,
  network: 'deny',
})

await sandbox.spawn('/usr/bin/grep', ['-q', 'needle', 'alpha.txt'], {
  cwd: `${workRoot}/coreutils-demo`,
}).wait()
```

### Cargo

Use the real Rust sysroot as read/execute input, but put Cargo state and build
artifacts under the sandbox workspace:

```js
const rustSysroot = '/home/me/.rustup/toolchains/stable-x86_64-unknown-linux-gnu'
const cargoHome = `${workRoot}/cargo-home`
const targetDir = `${workRoot}/rust-project/target`

const cargoSandbox = await Sandbox.build({
  fs: [
    ...fs,
    { kind: 'read-allow', path: rustSysroot },
    { kind: 'execute-allow', path: rustSysroot },
    { kind: 'read-allow', path: cargoHome },
    { kind: 'write-allow', path: cargoHome },
    { kind: 'execute-allow', path: cargoHome },
  ],
  env: {
    ...env,
    PATH: `${rustSysroot}/bin:/usr/bin:/bin`,
    CARGO_HOME: cargoHome,
    CARGO_TARGET_DIR: targetDir,
    CARGO_TERM_COLOR: 'never',
  },
  network: 'deny',
})

await cargoSandbox.spawn(`${rustSysroot}/bin/cargo`, ['build', '--offline'], {
  cwd: `${workRoot}/rust-project`,
}).wait()
```

Tested result: a dependency-free Rust binary builds successfully with
`cargo build --offline`, and `cargo fetch` into a fresh `CARGO_HOME` (sparse
index plus crate downloads) completes with `network: 'outbound-only'`.

### pnpm

pnpm needs read/execute access to the pnpm installation plus writable project,
store, npm cache, XDG cache/config, home, and temp paths. Registry downloads
work with `network: 'outbound-only'`.

```js
const pnpmHome = '/home/me/.local/share/pnpm'
const pnpmStore = `${workRoot}/pnpm-store`
const pnpmCache = `${workRoot}/pnpm-cache`
const xdgCache = `${workRoot}/xdg-cache`
const xdgConfig = `${workRoot}/xdg-config`

const pnpmSandbox = await Sandbox.build({
  fs: [
    ...fs,
    { kind: 'read-allow', path: pnpmHome },
    { kind: 'execute-allow', path: pnpmHome },
    { kind: 'read-allow', path: pnpmStore },
    { kind: 'write-allow', path: pnpmStore },
    { kind: 'execute-allow', path: pnpmStore },
    { kind: 'read-allow', path: pnpmCache },
    { kind: 'write-allow', path: pnpmCache },
    { kind: 'execute-allow', path: pnpmCache },
    { kind: 'read-allow', path: xdgCache },
    { kind: 'write-allow', path: xdgCache },
    { kind: 'execute-allow', path: xdgCache },
    { kind: 'read-allow', path: xdgConfig },
    { kind: 'write-allow', path: xdgConfig },
    { kind: 'execute-allow', path: xdgConfig },
  ],
  env: {
    ...env,
    PATH: `${pnpmHome}/bin:/usr/bin:/bin`,
    PNPM_HOME: pnpmHome,
    npm_config_cache: pnpmCache,
    npm_config_update_notifier: 'false',
    XDG_CACHE_HOME: xdgCache,
    XDG_CONFIG_HOME: xdgConfig,
    CI: '1',
  },
  network: 'outbound-only',
})

await pnpmSandbox.spawn(
  `${pnpmHome}/bin/pnpm`,
  ['add', 'is-number@7.0.0', '--store-dir', pnpmStore],
  { cwd: `${workRoot}/node-project` },
).wait()
```

Tested result: `pnpm add is-number@7.0.0` completed successfully.

### Go

Use `/usr/bin/go` or the resolved Go binary, grant read/execute access to
`GOROOT`, and keep all writable Go state in the sandbox workspace:

```js
const goRoot = '/usr/lib/golang'
const goPath = `${workRoot}/go-path`
const goCache = `${workRoot}/go-cache`
const goModCache = `${workRoot}/go-mod-cache`

const goSandbox = await Sandbox.build({
  fs: [
    ...fs,
    { kind: 'read-allow', path: goRoot },
    { kind: 'execute-allow', path: goRoot },
    { kind: 'read-allow', path: goPath },
    { kind: 'write-allow', path: goPath },
    { kind: 'execute-allow', path: goPath },
    { kind: 'read-allow', path: goCache },
    { kind: 'write-allow', path: goCache },
    { kind: 'execute-allow', path: goCache },
    { kind: 'read-allow', path: goModCache },
    { kind: 'write-allow', path: goModCache },
    { kind: 'execute-allow', path: goModCache },
  ],
  env: {
    ...env,
    GOROOT: goRoot,
    GOPATH: goPath,
    GOCACHE: goCache,
    GOMODCACHE: goModCache,
    GOTOOLCHAIN: 'local',
  },
  network: 'deny',
})

await goSandbox.spawn('/usr/bin/go', ['build', './...'], {
  cwd: `${workRoot}/go-project`,
}).wait()
```

Tested result: `go build ./...` completed successfully for a local module with
no external downloads.

### Git

Git works with the baseline policy plus a writable config home. Keep repository
contents under `workRoot`.

```js
const gitSandbox = await Sandbox.build({
  fs: [
    ...fs,
    { kind: 'read-allow', path: xdgConfig },
    { kind: 'write-allow', path: xdgConfig },
    { kind: 'execute-allow', path: xdgConfig },
  ],
  env: {
    ...env,
    XDG_CONFIG_HOME: xdgConfig,
  },
  network: 'deny',
})

await gitSandbox.spawn('/usr/bin/git', ['init'], {
  cwd: `${workRoot}/repo`,
}).wait()
await gitSandbox.spawn('/usr/bin/git', ['status', '--short'], {
  cwd: `${workRoot}/repo`,
}).wait()
```

Tested result: `git init` and `git status --short` completed successfully.

### jj

jj works when its binary is readable/executable and the repository and config
home are writable inside `workRoot`. Pass `--ignore-working-copy` only when you
specifically want inspection without updating jj's working-copy snapshot:

```js
const jjBin = '/home/me/.cargo/bin/jj'

const jjSandbox = await Sandbox.build({
  fs: [
    ...fs,
    { kind: 'read-allow', path: '/home/me/.cargo/bin' },
    { kind: 'execute-allow', path: '/home/me/.cargo/bin' },
    { kind: 'read-allow', path: xdgConfig },
    { kind: 'write-allow', path: xdgConfig },
    { kind: 'execute-allow', path: xdgConfig },
  ],
  env: {
    ...env,
    PATH: `/home/me/.cargo/bin:/usr/bin:/bin`,
    XDG_CONFIG_HOME: xdgConfig,
  },
  network: 'deny',
})

await jjSandbox.spawn(jjBin, ['git', 'init', '--colocate'], {
  cwd: `${workRoot}/repo`,
}).wait()
await jjSandbox.spawn(jjBin, ['status'], {
  cwd: `${workRoot}/repo`,
}).wait()
```

Tested result: `jj git init --colocate`, normal `jj status` with a new file to
snapshot, `jj log`, and `jj root` completed successfully.

### GitHub CLI (`gh`)

For local commands such as `gh --version`, the baseline policy plus writable
home/XDG cache/config paths is enough. API calls need outbound network.

```js
const ghSandbox = await Sandbox.build({
  fs: [
    ...fs,
    { kind: 'read-allow', path: xdgCache },
    { kind: 'write-allow', path: xdgCache },
    { kind: 'execute-allow', path: xdgCache },
    { kind: 'read-allow', path: xdgConfig },
    { kind: 'write-allow', path: xdgConfig },
    { kind: 'execute-allow', path: xdgConfig },
  ],
  env: {
    ...env,
    XDG_CACHE_HOME: xdgCache,
    XDG_CONFIG_HOME: xdgConfig,
    // Add GH_TOKEN here if you want authenticated API calls.
  },
  network: 'outbound-only',
})

await ghSandbox.spawn('/usr/bin/gh', ['api', 'rate_limit', '--jq', '.resources.core.limit'], {
  cwd: workRoot,
}).wait()
```

Tested result: `gh --version` completed with `network: 'deny'`, and
`gh api rate_limit --jq .resources.core.limit` completed with
`network: 'outbound-only'`.

## macOS Setup Guide

This section is macOS-specific. It was tested on Darwin 24.6.0 arm64 with Node
24.15.0, pnpm 11.7.0, Cargo 1.96.0, Go 1.26.4, Git 2.53.0, jj 0.43.0, and
GitHub CLI 2.96.0.

macOS uses Seatbelt profiles. Guardrail still generates a `(deny default)`
profile from your `fs` and `network` options, but macOS
developer tools also need a few runtime operations that are not filesystem
paths. Use `darwinSandboxProfiles` to import those explicit `.sb` grants.

### Imported Profiles Are Authoritative

Treat every imported profile as trusted sandbox policy. Guardrail emits imports
before its generated `(deny default)`, `fs`, and `network` rules. An imported
`allow` can therefore grant access absent from the portable options, including
filesystem paths not listed in `fs`; the generated rules do not narrow or
revoke that access.

Audit every rule and transitive import. Prefer `fs` for filesystem access and
keep custom profiles limited to narrow runtime grants such as specific sysctls
and Mach lookups. A broad built-in profile can import additional broad policy,
so re-audit it on every macOS release you support.

### Built-in Profile Choice

Use Apple's built-in `dyld-support.sb` as the first imported profile:

```js
const darwinRuntimeProfile =
  '/System/Library/Sandbox/Profiles/dyld-support.sb'
```

This was the narrowest useful built-in preset found under
`/System/Library/Sandbox/Profiles`: it let a dynamically linked `/usr/bin/true`
run when paired with explicit Guardrail read/execute grants. `bsd.sb` also ran
that probe, but imports `system.sb` and grants a much broader set of system
reads, sysctls, IPC, and Mach lookups. `application.sb` and `container.sb`
expect Apple app-sandbox parameters that Guardrail does not provide, and failed
as imports in this setup.

Apple marks these system profiles as private interface, so treat the path as a
tested macOS baseline, not a stable public API. Re-test it on each macOS release
you support.

### Baseline Policy

Start with one writable workspace root, one writable temp root, explicit system
runtime reads, and `dyld-support.sb`:

```js
import { mkdir, writeFile } from 'node:fs/promises'

const profileRoot = `${workRoot}-profiles`

await mkdir(workRoot, { recursive: true })
await mkdir(tmpRoot, { recursive: true })
await mkdir(profileRoot, { recursive: true })
await mkdir(`${workRoot}/home`, { recursive: true })
await mkdir(`${workRoot}/xdg-cache`, { recursive: true })
await mkdir(`${workRoot}/xdg-config`, { recursive: true })

const xdgCache = `${workRoot}/xdg-cache`
const xdgConfig = `${workRoot}/xdg-config`
const darwinRuntimeProfile =
  '/System/Library/Sandbox/Profiles/dyld-support.sb'

const fs = [
  // Shells, system CLIs, dyld/libSystem, frameworks, certificates, and DNS.
  { kind: 'read-allow', path: '/bin' },
  { kind: 'execute-allow', path: '/bin' },
  { kind: 'read-allow', path: '/usr/bin' },
  { kind: 'execute-allow', path: '/usr/bin' },
  { kind: 'read-allow', path: '/usr/lib' },
  { kind: 'execute-allow', path: '/usr/lib' },
  { kind: 'read-allow', path: '/System' },
  { kind: 'execute-allow', path: '/System' },
  { kind: 'read-allow', path: '/etc' },
  { kind: 'read-allow', path: '/private/etc' },
  { kind: 'read-allow', path: '/dev/urandom' },
  { kind: 'read-allow', path: '/dev/random' },
  { kind: 'read-allow', path: '/dev/null' },
  { kind: 'write-allow', path: '/dev/null' },

  // Your controlled area.
  { kind: 'read-allow', path: workRoot },
  { kind: 'write-allow', path: workRoot },
  { kind: 'execute-allow', path: workRoot },
  { kind: 'read-allow', path: tmpRoot },
  { kind: 'write-allow', path: tmpRoot },
  { kind: 'execute-allow', path: tmpRoot },
]

const env = {
  PATH: '/usr/bin:/bin',
  HOME: `${workRoot}/home`,
  TMPDIR: tmpRoot,
  LANG: 'C.UTF-8',
  LC_ALL: 'C.UTF-8',
}
```

Notes:

- Use real macOS paths. `/tmp` is normally a symlink to `/private/tmp`; using a
  resolved `workRoot` and `tmpRoot` makes the profile easier to reason about.
- Create every workspace, profile, home, cache, config, and temp directory
  before calling `Sandbox.build()`. Missing imported `.sb` paths fail while
  building the backend.
- Keep imported `.sb` files outside any path the child can write. The backend
  validates imports during `Sandbox.build()`, but Seatbelt still imports by path
  when each child applies the profile.
- Imported profiles are not constrained by `fs` or `network`. An imported
  `allow` remains authoritative even when the portable options omit or deny the
  same access.
- Keep mutable tool state under `workRoot`. Do not point `HOME`, `CARGO_HOME`,
  `GOCACHE`, `GOMODCACHE`, `PNPM_HOME`, npm cache, or XDG cache/config at your
  real home directory unless you want the sandboxed tool to read or mutate it.
- `network: 'outbound-only'` is enough for HTTPS client requests on macOS in
  these tests. Use `network: 'full'` only for tools that need inbound sockets.
- Seatbelt starts from `(deny default)`, so Mach lookups and POSIX/SysV IPC
  need explicit imported `.sb` grants.
  Note that `network: 'outbound-only'` and `'full'` also permit connecting to
  local Unix-domain sockets — Seatbelt treats those as network operations.

### Developer Tool Profile

Many developer tools fork helper processes and query sysctls. `dyld-support.sb`
alone was enough for `grep`, but Cargo aborted with `SIGABRT` and pnpm exited
128 without the extra profile below.

Create this small profile in a non-writable setup area and import it after
`dyld-support.sb` for Cargo, pnpm, Go, Git, jj, and `gh`:

```js
const devToolsProfile = `${profileRoot}/guardrail-dev-tools.sb`

await writeFile(
  devToolsProfile,
  `(version 1)
(allow process-fork)
(allow signal (target self) (target children))
(allow sysctl-read)
(allow file-read-metadata)
(allow file-test-existence)
`,
)

const darwinDeveloperProfiles = [darwinRuntimeProfile, devToolsProfile]
```

This is intentionally literal. If `allow sysctl-read` is too broad for your
threat model, replace it with the exact `(sysctl-name "...")` grants your
workload needs after tracing failures on your target macOS version.

### Coreutils

For tools such as `ls`, `cat`, and `grep`, the baseline policy plus
`dyld-support.sb` is enough when target files live under `workRoot`:

```js
const sandbox = await Sandbox.build({
  fs,
  env,
  network: 'deny',
  darwinSandboxProfiles: [darwinRuntimeProfile],
})

await sandbox.spawn('/usr/bin/grep', ['-q', 'needle', 'alpha.txt'], {
  cwd: `${workRoot}/coreutils-demo`,
}).wait()
```

Tested result: `grep -q needle alpha.txt` completed successfully.

### Cargo

Use the real Rust sysroot as read/execute input, grant the Xcode or Command
Line Tools developer directory for the linker and SDK, and keep Cargo state and
build artifacts under the sandbox workspace:

```js
const rustSysroot =
  '/Users/me/.rustup/toolchains/stable-aarch64-apple-darwin'
const xcodeDeveloperDir = '/Applications/Xcode.app/Contents/Developer'
const sdkRoot =
  `${xcodeDeveloperDir}/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk`
const clang =
  `${xcodeDeveloperDir}/Toolchains/XcodeDefault.xctoolchain/usr/bin/clang`
const rustTriple = 'aarch64-apple-darwin' // x86_64-apple-darwin on Intel Macs.
const cargoHome = `${workRoot}/cargo-home`
const targetDir = `${workRoot}/rust-project/target`

const cargoSandbox = await Sandbox.build({
  fs: [
    ...fs,
    { kind: 'read-allow', path: rustSysroot },
    { kind: 'execute-allow', path: rustSysroot },
    { kind: 'read-allow', path: xcodeDeveloperDir },
    { kind: 'execute-allow', path: xcodeDeveloperDir },
    { kind: 'read-allow', path: cargoHome },
    { kind: 'write-allow', path: cargoHome },
    { kind: 'execute-allow', path: cargoHome },
  ],
  env: {
    ...env,
    PATH: `${rustSysroot}/bin:/usr/bin:/bin`,
    CARGO_HOME: cargoHome,
    CARGO_TARGET_DIR: targetDir,
    CARGO_TERM_COLOR: 'never',
    RUSTUP_TOOLCHAIN: 'stable-aarch64-apple-darwin',
    SDKROOT: sdkRoot,
    [`CARGO_TARGET_${rustTriple.toUpperCase().replaceAll('-', '_')}_LINKER`]:
      clang,
  },
  network: 'deny',
  darwinSandboxProfiles: darwinDeveloperProfiles,
})

await cargoSandbox.spawn(`${rustSysroot}/bin/cargo`, ['build', '--offline'], {
  cwd: `${workRoot}/rust-project`,
}).wait()
```

Tested result: a dependency-free Rust binary built successfully with
`cargo build --offline`.

### pnpm

pnpm needs read/execute access to the pnpm installation and to the Node runtime
it executes, plus writable project, store, npm cache, XDG cache/config, home,
and temp paths. Package downloads worked with `network: 'outbound-only'`.

```js
const nodeRoot = '/Users/me/.nvm/versions/node/v24.15.0'
const pnpmRoot = '/Users/me/Library/pnpm'
const pnpmStore = `${workRoot}/pnpm-store`
const pnpmCache = `${workRoot}/pnpm-cache`
const pnpmHome = `${workRoot}/pnpm-home`

await mkdir(pnpmHome, { recursive: true })

const pnpmSandbox = await Sandbox.build({
  fs: [
    ...fs,
    { kind: 'read-allow', path: nodeRoot },
    { kind: 'execute-allow', path: nodeRoot },
    { kind: 'read-allow', path: pnpmRoot },
    { kind: 'execute-allow', path: pnpmRoot },
    { kind: 'read-allow', path: pnpmStore },
    { kind: 'write-allow', path: pnpmStore },
    { kind: 'execute-allow', path: pnpmStore },
    { kind: 'read-allow', path: pnpmCache },
    { kind: 'write-allow', path: pnpmCache },
    { kind: 'execute-allow', path: pnpmCache },
    { kind: 'read-allow', path: xdgCache },
    { kind: 'write-allow', path: xdgCache },
    { kind: 'execute-allow', path: xdgCache },
    { kind: 'read-allow', path: xdgConfig },
    { kind: 'write-allow', path: xdgConfig },
    { kind: 'execute-allow', path: xdgConfig },
  ],
  env: {
    ...env,
    PATH: `${pnpmRoot}/bin:/usr/bin:/bin`,
    PNPM_HOME: pnpmHome,
    npm_config_cache: pnpmCache,
    npm_config_update_notifier: 'false',
    XDG_CACHE_HOME: xdgCache,
    XDG_CONFIG_HOME: xdgConfig,
    CI: '1',
  },
  network: 'outbound-only',
  darwinSandboxProfiles: darwinDeveloperProfiles,
})

await pnpmSandbox.spawn(
  `${pnpmRoot}/bin/pnpm`,
  ['add', 'is-number@7.0.0', '--store-dir', pnpmStore],
  { cwd: `${workRoot}/node-project` },
).wait()
```

Tested result: `pnpm add is-number@7.0.0` and
`pnpm add left-pad@1.3.0` completed successfully with
`network: 'outbound-only'`.

### Go

Grant read/execute access to `GOROOT`, keep writable Go state in the sandbox
workspace, and set `GOTOOLCHAIN: 'local'` so Go does not try to download a
different toolchain. The example below disables cgo; if you enable cgo, also
grant the Xcode developer directory and SDK as in the Cargo section.

```js
const goRoot = '/usr/local/go' // or /opt/homebrew/opt/go/libexec
const goPath = `${workRoot}/go-path`
const goCache = `${workRoot}/go-cache`
const goModCache = `${workRoot}/go-mod-cache`

const goSandbox = await Sandbox.build({
  fs: [
    ...fs,
    { kind: 'read-allow', path: goRoot },
    { kind: 'execute-allow', path: goRoot },
    { kind: 'read-allow', path: goPath },
    { kind: 'write-allow', path: goPath },
    { kind: 'execute-allow', path: goPath },
    { kind: 'read-allow', path: goCache },
    { kind: 'write-allow', path: goCache },
    { kind: 'execute-allow', path: goCache },
    { kind: 'read-allow', path: goModCache },
    { kind: 'write-allow', path: goModCache },
    { kind: 'execute-allow', path: goModCache },
  ],
  env: {
    ...env,
    PATH: `${goRoot}/bin:/usr/bin:/bin`,
    GOROOT: goRoot,
    GOPATH: goPath,
    GOCACHE: goCache,
    GOMODCACHE: goModCache,
    GOTOOLCHAIN: 'local',
    CGO_ENABLED: '0',
  },
  network: 'deny',
  darwinSandboxProfiles: darwinDeveloperProfiles,
})

await goSandbox.spawn(`${goRoot}/bin/go`, ['build', './...'], {
  cwd: `${workRoot}/go-project`,
}).wait()
```

Tested result: `go build ./...` completed successfully for a local module with
no external downloads.

### Git

Git works with the baseline policy, the developer tool profile, a readable
Git installation, and writable config/cache paths. Keep repository contents
under `workRoot`.

```js
const gitRoot = '/opt/homebrew/opt/git' // or another resolved Git install root.
const gitBin = `${gitRoot}/bin/git`

const gitSandbox = await Sandbox.build({
  fs: [
    ...fs,
    { kind: 'read-allow', path: gitRoot },
    { kind: 'execute-allow', path: gitRoot },
    { kind: 'read-allow', path: xdgConfig },
    { kind: 'write-allow', path: xdgConfig },
    { kind: 'execute-allow', path: xdgConfig },
  ],
  env: {
    ...env,
    PATH: `${gitRoot}/bin:/usr/bin:/bin`,
    XDG_CONFIG_HOME: xdgConfig,
  },
  network: 'deny',
  darwinSandboxProfiles: darwinDeveloperProfiles,
})

await gitSandbox.spawn(gitBin, ['init'], {
  cwd: `${workRoot}/repo`,
}).wait()
await gitSandbox.spawn(gitBin, ['status', '--short'], {
  cwd: `${workRoot}/repo`,
}).wait()
```

Tested result: `git init` and `git status --short` completed successfully.

### jj

jj works with the same developer tool profile. Keep jj config in the sandbox or
pass identity with `--config` for commands that create commits. For prompt-like
read-only status, pass `--ignore-working-copy` so jj does not snapshot the
working copy.

```js
const jjRoot = '/Users/me/.cargo'
const jjBin = `${jjRoot}/bin/jj`
const jjConfig = [
  '--config',
  'user.name="Guardrail"',
  '--config',
  'user.email="guardrail@example.invalid"',
]

const jjSandbox = await Sandbox.build({
  fs: [
    ...fs,
    { kind: 'read-allow', path: jjRoot },
    { kind: 'execute-allow', path: jjRoot },
    { kind: 'read-allow', path: xdgConfig },
    { kind: 'write-allow', path: xdgConfig },
    { kind: 'execute-allow', path: xdgConfig },
  ],
  env: {
    ...env,
    PATH: `${jjRoot}/bin:/usr/bin:/bin`,
    XDG_CONFIG_HOME: xdgConfig,
  },
  network: 'deny',
  darwinSandboxProfiles: darwinDeveloperProfiles,
})

await jjSandbox.spawn(jjBin, [...jjConfig, 'git', 'init', '--colocate'], {
  cwd: `${workRoot}/jj-repo`,
}).wait()
await jjSandbox.spawn(
  jjBin,
  [...jjConfig, '--ignore-working-copy', 'status'],
  { cwd: `${workRoot}/jj-repo` },
).wait()
await jjSandbox.spawn(
  jjBin,
  [...jjConfig, '--ignore-working-copy', '--no-pager', 'log'],
  { cwd: `${workRoot}/jj-repo` },
).wait()
```

Tested result: `jj git init --colocate`, `jj --ignore-working-copy status`, and
`jj --ignore-working-copy --no-pager log` completed successfully.

### GitHub CLI (`gh`)

Local commands such as `gh --version` work with `network: 'deny'`. API calls
need `network: 'outbound-only'` and a `GH_TOKEN` or existing credentials inside
the sandboxed environment; otherwise `gh api` exits before making the request.

```js
const ghRoot = '/opt/homebrew/opt/gh'
const ghBin = `${ghRoot}/bin/gh`
const ghEnv = {
  ...env,
  PATH: `${ghRoot}/bin:/usr/bin:/bin`,
  XDG_CACHE_HOME: xdgCache,
  XDG_CONFIG_HOME: xdgConfig,
}

if (process.env.GH_TOKEN) {
  ghEnv.GH_TOKEN = process.env.GH_TOKEN
}

const ghSandbox = await Sandbox.build({
  fs: [
    ...fs,
    { kind: 'read-allow', path: ghRoot },
    { kind: 'execute-allow', path: ghRoot },
    { kind: 'read-allow', path: xdgCache },
    { kind: 'write-allow', path: xdgCache },
    { kind: 'execute-allow', path: xdgCache },
    { kind: 'read-allow', path: xdgConfig },
    { kind: 'write-allow', path: xdgConfig },
    { kind: 'execute-allow', path: xdgConfig },
  ],
  env: ghEnv,
  network: 'outbound-only',
  darwinSandboxProfiles: darwinDeveloperProfiles,
})

await ghSandbox.spawn(
  ghBin,
  ['api', 'rate_limit', '--jq', '.resources.core.limit'],
  { cwd: workRoot },
).wait()
```

Tested result: `gh --version` completed successfully with `network: 'deny'`.
This test host had no `GH_TOKEN`, so `gh api rate_limit` exited with GitHub
CLI's authentication prompt both outside and inside Guardrail. The same macOS
policy and `network: 'outbound-only'` completed an HTTPS request to
`https://api.github.com/rate_limit` with `/usr/bin/curl`.

## Windows Setup Guide

This section is Windows-specific. It was tested on Windows 11 Pro 10.0.26200
x64 with Node 26.1.0, Git for Windows 2.55.0.3, jj 0.43.0, and Go 1.26.5, and
on Windows Server 2025 (10.0.26100) x64, as a standard user, with PowerShell
7.6.11, Git for Windows 2.56.1.2, and the .NET SDK 11.0.101.

On Windows the child runs in a Less-Privileged AppContainer inside a Job
Object. `fs` allow rules append additive, inheritable ACL grants to the paths
you list, for a capability that only children with that rule have; a deny rule
beneath such a path marks its tree, and the grant does not hold where the mark
is. Everything else is denied by the AppContainer itself.

Guardrail sets nothing on its own that a program may need besides: the
environment, a home directory, COM, and event tracing are all yours to give.
Read [Required Environment](#required-environment) before the first spawn.

A recent Windows 11 can make the sandbox itself, without the host setup and the
ACLs that the sections below are about: see
[Process Container](#process-container).

### Process Container

Windows 11 has a sandbox of its own since updates of August 2026: 24H2 from build
26100.9278, 25H2 from 26200.9278, 26H1 from 28000.2804, and 26H2. An app chooses
it with `windowsProcessContainer: true`, and can ask whether the computer has it.
Where it is missing, `Sandbox.build` and `spawn` fail; guardrail never falls back
to the other sandbox by itself.

```js
import { Sandbox, windowsProcessContainerSupported } from '@opticlm/guardrail'

const windowsProcessContainer = windowsProcessContainerSupported()
const sandbox = await Sandbox.build({
  fs, // read-allow with execute-allow for each path: works in both
  env,
  windowsProcessContainer,
  // PowerShell 7 needs it in the other sandbox. A process container takes
  // none of these options.
  windowsInstrumentation: !windowsProcessContainer,
})
```

Windows checks each access by path there, and permissions stay as they are. So a
large directory takes no longer than an empty one, a file that is moved in is
covered at once, no host setup is needed, and nothing is left on the computer.
Python works unpatched, `venv`, `pip`, and `pytest` included, which it does not in
the other sandbox.

- `fs` rules must come to one of three things for a path: read and execute, all
  three rights, or nothing. Anything else is an error that names the path. So put
  an `execute-allow` next to each `read-allow`, and to hide a directory beneath an
  allowed one, deny all three rights. The root of a drive cannot be made writable.
- Programs outside `C:\Windows` need a rule, and some in `C:\Program Files` too,
  such as Node.js: `read-allow` and `execute-allow` for their directory.
- The other `windows*` options are an error. COM and event tracing are always
  open to the child, and what Windows opens to every AppContainer needs no rule,
  such as most of `C:\Program Files`; a deny rule closes it.
- `env` must have `SystemRoot` and `LOCALAPPDATA`. For the rest,
  [Required Environment](#required-environment) applies: give the child a home of
  its own.
- With `network: 'deny'`, children can still talk to each other by loopback. With
  `'full'`, they can reach `127.0.0.1` of the host.
- Git Bash does not start here either.

Tested result: on Windows 11 25H2 (26200.10251, arm64, with arm64 and x64 builds
of guardrail), with and without administrator rights, `python -m venv`,
`pip install`, `pytest`, HTTPS from Python and from PowerShell 7, `git clone` and
`git commit`, and `npm install` completed. A denied directory and one without a
rule stayed closed. Commands in a project of 30,000 files started in 0.1 s, the
first one included.

### Required Environment

The child's environment is exactly `env`; nothing is inherited, and guardrail
adds nothing. These variables are a must:

| Variable | Value | Without it |
| --- | --- | --- |
| `SystemRoot` | the host's | Windows does not create the process: `ERROR_ENVVAR_NOT_FOUND` (203) |
| `LOCALAPPDATA` | the host's | the same. The child sees another value, because Windows points `LOCALAPPDATA`, `TEMP`, and `TMP` into the AppContainer's own directory |
| `USERPROFILE` | a directory of yours that the policy lets the child read and write | the same |
| `APPDATA`, `HOME` | `AppData\Roaming` in that directory, and the directory itself | programs that ask for them fail, or fall back to paths they cannot open |
| `PATH` | the directories of the programs to run, `C:\Windows\System32` among them | a bare program name is not found: only this `PATH` is searched |
| `PATHEXT` | the host's | PowerShell finds no program on `PATH` |

**Do not pass the host's own `USERPROFILE` and `APPDATA`.** They do not break
the spawn, but the child has no access to the real profile, and a program that
looks for its settings there gets "access denied", which many take for a fatal
error, git for one. Allowing the real profile instead would open every
credential in it. With a home of its own, the child
does not see the user's settings, credentials, and caches, and what it stores
stays in that directory: give it what it should have, such as a `.gitconfig`,
and keep the directory for as long as its state should last.

Some programs need more than the environment:

| Option | For |
| --- | --- |
| `windowsInstrumentation: true` | PowerShell 7, which crashes as it starts when it cannot register for event tracing |
| `windowsCom: true` | the .NET SDK's `dotnet` command |

### One-Time Host Setup

Some objects every real workload touches are not the user's to grant.
`guardrail-host-setup` opens them, once and elevated, to every sandbox of
guardrail and to nothing else:

- `NUL`. Without it `anything > nul` fails, and `git` and `go` abort at startup.
- The mount-point manager. Without it the real path of a file cannot be found
  (`std::fs::canonicalize`, `GetFinalPathNameByHandleW`), and git and jj exit
  with "could not determine current directory".
- The roots of fixed drives and `C:\Users`, to pass through but not to list.
  Tools look at every directory above the one they work in. The user's own
  directories above an allowed path get the same when a sandbox is built, which
  needs no elevation.
- Directories in `C:\Program Files` that every user can read and run, but whose
  installer closed them to sandboxes. The official one of Node.js does.

Ship the helper with your app, and give it the path of a file that exists for as
long as your app is installed:

```
guardrail-host-setup --check              # exit 0 = set up, 3 = not
guardrail-host-setup --install <app>      # elevated
guardrail-host-setup --uninstall <app>    # not elevated: for your uninstaller
guardrail-host-setup --remove             # elevated: now, whoever needs it
```

`--install` also copies the helper to `C:\Program Files\guardrail` and registers
a scheduled task that applies the setup again at each boot: Windows makes the
devices anew then, and programs may have been installed since. Every user can
start that task without elevation, to have it look right away:
`schtasks /Run /TN guardrail-host-setup`.

If the setup is missing, sandboxes still spawn, and only the features above
fail. `windowsHostSetupConfigured()` says from Node whether it is there.

### Removing Every Trace

What guardrail changes on a computer is in two places, and both can be undone:

- **The machine's part** is the setup above. The scheduled task takes it all
  back, itself included, when no `<app>` that it was installed for is left. So a
  deleted app costs nothing but the next boot, and other apps that use guardrail
  keep the setup.
- **The user's part** is what policies put on directories (see
  [Persistent ACLs](#persistent-acls)) and the AppContainer profiles. Guardrail
  lists it in `HKEY_CURRENT_USER\Software\guardrail`, and
  `cleanupWindowsUser()` removes all of it, the list included.

`guardrail-host-setup --uninstall <app>` does both: it cleans up for the user who
runs it, waits up to ten minutes for `<app>` to be gone for good, and starts the
task. Removing can take as long as granting did, and an uninstaller cannot
delete a program that runs. So have your uninstaller start a copy of the helper
from elsewhere, with a working directory outside the app's, and not wait for it.

A directory that was renamed after a policy was about it keeps its entries. They
open nothing: no program can have the capability they name except by a policy
for the former path.

### Persistent ACLs

The permissions a policy puts on your directories are persistent host state,
shared by every sandbox and process of this computer:

- Each rule has one entry in the permissions of its path, whichever sandbox it
  came from. The first sandbox with a rule rewrites the permissions of the
  whole tree beneath the path: for 18,000 files that took 3 seconds, and 14
  when Windows had not read them since it started. Every later sandbox with
  that rule finds the entry there, also when the rest of its policy is
  different.
- An entry opens nothing by itself. A child gets the access of its own
  sandbox's rules, and none that another sandbox was given.
- Entries are **not** removed when a sandbox or process exits. See
  [Removing Every Trace](#removing-every-trace).
- A file that was moved or hard-linked into a directory (package managers do
  that) keeps the permissions of where it was. `Sandbox.build` finds such files
  in the directories its policy lets the child write, and those it denies, and
  brings them under the rule, which takes about a tenth of a second for 8,000
  files. A sandbox that is already built does not see them until another one is,
  so build a sandbox anew for each session rather than keep one forever.
- A directory that is moved away keeps its entries too: a sandbox with a rule
  for its former path still reaches it where it is now.
- Changing the permissions of a path takes its owner or an administrator. An
  allowed path that this user may not change fails the build. With
  `windowsSkipUngranted: true` it stays closed instead, the rest of the policy
  holds, and `sandbox.windowsUngranted` lists the path with the reason.
- A deny rule that cannot be applied always fails the build. That includes one
  for a path that Windows opens to every AppContainer, such as those in
  `C:\Program Files`.

`windowsCacheNamespace` names the AppContainer profile the children run in.
Children of one namespace share the profile's directory, where Windows points
their `LOCALAPPDATA`, `TEMP`, and `TMP`, and see each other's named objects.
`cleanupWindowsNamespace(namespace?)` deletes the profile and that directory
once its children have ended.

### Baseline Policy

Windows itself lets every AppContainer read and run what is in `C:\Windows` and
in most of `C:\Program Files`, and the host setup opens the rest, so neither
needs a rule. Grant your workspace and the specific tool installations you need:

```js
import { mkdir } from 'node:fs/promises'

await mkdir(workRoot, { recursive: true })
await mkdir(`${workRoot}\\home\\AppData\\Roaming`, { recursive: true })
await mkdir(`${workRoot}\\tmp`, { recursive: true })

const fs = [
  { kind: 'read-allow', path: workRoot },
  { kind: 'write-allow', path: workRoot },
  { kind: 'execute-allow', path: workRoot },
]

// See Required Environment.
const env = {
  SystemRoot: process.env.SystemRoot,
  LOCALAPPDATA: process.env.LOCALAPPDATA,
  USERPROFILE: `${workRoot}\\home`,
  APPDATA: `${workRoot}\\home\\AppData\\Roaming`,
  HOME: `${workRoot}\\home`,
  PATH: `${process.env.SystemRoot}\\System32`,
  PATHEXT: process.env.PATHEXT,
}
```

Notes:

- `write-allow` includes delete and rename (`DELETE` is part of the write
  masks), and a `write-deny` denies deletion too. A write grant also carries
  `FILE_READ_ATTRIBUTES` — metadata only — because Windows file opens
  implicitly request it.
- Rules follow last-rule-wins in array order, including re-allowing a child
  beneath a denied directory.
- Granting a path for the first time rewrites DACLs across that whole tree.
  Grant the narrowest directory that works — never a large shared tree like a
  package-manager store root; the propagation is slow and briefly perturbs
  concurrent access to that tree.

### cmd

The baseline policy is enough for `cmd` built-ins and redirections inside
`workRoot`:

```js
const sandbox = await Sandbox.build({ fs, env, network: 'deny' })

await sandbox.spawn('cmd', ['/c', 'findstr needle alpha.txt'], {
  cwd: workRoot,
}).wait()
```

Tested result: `findstr`, `dir`, `echo … > nul`, and a
`echo … > a && ren a b && del b` one-liner completed successfully.

### PowerShell 7

PowerShell from its installer is in `C:\Program Files`, so it needs no rule. It
crashes as it starts unless it can register for event tracing, which takes
`windowsInstrumentation`. It runs programs such as `git` when `PATH` and
`PATHEXT` are set:

```js
const pwsh = `${process.env.ProgramFiles}\\PowerShell\\7\\pwsh.exe`

const pwshSandbox = await Sandbox.build({
  fs,
  env,
  network: 'deny',
  windowsInstrumentation: true,
})

await pwshSandbox.spawn(pwsh, ['-NoProfile', '-Command', 'Get-ChildItem'], {
  cwd: workRoot,
}).wait()
```

Tested result: commands, native programs, and `Invoke-WebRequest` (with
`network: 'outbound-only'`) completed successfully.

### .NET

The .NET SDK's `dotnet` command does not start without COM, which
`windowsCom: true` lets the child use. A child can then ask for services outside
the sandbox, each of which decides for itself whether it accepts a caller from
an AppContainer. Programs that were built with .NET, PowerShell among them, do
not need it.

Tested result: `dotnet new console` and `dotnet run` completed successfully.

### Git

Use the `git.exe` from Git for Windows' `mingw64\bin` and grant its
installation read/execute. `HOME` must point somewhere readable (the baseline
already does). Repository contents live under `workRoot`.

```js
const gitRoot = 'D:\\scoop\\apps\\git\\2.55.0.3'

const gitSandbox = await Sandbox.build({
  fs: [
    ...fs,
    { kind: 'read-allow', path: gitRoot },
    { kind: 'execute-allow', path: gitRoot },
  ],
  env: {
    ...env,
    PATH: `${gitRoot}\\mingw64\\bin;${process.env.SystemRoot}\\System32`,
  },
  network: 'deny',
})

await gitSandbox.spawn(`${gitRoot}\\mingw64\\bin\\git.exe`, ['init'], {
  cwd: `${workRoot}\\repo`,
}).wait()
```

Tested result: `git --version`, `git init`, and `git status` completed
successfully.

Limitation: binaries linked against the msys2 runtime — the `usr\bin` half of
Git for Windows (`bash.exe`, `sh.exe`, msys `pwd.exe`, …) — fail to initialize
(`0xC0000142`) under AppContainer, which may not create the shared directory of
that runtime. So Git Bash cannot run in a sandbox; use PowerShell or `cmd`.
`git.exe` itself is a mingw binary and unaffected, but git features that shell
out to `sh.exe`, such as shell hooks, do not work.

### jj

jj (pure Rust) needs its binary readable/executable and `HOME` writable for
config; everything else is the baseline:

```js
const jjRoot = 'D:\\scoop\\apps\\jj\\current'

const jjSandbox = await Sandbox.build({
  fs: [
    ...fs,
    { kind: 'read-allow', path: jjRoot },
    { kind: 'execute-allow', path: jjRoot },
  ],
  env,
  network: 'deny',
})

await jjSandbox.spawn(`${jjRoot}\\jj.exe`, ['git', 'init', 'repo'], {
  cwd: workRoot,
}).wait()
```

Tested result: `jj --version` and `jj git init` completed successfully.

### Go

Grant `GOROOT` read/execute and keep all writable Go state inside the
workspace:

```js
const goRoot = 'D:\\scoop\\apps\\go\\1.26.5'

const goSandbox = await Sandbox.build({
  fs: [
    ...fs,
    { kind: 'read-allow', path: goRoot },
    { kind: 'execute-allow', path: goRoot },
  ],
  env: {
    ...env,
    PATH: `${goRoot}\\bin;${process.env.SystemRoot}\\System32`,
    GOROOT: goRoot,
    GOPATH: `${workRoot}\\go-path`,
    GOCACHE: `${workRoot}\\go-cache`,
    GOTMPDIR: `${workRoot}\\tmp`,
    GOTOOLCHAIN: 'local',
  },
  network: 'deny',
})

await goSandbox.spawn(`${goRoot}\\bin\\go.exe`, ['build', '-o', 'out.exe', 'main.go'], {
  cwd: workRoot,
}).wait()
```

Tested result: `go version` and `go build` completed successfully.

### Known Limitations

- msys2-runtime binaries fail to start (see the Git section).
- Python 3.12.4 and later cannot make a private directory in a sandbox.
  `tempfile.mkdtemp` gives it permissions that name the user, but not the
  AppContainer, so the child cannot enter what it has just made. `pip install`,
  `python -m venv`, and building a package from source fail at that, and no
  policy can help: the permissions are Python's own choice. `uv venv`,
  `uv pip install` of wheels, and `python -m venv --without-pip` work. In a
  [process container](#process-container) all of it does.
- Standard streams are inherited by default. Set per-spawn `stdin`/`stdout`/
  `stderr` to `'pipe'` to expose Node `Writable`/`Readable` streams, or to
  `'ignore'` to connect the platform null device. `wait()` reports exit status
  only and does not buffer output; see
  [Streaming stdio for LLM tool loops](#streaming-stdio-for-llm-tool-loops).

## Auditing Denials

Guardrail does not collect or expose denial logs. It asks each platform's
kernel to record denials, so you can inspect them with the tools you already
run.

### Linux

Set `linuxAuditDenials: true` to ask the kernel to record the denials made by
Landlock and seccomp. Guardrail does not install audit rules, add a process
marker, or add a supplementary group.

Landlock post-`execve` records need Landlock ABI v7 (Linux 6.15) or newer.
The `LANDLOCK_ACCESS` record names the youngest Landlock domain that denied,
and its `denials=` total counts only denials for which that domain was the
youngest one that denied. A Landlock record has an accompanying `SYSCALL`
record only when the task has an audit context: auditing was enabled when the
task forked and no `-a never,task` rule matched. auditd 3.1.2 prints
Landlock's record types as `UNKNOWN[1423]` (access) and `UNKNOWN[1424]`
(domain), so query them by number:

```sh
sudo ausearch -m 1423,1424,SECCOMP --start recent
```

A write refused under a read-only grant in a `linuxAuditDenials` sandbox
produced these records (`exe` paths shortened, `PROCTITLE` records and the
second denial's `SYSCALL` record omitted; `exit=-13` is `EACCES`):

```text
type=UNKNOWN[1423] msg=audit(1795442357.466:23): domain=1c9475220 blockers=fs.read_file path="/etc/ld.so.cache" dev="vda" ino=835595
type=UNKNOWN[1424] msg=audit(1795442357.466:23): domain=1c9475220 status=allocated mode=enforcing pid=7839 uid=0 exe=".../audit_denials-3bc893ad4d9f8cc4" comm="logged_landlock"
type=SYSCALL msg=audit(1795442357.466:23): arch=c000003e syscall=257 success=no exit=-13 a0=ffffff9c a1=7fade26d038f a2=80000 a3=0 items=0 ppid=7791 pid=7839 auid=4294967295 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=(none) ses=4294967295 comm="guardrail-probe" exe=".../guardrail-probe" key=(null)
type=UNKNOWN[1423] msg=audit(1795442357.466:25): domain=1c9475220 blockers=fs.make_reg path="/tmp/.tmpEh6dex" dev="vda" ino=606617
type=UNKNOWN[1424] msg=audit(1795442357.518:33): domain=1c9475220 status=deallocated denials=3
```

`blockers=` names the access Landlock refused and `path=` the object. The
`status=allocated` record is written with a domain's first logged denial. Its
`pid` is the pid of the child `spawn` returned, because guardrail creates the
domain in the forked child before `execve`; its `exe` and `comm` are
therefore your host application's. Each spawn creates one Landlock domain
covering filesystem, network (`outbound-only` only), and IPC rules, so all
Landlock records for that spawn share one `domain=` id. Join the
`LANDLOCK_DOMAIN` record's `pid` to the `child.pid` returned by that spawn;
all access records carrying that `domain=` belong to it. The accompanying
`SYSCALL` record is conditional on the task's audit context, as described
above.

A socket of a denied address family produced this record:

```text
type=SECCOMP msg=audit(1795442357.466:22): auid=4294967295 uid=0 gid=0 ses=4294967295 pid=7836 comm="guardrail-probe" exe=".../guardrail-probe" sig=0 arch=c000003e syscall=41 compat=0 ip=0x7f261432c53b code=0x50000
```

`syscall=` names the refused call (`41` is `socket` on x86-64). `code=0x50000`
means the call failed with an errno; the kernel does not record which one.
`code=0x30000` is a trapped kernel-surface syscall, such as `syscall=165`
(`mount`), and an `ANOM_ABEND` record with `sig=31` follows when the process
dies of `SIGSYS`. SECCOMP records carry no `SYSCALL` record, so attribute them
by `pid` and `exe`. The highest-precedence seccomp action decides whether a
stacked filter denies; when filters return the same action, the newest filter
wins and its logging flag decides. `KILL` actions are always logged. The
filter that answers io_uring with `ENOSYS` — and answers `clone3` too below
Landlock ABI 12 — is never logged. On ABI 12+, the Landlock domain handles
namespace denials, including the namespace flags passed through `clone3`.

The kernel writes no seccomp records when it boots with `audit=0`, lacks
`CONFIG_AUDIT`, or the action is absent from
`kernel.seccomp.actions_logged`. Landlock and seccomp records are kernel
records, not a Guardrail log API.

Expect routine records. Under a narrow `fs` policy every spawn logs the
dynamic loader's read of `/etc/ld.so.cache` and a read of `/proc/<pid>/maps`.
Under `outbound-only`, the `AF_NETLINK` socket a glibc DNS lookup probes is
logged as a `socket` record. Even with the option off, the kernel records a
Landlock denial that happens before the sandboxed program starts, such as a
program the policy does not let execute (`blockers=fs.execute`).

Limits:

- A lookup inside a read-denied directory that has a re-allowed descendant
  returns `ENOENT` and is not caught by these rules.
- Mount-mask denials behind deny-under-allow rules are not recorded by
  Landlock or seccomp; their only observable channel is the in-band errno
  (`EACCES` or `EROFS`). When the host application runs as root, a read-denied
  file or directory beneath an allowed parent is hidden rather than refused:
  reading it succeeds and yields nothing, so no error is returned. The
  content does not leak.
- The audit queue drops records under load, so counting records gives a
  lower bound. A domain's `denials=` count is limited to denials where that
  domain was the youngest denying layer.
- A sandboxed process that adds its own Landlock domain or seccomp filter with
  logging off can keep a denial out of the Landlock and seccomp records, but
  only for an access its own layer also denies.

Tested result: kernel 6.18.44 x86_64 (Landlock ABI 7) with auditd and
`auditctl` 3.1.2. With `linuxAuditDenials: true`, the sandbox produced the
Landlock and seccomp records shown above. With the option off, post-`execve`
Landlock records and logged seccomp denials were absent; a Landlock denial
before `execve` completed remained possible. The kernel source behavior
described above was checked against Linux v7.4-rc4. A write refused under a
read-only grant in an audited sandbox produced this event (`exit=-13` is
`EACCES`; the `exe` path is shortened):

```text
type=SYSCALL msg=audit(1794788855.070:25): arch=c000003e syscall=257 success=no exit=-13 a0=ffffff9c a1=7ffd61f342e8 a2=80241 a3=1b6 items=1 ppid=1623 pid=1672 auid=4294967295 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=(none) ses=4294967295 comm="guardrail-probe" exe=".../guardrail-probe" key="guardrail"
type=CWD msg=audit(1794788855.070:25): cwd="/home/user/guardrail/crates/guardrail-linux"
type=PATH msg=audit(1794788855.070:25): item=0 name="/tmp/.tmptWc5AG/" inode=582106 dev=fe:00 mode=040755 ouid=0 ogid=0 rdev=00:00 nametype=PARENT cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid=0
```

### macOS

Nothing needs to be turned on. macOS writes Seatbelt denials to the unified
log, and guardrail tags each denial its generated profile makes. Every child
exposes a random `denialId` (null on Linux and Windows); the tag is the
last line of the denial's message:

- `guardrail:<id>:fs[N]`: the deny rule at index `N` of your `fs` array (counting
  from 0) refused the access. When several deny rules cover it, `N` is the
  last of them, as the last rule decides.
- `guardrail:<id>:default`: no allow rule matched. This covers a path `fs` does not
  grant, a connection `network` does not allow, and everything else Seatbelt
  denies by default, such as Mach lookups, IPC, and sysctl reads.

Read the log as an admin user; `sudo` is not needed:

```sh
log stream --style ndjson --predicate 'sender == "Sandbox" AND eventMessage CONTAINS "guardrail:<id>:"'
log show --last 5m --predicate 'sender == "Sandbox" AND eventMessage CONTAINS "guardrail:<id>:"'
```

The `sender` clause leaves out the `log` tool's own records, which quote the
predicate. Do not filter on the subsystem `com.apple.sandbox.reporting`
instead: `log show` prints it, but records in a live `log stream` carry no
subsystem, so the stream matches nothing. Because the tag is a line of its
own, a line-oriented filter
over the default or `compact` output sees the denial and its tag on separate
lines. With `--style ndjson` each denial is one record whose `eventMessage`
ends in `\nguardrail:…`.

- The id identifies the spawn but does not authenticate it. It is random and
  unique enough for concurrent attribution, not secret.
- A persistent shell is one spawn, so all commands inside it share one id;
  attribute individual commands by time.
- The kernel folds repeated denials into `N duplicate reports for Sandbox: …`
  records. These keep the tag, so counting records gives a lower bound.
- Denials made by rules in a `darwinSandboxProfiles` import carry no tag.
  Neither does Seatbelt's refusal to execute a setuid binary such as `sudo`
  or `ps`, which happens in every sandbox whatever the profile says; it is
  logged as `deny(1) forbidden-exec-sugid`.
- Expect routine records. The dynamic loader probes paths when every process
  starts, such as reading `/System/Volumes/Preboot/Cryptexes/OS` and writing
  `/dev/dtracehelper`. Unless your policy grants them, each spawn logs them as
  `guardrail:<id>:default`.

Tested result: macOS 15.8.2 and 26.7.2, arm64, through the Rust backend. A
probe ran under `fs` rules equivalent to `[{ kind: 'read-allow', path:
'/private/tmp/guardrail-demo' }, { kind: 'read-deny', path:
'/private/tmp/guardrail-demo/secret.txt' }, …]`, where the rest are the grants
the probe needs, plus an imported runtime profile. One spawn read
`secret.txt`, another a file outside every grant. `log show --style compact`
printed:

```text
2026-11-23 15:23:39.554 E  kernel[0:2ba7] [com.apple.sandbox.reporting:violation] Sandbox: guardrail-macos-probe(2866) deny(1) file-read-data /private/tmp/guardrail-demo/secret.txt
guardrail:0123456789abcdef0123456789abcdef:fs[1]
2026-11-23 15:23:39.569 E  kernel[0:2baa] [com.apple.sandbox.reporting:violation] Sandbox: guardrail-macos-probe(2867) deny(1) file-read-data /private/tmp/guardrail-outside.txt
guardrail:fedcba9876543210fedcba9876543210:default
```

## Platform Capability Matrix

Each option is enforced by a different mechanism per platform; an option
marked *ignored* is an honest no-op there.

| Option | Linux | macOS | Windows |
| --- | --- | --- | --- |
| `fs` | Landlock, plus mount masks for deny-under-allow boundaries; two policy shapes are refused at build time (see [Deny Rules and Their Limits](#deny-rules-and-their-limits)) | Seatbelt profile | AppContainer + additive ACL grants |
| `network` | seccomp socket-family filter — a denied family fails gracefully with `EAFNOSUPPORT`, so glibc DNS lookups (which probe an `AF_NETLINK` socket) keep working; ABI-gated Landlock TCP/UDP-bind restrictions for `outbound-only` | Seatbelt network rules | AppContainer capabilities |
| `memoryLimitMb`, `cpuTimeLimitSecs`, `maxProcesses` | `setrlimit` — per-process caps, not tree-wide budgets; `maxProcesses` is `RLIMIT_NPROC`, counted per real UID and not enforced for privileged users | `setrlimit` — same per-process semantics as Linux | Job Object — aggregate budget for the whole process tree |
| `env` | cleared, then set | cleared, then set | cleared, then set |
| `linuxUnixSockets` | Landlock ABI v9+ host pathname Unix-socket grants, independent of `fs`; ignored on older ABIs | ignored | ignored |
| `linuxUserNamespaces` | Landlock namespace permission on ABI 12+, seccomp fallback below ABI 12; mount machinery remains seccomp-trapped when denied. Set `'allow'` only when the child runs its own sandbox (Chromium/Electron, bubblewrap, rootless containers) | ignored — no equivalent unprivileged facility | ignored — no equivalent unprivileged facility |
| `linuxAuditDenials` | opt-in: Landlock (ABI v7+) and seccomp record their own denials in the kernel audit log; guardrail does not read the records or install audit rules (see [Auditing Denials](#auditing-denials)) | ignored | ignored |
| `darwinSandboxProfiles` | ignored | trusted `.sb` policy imports that can grant access absent from `fs`/`network` | ignored |
| `windowsCacheNamespace` | ignored | ignored | AppContainer profile the children run in |
| `windowsCom` | ignored | ignored | opt-in: children may use COM (`lpacCom` capability) |
| `windowsInstrumentation` | ignored | ignored | opt-in: children may register for event tracing (`lpacInstrumentation` capability) |
| `windowsSkipUngranted` | ignored | ignored | opt-in: allow rules this user cannot grant are skipped instead of failing the build |
| `windowsProcessContainer` | ignored | ignored | opt-in: Windows 11 makes the sandbox, which enforces `fs` and `network`; an error where it cannot (see [Process Container](#process-container)) |

Linux applies the following exact-runtime-ABI behavior:

| Landlock ABI | `outbound-only` TCP bind | Abstract Unix sockets | Signals | Host-created pathname Unix sockets | `outbound-only` UDP bind |
| --- | --- | --- | --- | --- | --- |
| v2-v3 | unsupported: `Sandbox.build()` / `spawn()` throws because explicit TCP bind cannot be denied | not scoped | not scoped | unrestricted; `linuxUnixSockets` entries ignored without validation | not reached: `outbound-only` is unsupported |
| v4-v5 | every explicit bind denied; `listen` on an unbound socket can still implicitly bind an ephemeral port | not scoped | not scoped | unrestricted; `linuxUnixSockets` entries ignored without validation | unrestricted |
| v6-v8 | same as v4-v5 | host-created sockets denied; same-domain sockets work | sending outside the sandbox domain denied | unrestricted; `linuxUnixSockets` entries ignored without validation | unrestricted |
| v9 | same as v4-v5 | same as v6-v8 | same as v6-v8 | denied by default; grant an existing socket path or hierarchy with `linuxUnixSockets` | unrestricted |
| v10+ | same as v4-v5 | same as v6-v8 | same as v6-v8 | same as v9 | fixed local ports denied; explicit port 0 and kernel-selected ephemeral binding allowed |

The unbound TCP listener is an intentional residual: Landlock mediates
explicit TCP `bind`, while `listen` can make the kernel choose a port without
an explicit bind. `io_uring` is network-coupled: its three syscalls return
`ENOSYS` under `deny` and `outbound-only`, and remain available under `full`
because ring-submitted socket operations bypass syscall filtering.

Separately from this ABI matrix, every Linux spawn always gets a fresh IPC
namespace, a private `/dev/mqueue` filesystem, and a private 64 MiB `/dev/shm`
tmpfs. Both mounts use `nosuid,nodev,noexec`. This is mandatory on every
Landlock ABI supported by Guardrail, not best effort.

On ABI v9+, `linuxUnixSockets` controls connection and explicit-recipient send
access only. It is independent of `fs`: read/write access to a socket path does
not grant connection access, and a socket grant does not grant filesystem
access. Grant paths are opened when each child is spawned, so they must exist
then. A trusted granted service can pass file descriptors with `SCM_RIGHTS`;
those descriptors carry their already-open access independently of `fs`.
Treat each socket grant as trust in the service and the capabilities it may
send. Unix sockets created inside the same sandbox domain remain reachable.
`ptrace` and `process_vm_*` also work for processes in the same or a nested
Landlock domain, while Landlock's implicit ptrace hierarchy denies inspection
of host processes in the parent domain on every supported ABI. This is
independent of ABI v6 signal scoping.

On Windows there is no configurable IPC option, but AppContainer baseline
isolation still applies. Access to a securable object requires both the normal
user/group side and the package/capability side of the child's token; effective
access is their intersection and remains subject to integrity level and other
policy. Some system resources deliberately grant regular AppContainers access,
often through `ALL APPLICATION PACKAGES`, so they remain potentially reachable.
Children sharing one `windowsCacheNamespace` share a package SID, so their named
objects and profile directory are not isolated from each other.

## API Notes

- Filesystem and network access are denied by default. Grant exactly the
  access the child needs.
- The sandbox fails closed: `Sandbox.build` throws when a capability probe
  fails, and spawning throws if confinement cannot actually be applied. A
  child is never run unconstrained as a fallback.
- Call `probeSupport()` to detect known incompatibilities up front. On Linux,
  it verifies Landlock ABI v2 enforcement (Linux 5.19+; required so write
  grants honor cross-directory rename and link) on a disposable thread and
  enters the user, mount and IPC namespaces every sandbox needs in a disposable
  child, but the seccomp
  check only queries whether the kernel reports the filters' `Trap` and
  `Errno` actions.
  Ambient policy may still prevent filter installation, so a successful probe
  is not proof that spawning will succeed. The policy-specific Landlock ABI v4
  check for outbound-only networking happens in
  `Sandbox.build()` or one-shot `spawn()`, not `probeSupport()`.
- Filesystem rules are applied in array order. Later matching rules override
  earlier matching rules for the same right.
- Deny rules beneath an allowed parent are a Linux-specific mechanism with one
  shape it refuses to encode: denying read while write or execute stays
  allowed. It throws from `Sandbox.build()`; see
  [Deny Rules and Their Limits](#deny-rules-and-their-limits). macOS and
  Windows compile the same policy independently and accept it.
- Each standard stream follows its per-spawn disposition (`'inherit'` |
  `'pipe'` | `'ignore'`, default `'inherit'`). `'pipe'` attaches Node streams
  to the child handle — `child.stdin` (`Writable`), `child.stdout` and
  `child.stderr` (`Readable`) — and `'ignore'` connects the platform null
  device. `wait()` resolves with exit status only, is memoized, and never
  consumes the streams. Reads are demand-driven: an unread piped child blocks
  on a full OS pipe rather than growing host memory, so if you pipe a stream,
  read it — otherwise the child (and `wait()`) can block forever, as with
  `child_process`.
- No other parent file descriptor or handle reaches the child: on Linux and
  macOS every descriptor above stderr is closed at exec, and on Windows an
  explicit handle list restricts inheritance to the three standard streams.
  Policies cannot revoke access to already-open descriptors, so a long-lived
  host's sockets, pipes, and files must not leak into the sandbox.
- `cwd` is passed per spawn:

  ```js
  const child = sandbox.spawn('/usr/bin/mytool', ['--flag'], { cwd: workRoot })
  ```

- `child.kill()` is safe at any time — before, during, or after `wait()` (a
  no-op once the child has been reaped). It sends SIGKILL on Unix and
  terminates the Job Object (the whole process tree) on Windows.
- `linuxUnixSockets` is Linux-only and ignored on macOS and Windows. On Linux
  it is enforced only on Landlock ABI v9+ and ignored without path validation
  on older ABIs.
- `windowsCacheNamespace`, `windowsCom`, `windowsInstrumentation`, and
  `windowsSkipUngranted` are Windows-only and ignored on Linux and macOS; see
  the [Windows Setup Guide](#windows-setup-guide).
- `sandbox.windowsUngranted` is empty on Linux and macOS.
- `windowsHostSetupConfigured()`, `cleanupWindowsNamespace(namespace?)`, and
  `cleanupWindowsUser()` are Windows-only and throw on other platforms.
- `darwinSandboxProfiles` is macOS-only and ignored on Linux and Windows. On
  macOS, imports are trusted policy that can grant access absent from `fs` and
  `network`.
