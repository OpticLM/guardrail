# 009 — One policy evaluator in core

## Status

Implemented 2026-12-03.

Add a public, pure `explain` to core. Given a path and a right, it returns
whether the ordered fs rules allow that right there, plus the index of the
deciding rule (`None` means default deny). It is the executable spec of
last-rule-wins.

- It is `final_effect` from `guardrail-linux/src/fs.rs` and
  `guardrail-windows/src/acl.rs`, extended to return the rule index.
- Replace both private copies with it.
- Core needs a public read/write/execute right type for this.
- `explain` is pure and touches no filesystem. Backends match on canonical
  paths, so also expose a sandbox-level `explain` (Rust and napi) that
  canonicalizes the query the way the backend canonicalized its rules. For a
  path that does not exist yet, canonicalize the longest existing ancestor
  and append the rest.
- Its readers are the model loop, which maps an errno and path from tool
  output to a rule, and operators, who map a logged path to a rule. It is not
  for human permission prompts.
- If the kernel refused an access the policy allows, the sandbox did not
  cause it. Keyword heuristics cannot make that distinction.
- Use `explain` as a conformance oracle: each backend's integration tests
  check probe outcomes against it over a table of policies and paths,
  skipping the shapes that backend rejects.

## Outcome

`guardrail-core` now exposes the pure `explain` evaluator, `FsRight`, and
`FsExplanation`. The Linux and Windows compilers use that evaluator for their
ordered final effects instead of private copies. Backend `explain` methods
canonicalize existing and missing query paths against the policy form used by
enforcement; macOS, Linux, and Windows expose the same Rust operation, and
N-API exposes it as `Sandbox.explain(path, right)`.

Each backend has conformance coverage for read default-deny and re-allow
rules, write allow/deny rules, execute access, rule indices, and missing
query suffixes. Linux integration tests were run on the current host; the
macOS and Windows integration tests were cross-target checked here and remain
for their native CI runners.
