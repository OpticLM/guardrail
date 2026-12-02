# 007 — macOS profile transcribes the policy

Seatbelt decides by last matching rule, the same model as `fs`; this was
verified on a macOS host. Emit each `fs` rule in declaration order as its own
SBPL rules, with no `require-not` exclusions computed from later rules.

- Each rule still expands to its path variants and operations, which stay
  adjacent: they are one rule.
- `(deny default)` stays first; imported profiles stay before it.
- With a 1:1 transcription, the last matching SBPL rule is the deciding `fs`
  rule, so a deny tag names exactly that rule.
- The `*_paths` exclusion helpers go away entirely.
- Verify on a native macOS host, as 001 did through a temporary CI workflow.
