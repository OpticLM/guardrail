# 005 — One Landlock domain per spawn

Merge the filesystem, `OutboundOnly` network, and IPC rulesets into one
ruleset with one `landlock_restrict_self`.

- With one domain, each spawn has a single `domain=` id in audit records, the
  Linux instance key (008). It also leaves 15 of Landlock's 16 layers for
  nested sandboxes instead of 13.
- The kernel allows it: one `landlock_ruleset_attr` carries
  `handled_access_fs`, `handled_access_net`, and `scoped` together. The child
  can still add the private-IPC rules before `restrict_self`.
- Enforcement stays identical only if no filesystem rule grants
  `RESOLVE_UNIX` and no rule grants a network right by accident.
- Gate every handled bit on the ABI; the kernel rejects unknown bits with
  `EINVAL`.
- Comments saying every layer implicitly denies `REFER` are stale from v7.4:
  only layers that handle some filesystem right do.

## Outcome

Implemented 2026-12-02. The Linux backend now assembles filesystem grants,
`OutboundOnly` network rights, ABI-selected IPC scopes, and pathname Unix-
socket grants into one ABI-gated `landlock_ruleset_attr`. Each spawn adds its
private IPC mounts and calls `landlock_restrict_self` exactly once. The old
network and IPC ruleset layers, their compensating `REFER` grants, and stale
multi-domain audit documentation were removed.
