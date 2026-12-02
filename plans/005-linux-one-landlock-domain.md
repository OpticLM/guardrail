# 005 — One Landlock domain per spawn

Merge the filesystem, `OutboundOnly` network, and IPC rulesets into one
ruleset with one `landlock_restrict_self`.

- With one domain, each spawn has a single `domain=` id in audit records, the
  Linux instance key (007). It also leaves 15 of Landlock's 16 layers for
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
