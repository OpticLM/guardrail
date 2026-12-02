//! Family-aware `OutboundOnly` bind confinement via Landlock.
//!
//! seccomp cannot recover a socket's family from its fd at `bind`/`listen`
//! time, so Landlock handles the IP-specific restrictions. ABI v4+ denies
//! every explicit TCP bind by handling `LANDLOCK_ACCESS_NET_BIND_TCP` without
//! granting any port. ABI v10+ also handles UDP bind and grants only port 0,
//! preserving kernel-selected ephemeral binds while denying fixed local
//! ports. UDP bind remains unrestricted on ABI v4-v9.
//!
//! `listen(2)` on an unbound TCP socket implicitly selects an ephemeral port
//! without an explicit `bind(2)` and remains available on every supported ABI.
//! ABI v2-v3 cannot enforce the TCP-bind part of `OutboundOnly`, so backend
//! construction fails closed for that policy.

use guardrail_core::{Error, NetworkPolicy, Result};

use crate::fs::PreparedRuleset;

// Stable values from include/uapi/linux/landlock.h.
const LANDLOCK_ACCESS_NET_BIND_TCP: u64 = 1 << 0;
const LANDLOCK_ACCESS_NET_BIND_UDP: u64 = 1 << 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AbiFeatures {
    bind_tcp: bool,
    bind_udp: bool,
}

const fn features_for_abi(abi: i32) -> AbiFeatures {
    AbiFeatures {
        bind_tcp: abi >= 4,
        bind_udp: abi >= 10,
    }
}

/// Return the network rights handled by the combined Landlock ruleset.
pub(crate) fn handled_access(policy: NetworkPolicy, abi: i32) -> Result<u64> {
    if policy != NetworkPolicy::OutboundOnly {
        return Ok(0);
    }

    let features = features_for_abi(abi);
    if !features.bind_tcp {
        return Err(Error::Unsupported(format!(
            "NetworkPolicy::OutboundOnly requires Landlock network support \
             (ABI v4+); the running kernel reports ABI v{abi}"
        )));
    }

    Ok(LANDLOCK_ACCESS_NET_BIND_TCP
        | if features.bind_udp {
            LANDLOCK_ACCESS_NET_BIND_UDP
        } else {
            0
        })
}

/// Add the network grants to the combined ruleset.
pub(crate) fn add_rules(ruleset: &PreparedRuleset, policy: NetworkPolicy, abi: i32) -> Result<()> {
    let handled = handled_access(policy, abi)?;
    if handled & LANDLOCK_ACCESS_NET_BIND_UDP != 0 {
        // A port-0 rule specifically grants kernel-assigned ephemeral UDP
        // binding. Every nonzero local port remains denied by this ruleset.
        ruleset.add_net_port(LANDLOCK_ACCESS_NET_BIND_UDP, 0, "landlock network port")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abi_policy_matrix_is_exact() {
        for abi in [2, 3] {
            assert_eq!(
                features_for_abi(abi),
                AbiFeatures {
                    bind_tcp: false,
                    bind_udp: false,
                }
            );
        }
        for abi in [4, 5, 6, 7, 8, 9] {
            assert_eq!(
                features_for_abi(abi),
                AbiFeatures {
                    bind_tcp: true,
                    bind_udp: false,
                }
            );
        }
        for abi in [10, 11, 99] {
            assert_eq!(
                features_for_abi(abi),
                AbiFeatures {
                    bind_tcp: true,
                    bind_udp: true,
                }
            );
        }
    }

    #[test]
    fn handled_access_is_abi_gated() {
        assert_eq!(handled_access(NetworkPolicy::Deny, 12).unwrap(), 0);
        assert_eq!(handled_access(NetworkPolicy::Full, 12).unwrap(), 0);
        assert_eq!(
            handled_access(NetworkPolicy::OutboundOnly, 9).unwrap(),
            LANDLOCK_ACCESS_NET_BIND_TCP
        );
        assert_eq!(
            handled_access(NetworkPolicy::OutboundOnly, 10).unwrap(),
            LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_BIND_UDP
        );
    }
}
