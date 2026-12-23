//! The policy file format *is* [`SandboxConfig`], so these tests pin the TOML
//! spelling of every field and variant against the type it deserializes into.

use std::collections::BTreeMap;
use std::path::PathBuf;

use guardrail::{
    FsAccess, NetworkPolicy, ResourceLimits, SandboxConfig, UserNamespacePolicy,
    WindowsAclVerification,
};

#[test]
fn a_full_policy_maps_onto_every_config_field() {
    let policy = r#"
network = "outbound-only"
linux-unix-sockets = ["/run/dbus/system_bus_socket"]
linux-user-namespaces = "allow"
linux-audit-denials = true
darwin-sandbox-profiles = ["/etc/guardrail/dev.sb"]
windows-cache-namespace = "build"
windows-manifest-dir = 'C:\ProgramData\guardrail'
windows-acl-verification = "all-roots"

[[fs]]
read-allow = "/usr"

[[fs]]
read-deny = "/usr/local/secrets"

[[fs]]
write-allow = "/tmp/build"

[[fs]]
write-deny = "/tmp/build/.git"

[[fs]]
execute-allow = "/usr/bin"

[[fs]]
execute-deny = "/usr/bin/sudo"

[limits]
memory-bytes = 1073741824
cpu-time-secs = 60
max-processes = 64

[env]
PATH = "/usr/bin"
"#;

    let expected = SandboxConfig {
        fs: vec![
            FsAccess::ReadAllow("/usr".into()),
            FsAccess::ReadDeny("/usr/local/secrets".into()),
            FsAccess::WriteAllow("/tmp/build".into()),
            FsAccess::WriteDeny("/tmp/build/.git".into()),
            FsAccess::ExecuteAllow("/usr/bin".into()),
            FsAccess::ExecuteDeny("/usr/bin/sudo".into()),
        ],
        network: NetworkPolicy::OutboundOnly,
        limits: ResourceLimits {
            memory_bytes: Some(1024 * 1024 * 1024),
            cpu_time_secs: Some(60),
            max_processes: Some(64),
        },
        env: BTreeMap::from([("PATH".to_owned(), "/usr/bin".to_owned())]),
        linux_unix_sockets: vec![PathBuf::from("/run/dbus/system_bus_socket")],
        linux_user_namespaces: UserNamespacePolicy::Allow,
        linux_audit_denials: true,
        darwin_sandbox_profiles: vec![PathBuf::from("/etc/guardrail/dev.sb")],
        windows_cache_namespace: Some("build".to_owned()),
        windows_manifest_dir: Some(PathBuf::from(r"C:\ProgramData\guardrail")),
        windows_acl_verification: WindowsAclVerification::AllRoots,
    };

    assert_eq!(toml::from_str::<SandboxConfig>(policy).unwrap(), expected);
}

#[test]
fn an_empty_policy_is_the_default_config() {
    assert_eq!(
        toml::from_str::<SandboxConfig>("").unwrap(),
        SandboxConfig::default(),
    );
}

#[test]
fn every_enum_value_has_the_documented_spelling() {
    let parse = |policy: String| toml::from_str::<SandboxConfig>(&policy).unwrap();

    assert_eq!(
        ["deny", "outbound-only", "full"]
            .map(|value| parse(format!("network = {value:?}")).network),
        [
            NetworkPolicy::Deny,
            NetworkPolicy::OutboundOnly,
            NetworkPolicy::Full,
        ],
    );
    assert_eq!(
        ["deny", "allow"]
            .map(|value| parse(format!("linux-user-namespaces = {value:?}")).linux_user_namespaces),
        [UserNamespacePolicy::Deny, UserNamespacePolicy::Allow],
    );
    assert_eq!(
        ["none", "deny-roots", "all-roots"].map(|value| {
            parse(format!("windows-acl-verification = {value:?}")).windows_acl_verification
        }),
        [
            WindowsAclVerification::None,
            WindowsAclVerification::DenyRoots,
            WindowsAclVerification::AllRoots,
        ],
    );
}

#[test]
fn a_misspelled_key_is_rejected_rather_than_ignored() {
    let error = toml::from_str::<SandboxConfig>("netwrok = \"full\"").unwrap_err();
    assert!(
        error.to_string().contains("unknown field"),
        "a typo must not silently leave the stricter default in place: {error}",
    );
}
