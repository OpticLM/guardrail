//! The AppContainer that a sandbox's children run in: its profile, and the
//! capabilities of its tokens.

#![cfg(windows)]

use std::ffi::OsStr;
use std::io;
use std::marker::PhantomData;
use std::os::windows::ffi::OsStrExt;
use std::ptr;

use guardrail_core::{NetworkPolicy, SandboxConfig};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
};
use windows_sys::Win32::Security::{
    FreeSid, SECURITY_CAPABILITIES, SID_AND_ATTRIBUTES, WinCapabilityInternetClientServerSid,
    WinCapabilityInternetClientSid,
};

use crate::host;
use crate::record::Record;
use crate::sid::Sid;

const SE_GROUP_ENABLED: u32 = 4;
const ERROR_ALREADY_EXISTS: i32 = 183;
const DEFAULT_NAMESPACE: &str = "default";

pub(crate) struct AppContainer {
    package: Sid,
    capabilities: Vec<Sid>,
}

impl AppContainer {
    /// Create, or attach to, the profile of the configuration's namespace.
    pub(crate) fn create(config: &SandboxConfig) -> io::Result<Self> {
        let profile = profile_name(config.windows_cache_namespace.as_deref());
        let name = wide_null(&profile);
        let display = wide_null("guardrail sandbox");
        let capabilities = capabilities(config)?;
        let registered = Attributes::of(&capabilities);
        let mut created = ptr::null_mut();
        // SAFETY: nul-terminated strings, SIDs that `registered` points to, and
        // an out-pointer to a SID that is freed here.
        let result = unsafe {
            let result = CreateAppContainerProfile(
                name.as_ptr(),
                display.as_ptr(),
                display.as_ptr(),
                registered.entries.as_ptr(),
                registered.entries.len() as u32,
                &mut created,
            );
            if !created.is_null() {
                FreeSid(created);
            }
            result
        };
        match hresult(result) {
            Err(err) if err.raw_os_error() == Some(ERROR_ALREADY_EXISTS) => {}
            created => {
                created?;
                Record::Profiles.add(profile.as_ref())?;
            }
        }
        Ok(Self {
            package: package_sid(&name)?,
            capabilities,
        })
    }

    /// Every SID of a child's token that an ACE for an AppContainer may name.
    pub(crate) fn sids(&self) -> io::Result<Vec<Sid>> {
        let mut sids = self.capabilities.clone();
        sids.push(self.package.clone());
        sids.push(Sid::parse(host::ALL_RESTRICTED_APPLICATION_PACKAGES)?);
        Ok(sids)
    }

    /// Give children the capabilities `granted` too.
    pub(crate) fn extend(&mut self, granted: Vec<Sid>) {
        self.capabilities.extend(granted);
    }

    pub(crate) fn security_capabilities(&self) -> SecurityCapabilities<'_> {
        let mut capabilities = Attributes::of(&self.capabilities);
        let raw = SECURITY_CAPABILITIES {
            AppContainerSid: self.package.as_psid(),
            Capabilities: capabilities.entries.as_mut_ptr(),
            CapabilityCount: capabilities.entries.len() as u32,
            Reserved: 0,
        };
        SecurityCapabilities {
            raw,
            _capabilities: capabilities,
        }
    }
}

/// What process creation takes to put a child in an [`AppContainer`].
pub(crate) struct SecurityCapabilities<'a> {
    raw: SECURITY_CAPABILITIES,
    _capabilities: Attributes<'a>,
}

impl SecurityCapabilities<'_> {
    pub(crate) fn as_mut_ptr(&mut self) -> *mut SECURITY_CAPABILITIES {
        &mut self.raw
    }
}

/// Delete the AppContainer profile of a namespace, and the directory
/// `%LOCALAPPDATA%\Packages\<profile>` that its children kept state in.
///
/// `namespace` mirrors `SandboxConfig::windows_cache_namespace`. Let its
/// children end first: Windows may leave part of a profile that is in use. A
/// namespace without a profile is not an error.
///
/// The ACEs of a policy belong to its paths, not to a namespace, and stay.
pub fn cleanup_namespace(namespace: Option<&str>) -> io::Result<()> {
    delete_profile(&profile_name(namespace))
}

pub(crate) fn delete_profile(profile: &str) -> io::Result<()> {
    // SAFETY: the name is nul-terminated.
    hresult(unsafe { DeleteAppContainerProfile(wide_null(profile).as_ptr()) })?;
    Record::Profiles.remove(profile.as_ref())
}

/// Capabilities open what Windows keeps closed to an LPAC.
fn capabilities(config: &SandboxConfig) -> io::Result<Vec<Sid>> {
    // Without it Winsock cannot load its protocol catalog (WSAStartup fails),
    // which breaks Go binaries and libcurl users at startup even for pure file
    // work.
    let mut names = vec!["registryRead"];
    if config.windows_instrumentation {
        names.push("lpacInstrumentation");
    }
    if config.windows_com {
        names.push("lpacCom");
    }
    let mut well_known = Vec::new();
    if config.network != NetworkPolicy::Deny {
        // schannel TLS enumerates security packages (Chromium's network
        // sandbox grants the same pair).
        names.extend(["lpacCryptoServices", "lpacIdentityServices"]);
        well_known.push(WinCapabilityInternetClientSid);
    }
    if config.network == NetworkPolicy::Full {
        well_known.push(WinCapabilityInternetClientServerSid);
    }

    let names = names.iter().map(|name| Sid::capability(name.as_ref()));
    names
        .chain(well_known.into_iter().map(Sid::well_known))
        .chain([host::every_sandbox()])
        .collect()
}

/// Entries that point to SIDs, which they borrow.
struct Attributes<'a> {
    entries: Vec<SID_AND_ATTRIBUTES>,
    _sids: PhantomData<&'a [Sid]>,
}

impl<'a> Attributes<'a> {
    fn of(sids: &'a [Sid]) -> Self {
        let entries = sids.iter().map(|sid| SID_AND_ATTRIBUTES {
            Sid: sid.as_psid(),
            Attributes: SE_GROUP_ENABLED,
        });
        Self {
            entries: entries.collect(),
            _sids: PhantomData,
        }
    }
}

fn package_sid(profile_name: &[u16]) -> io::Result<Sid> {
    let mut raw = ptr::null_mut();
    // SAFETY: `profile_name` is nul-terminated. On success the call allocates
    // `raw`, which is copied before it is freed.
    unsafe {
        hresult(DeriveAppContainerSidFromAppContainerName(
            profile_name.as_ptr(),
            &mut raw,
        ))?;
        let sid = Sid::copied(raw);
        FreeSid(raw);
        sid
    }
}

/// A readable start of the namespace, for whoever looks through
/// `%LOCALAPPDATA%\Packages`, and a hash that tells apart namespaces that start
/// the same.
fn profile_name(namespace: Option<&str>) -> String {
    let namespace = namespace
        .filter(|namespace| !namespace.is_empty())
        .unwrap_or(DEFAULT_NAMESPACE);
    let readable: String = namespace
        .chars()
        .map(|ch| match ch {
            '-' | '_' | '.' => ch,
            _ if ch.is_ascii_alphanumeric() => ch,
            _ => '-',
        })
        .take(20)
        .collect();
    format!("guardrail-{readable}-{:08x}", fnv1a(namespace.as_bytes()))
}

fn fnv1a(bytes: &[u8]) -> u32 {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let hash = bytes.iter().fold(OFFSET, |hash, byte| {
        (hash ^ u64::from(*byte)).wrapping_mul(PRIME)
    });
    hash as u32
}

fn wide_null(value: &str) -> Vec<u16> {
    OsStr::new(value).encode_wide().chain([0]).collect()
}

pub(crate) fn hresult(result: i32) -> io::Result<()> {
    const CODE: i32 = 0xffff;
    if result < 0 {
        return Err(io::Error::from_raw_os_error(result & CODE));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capabilities_are_those_the_configuration_asks_for() {
        let of = |config: SandboxConfig| capabilities(&config).unwrap();
        let none = of(SandboxConfig::default());
        let added = |config: SandboxConfig| {
            let mut capabilities = of(config);
            capabilities.retain(|capability| !none.contains(capability));
            capabilities
        };
        let named = |name: &str| vec![Sid::capability(name.as_ref()).unwrap()];

        assert_eq!(
            added(SandboxConfig {
                windows_com: true,
                ..SandboxConfig::default()
            }),
            named("lpacCom")
        );
        assert_eq!(
            added(SandboxConfig {
                windows_instrumentation: true,
                ..SandboxConfig::default()
            }),
            named("lpacInstrumentation")
        );
        let network = |network| {
            added(SandboxConfig {
                network,
                ..SandboxConfig::default()
            })
            .len()
        };
        assert!(network(NetworkPolicy::OutboundOnly) < network(NetworkPolicy::Full));
    }

    #[test]
    fn a_namespace_names_one_profile() {
        let long = "team alpha/sandbox:prod with extra text";
        assert_eq!(profile_name(Some(long)), profile_name(Some(long)));
        assert!(profile_name(Some(long)).starts_with("guardrail-team-alpha-sandbox-"));
        assert_ne!(
            profile_name(Some(long)),
            profile_name(Some("team alpha/sandbox:prod with other text"))
        );
        assert_eq!(profile_name(None), profile_name(Some(DEFAULT_NAMESPACE)));
    }
}
