//! AppContainer profile creation and process capability helpers.

#![cfg(windows)]

use std::ffi::OsStr;
use std::io;

use std::os::windows::ffi::OsStrExt;
use std::ptr;

use guardrail_core::{Error, NetworkPolicy, Result};
use windows_sys::Win32::Foundation::{HLOCAL, LocalFree};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
};
use windows_sys::Win32::Security::{
    AllocateAndInitializeSid, DeriveCapabilitySidsFromName, FreeSid, PSID, SECURITY_CAPABILITIES,
    SID_AND_ATTRIBUTES, SID_IDENTIFIER_AUTHORITY, WELL_KNOWN_SID_TYPE,
    WinCapabilityInternetClientServerSid, WinCapabilityInternetClientSid,
};

use crate::handle::bool_result;
use crate::sid::Sid;

const SE_GROUP_ENABLED: u32 = 4;
const ERROR_ALREADY_EXISTS: i32 = 183;

/// The SIDs that stand for a namespace's sandbox on the host. They are derived
/// from the namespace alone, so every process using it gets the same ones — the
/// precondition for cross-process ACE reuse.
pub(crate) struct Principals {
    /// The AppContainer's package SID, which allow rules grant.
    pub(crate) package: Sid,
    /// Restricting SID that deny rules deny.
    pub(crate) filesystem: Sid,
    /// Restricting SID whose explicit grants shadow inherited denies.
    pub(crate) reallow: Sid,
}

impl Principals {
    /// Does not create the profile, so that cleanup can use it without
    /// resurrecting registry state.
    pub(crate) fn derive(profile_name: &str, namespace: &str) -> io::Result<Self> {
        Ok(Self {
            package: package_sid(&wide_null(OsStr::new(profile_name)))?,
            filesystem: restricting_sid(4, namespace)?,
            reallow: restricting_sid(5, namespace)?,
        })
    }

    pub(crate) fn all(&self) -> [&Sid; 3] {
        [&self.package, &self.filesystem, &self.reallow]
    }
}

pub(crate) struct AppContainerProfile {
    principals: Principals,
}

impl AppContainerProfile {
    /// Create (or attach to) the persistent profile for `name`. The profile is
    /// never deleted on drop; `cleanup_namespace` retires it explicitly.
    pub(crate) fn create(name: &str, namespace: &str) -> Result<Self> {
        let name_wide = wide_null(OsStr::new(name));
        let display = wide_null(OsStr::new("guardrail sandbox"));
        let description = wide_null(OsStr::new("guardrail sandbox"));
        let capabilities = CapabilitySet::for_network(NetworkPolicy::Full)
            .map_err(|err| Error::confinement("appcontainer", err))?;
        let mut created_sid = ptr::null_mut();

        let hr = unsafe {
            CreateAppContainerProfile(
                name_wide.as_ptr(),
                display.as_ptr(),
                description.as_ptr(),
                capabilities.as_ptr(),
                capabilities.len(),
                &mut created_sid,
            )
        };
        if hr < 0 && hresult_code(hr) != ERROR_ALREADY_EXISTS {
            return Err(Error::confinement("appcontainer", hresult_error(hr)));
        }
        if !created_sid.is_null() {
            unsafe {
                FreeSid(created_sid);
            }
        }

        let principals = Principals::derive(name, namespace)
            .map_err(|err| Error::confinement("appcontainer", err))?;
        Ok(Self { principals })
    }

    pub(crate) fn principals(&self) -> &Principals {
        &self.principals
    }

    pub(crate) fn security_capabilities(
        &self,
        network: NetworkPolicy,
    ) -> Result<AppContainerSecurityCapabilities> {
        AppContainerSecurityCapabilities::new(self.principals.package.as_psid(), network)
            .map_err(|err| Error::confinement("appcontainer", err))
    }
}

// Deliberately no Drop deleting the profile: the profile (and its SID) is
// persistent per-namespace state, reused across processes so the on-disk
// package-SID ACEs stay valid. `cleanup_namespace` deletes it explicitly.

/// Delete the persistent AppContainer profile for `name` (namespace cleanup).
pub(crate) fn delete_profile(name: &str) -> io::Result<()> {
    let name_wide = wide_null(OsStr::new(name));
    let hr = unsafe { DeleteAppContainerProfile(name_wide.as_ptr()) };
    if hr < 0 {
        return Err(hresult_error(hr));
    }
    Ok(())
}

fn package_sid(profile_name: &[u16]) -> io::Result<Sid> {
    let mut raw = ptr::null_mut();
    let hr = unsafe { DeriveAppContainerSidFromAppContainerName(profile_name.as_ptr(), &mut raw) };
    if hr < 0 {
        return Err(hresult_error(hr));
    }
    // SAFETY: the call succeeded, so `raw` is a valid SID to be freed here.
    unsafe {
        let sid = Sid::copied(raw);
        FreeSid(raw);
        sid
    }
}

/// A SID under the null authority whose sub-authorities are derived
/// deterministically from the namespace. Distinct sub-authority counts keep the
/// guardrail-owned principals distinguishable from each other. Determinism is
/// safe same-user: these SIDs only ever *restrict* the child, and any same-user
/// process could mint them anyway.
fn restricting_sid(sub_authority_count: u8, namespace: &str) -> io::Result<Sid> {
    let mut sub_authorities = [0u32; 8];
    for (index, sub_authority) in sub_authorities
        .iter_mut()
        .take(usize::from(sub_authority_count))
        .enumerate()
    {
        let seed = format!("guardrail:{sub_authority_count}:{index}:{namespace}");
        *sub_authority = crate::manifest::fnv1a64(seed.as_bytes()) as u32;
    }

    let authority = SID_IDENTIFIER_AUTHORITY { Value: [0; 6] };
    let mut raw = ptr::null_mut();
    let allocated = unsafe {
        AllocateAndInitializeSid(
            &authority,
            sub_authority_count,
            sub_authorities[0],
            sub_authorities[1],
            sub_authorities[2],
            sub_authorities[3],
            sub_authorities[4],
            sub_authorities[5],
            sub_authorities[6],
            sub_authorities[7],
            &mut raw,
        )
    };
    bool_result(allocated)?;
    // SAFETY: the call succeeded, so `raw` is a valid SID to be freed here.
    unsafe {
        let sid = Sid::copied(raw);
        FreeSid(raw);
        sid
    }
}

fn named_capability_sid(name: &str) -> io::Result<Sid> {
    let name_wide = wide_null(OsStr::new(name));
    let mut group_sids: *mut PSID = ptr::null_mut();
    let mut group_count = 0u32;
    let mut capability_sids: *mut PSID = ptr::null_mut();
    let mut capability_count = 0u32;
    let derived = unsafe {
        DeriveCapabilitySidsFromName(
            name_wide.as_ptr(),
            &mut group_sids,
            &mut group_count,
            &mut capability_sids,
            &mut capability_count,
        )
    };
    let result = bool_result(derived).and_then(|()| {
        if capability_count == 1 && !capability_sids.is_null() {
            // SAFETY: the call reports one valid SID.
            unsafe { Sid::copied(*capability_sids) }
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("capability {name} produced {capability_count} SIDs"),
            ))
        }
    });

    free_local_sid_array(group_sids, group_count);
    free_local_sid_array(capability_sids, capability_count);
    result
}

fn free_local_sid_array(sids: *mut PSID, count: u32) {
    if sids.is_null() {
        return;
    }
    for index in 0..count as usize {
        let sid = unsafe { *sids.add(index) };
        if !sid.is_null() {
            unsafe {
                LocalFree(sid as HLOCAL);
            }
        }
    }
    unsafe {
        LocalFree(sids.cast::<core::ffi::c_void>() as HLOCAL);
    }
}

pub(crate) struct CapabilitySet {
    sids: Vec<Sid>,
    attributes: Vec<SID_AND_ATTRIBUTES>,
}

impl CapabilitySet {
    pub(crate) fn for_network(network: NetworkPolicy) -> io::Result<Self> {
        let mut set = Self {
            sids: Vec::new(),
            attributes: Vec::new(),
        };

        // registryRead is unconditional: without it Winsock cannot load its
        // protocol catalog (WSAStartup fails), which breaks ordinary programs
        // far beyond networking — Go binaries, libcurl users, and msys tools
        // fail at startup even for pure file work. Network-enabled policies
        // additionally need the LPAC crypto and identity capabilities so
        // schannel TLS can enumerate security packages (Chromium's network
        // sandbox grants the same pair).
        match network {
            NetworkPolicy::Deny => {
                set.push_named("registryRead")?;
            }
            NetworkPolicy::OutboundOnly => {
                set.push_named("registryRead")?;
                set.push_named("lpacCryptoServices")?;
                set.push_named("lpacIdentityServices")?;
                set.push(WinCapabilityInternetClientSid)?;
            }
            NetworkPolicy::Full => {
                set.push_named("registryRead")?;
                set.push_named("lpacCryptoServices")?;
                set.push_named("lpacIdentityServices")?;
                set.push(WinCapabilityInternetClientSid)?;
                set.push(WinCapabilityInternetClientServerSid)?;
            }
        }

        Ok(set)
    }

    fn push(&mut self, kind: WELL_KNOWN_SID_TYPE) -> io::Result<()> {
        self.push_sid(Sid::well_known(kind)?)
    }

    fn push_named(&mut self, name: &str) -> io::Result<()> {
        self.push_sid(named_capability_sid(name)?)
    }

    fn push_sid(&mut self, sid: Sid) -> io::Result<()> {
        self.sids.push(sid);
        let sid = self.sids.last().expect("just pushed").as_psid();
        self.attributes.push(SID_AND_ATTRIBUTES {
            Sid: sid,
            Attributes: SE_GROUP_ENABLED,
        });
        Ok(())
    }

    fn as_ptr(&self) -> *const SID_AND_ATTRIBUTES {
        if self.attributes.is_empty() {
            ptr::null()
        } else {
            self.attributes.as_ptr()
        }
    }

    fn as_mut_ptr(&mut self) -> *mut SID_AND_ATTRIBUTES {
        if self.attributes.is_empty() {
            ptr::null_mut()
        } else {
            self.attributes.as_mut_ptr()
        }
    }

    fn len(&self) -> u32 {
        self.attributes.len() as u32
    }
}

pub(crate) struct AppContainerSecurityCapabilities {
    _capabilities: CapabilitySet,
    raw: SECURITY_CAPABILITIES,
}

impl AppContainerSecurityCapabilities {
    fn new(sid: PSID, network: NetworkPolicy) -> io::Result<Self> {
        let mut capabilities = CapabilitySet::for_network(network)?;
        let raw = SECURITY_CAPABILITIES {
            AppContainerSid: sid,
            Capabilities: capabilities.as_mut_ptr(),
            CapabilityCount: capabilities.len(),
            Reserved: 0,
        };
        Ok(Self {
            _capabilities: capabilities,
            raw,
        })
    }

    pub(crate) fn as_mut_ptr(&mut self) -> *mut SECURITY_CAPABILITIES {
        &mut self.raw
    }
}

fn wide_null(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain(std::iter::once(0)).collect()
}

fn hresult_error(hr: i32) -> io::Error {
    io::Error::from_raw_os_error(hresult_code(hr))
}

fn hresult_code(hr: i32) -> i32 {
    hr & 0xffff
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deny_network_keeps_only_registry_read() {
        let set = CapabilitySet::for_network(NetworkPolicy::Deny).expect("capabilities");
        assert_eq!(set.len(), 1);
        assert!(!set.as_ptr().is_null());
    }

    #[test]
    fn outbound_network_has_client_capability() {
        let set = CapabilitySet::for_network(NetworkPolicy::OutboundOnly).expect("capabilities");
        assert_eq!(set.len(), 4);
        assert_eq!(set.attributes[0].Attributes, SE_GROUP_ENABLED);
        assert!(!set.attributes[0].Sid.is_null());
    }

    #[test]
    fn full_network_is_distinct_from_outbound() {
        let set = CapabilitySet::for_network(NetworkPolicy::Full).expect("capabilities");
        assert_eq!(set.len(), 5);
    }

    #[test]
    fn sid_length_for_capability_is_nonzero() {
        use windows_sys::Win32::Security::GetLengthSid;

        let sid = Sid::well_known(WinCapabilityInternetClientSid).expect("sid");
        assert!(unsafe { GetLengthSid(sid.as_psid()) } > 0);
    }
}
