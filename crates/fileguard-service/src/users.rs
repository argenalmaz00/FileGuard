//! Resolution of acting-user SIDs captured by the driver into account names.
//!
//! The minifilter records the binary SID found in the request's subject
//! context; the service converts it to a string and resolves it through
//! `LookupAccountSidW` (cached by the caller). Well-known SIDs resolve to
//! `NT AUTHORITY\SYSTEM`, `NT AUTHORITY\LOCAL SERVICE`, etc.; interactive and
//! service accounts resolve to `DOMAIN\name` / `COMPUTERNAME\name`.

use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
use windows_sys::Win32::Security::{LookupAccountSidW, PSID};

/// Resolves a SID string (`S-1-5-...`) to `DOMAIN\name`. Returns the SID
/// string itself when the account cannot be resolved (for example a deleted
/// account or an unmapped SID) so events remain attributable.
pub fn resolve_sid(sid: &str) -> String {
    if sid.is_empty() {
        return String::new();
    }
    lookup(sid).unwrap_or_else(|| sid.to_string())
}

fn lookup(sid: &str) -> Option<String> {
    let wsid: Vec<u16> = sid.encode_utf16().chain(std::iter::once(0)).collect();
    let mut psid: PSID = std::ptr::null_mut();
    // SAFETY: `wsid` is NUL-terminated; `psid` is allocated by
    // ConvertStringSidToSidW with the local allocator and released by
    // LocalFree. Buffers passed to LookupAccountSidW are sized from the first
    // (size-query) call and NUL-terminated by the API.
    unsafe {
        if ConvertStringSidToSidW(wsid.as_ptr(), &mut psid) == 0 || psid.is_null() {
            return None;
        }
        let mut name_len: u32 = 0;
        let mut domain_len: u32 = 0;
        let mut sid_type: i32 = 0;
        LookupAccountSidW(
            std::ptr::null(),
            psid,
            std::ptr::null_mut(),
            &mut name_len,
            std::ptr::null_mut(),
            &mut domain_len,
            &mut sid_type,
        );
        let mut name = vec![0u16; name_len as usize + 1];
        let mut domain = vec![0u16; domain_len as usize + 1];
        let mut name_len2 = name.len() as u32;
        let mut domain_len2 = domain.len() as u32;
        let ok = LookupAccountSidW(
            std::ptr::null(),
            psid,
            name.as_mut_ptr(),
            &mut name_len2,
            domain.as_mut_ptr(),
            &mut domain_len2,
            &mut sid_type,
        );
        LocalFree(psid);
        if ok == 0 || name_len2 == 0 {
            return None;
        }
        let name = String::from_utf16_lossy(&name[..name_len2 as usize]);
        let domain = String::from_utf16_lossy(&domain[..domain_len2 as usize]);
        if domain.is_empty() {
            Some(name)
        } else {
            Some(format!("{domain}\\{name}"))
        }
    }
}
