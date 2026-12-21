//! FileGuard driver <-> service ABI (v5).
//!
//! The layout of every `#[repr(C)]` structure in this module MUST stay in
//! sync with `driver/FileGuardFilter/fg_abi.h`. The unit tests at the bottom
//! check sizes and offsets that are shared with the kernel driver.
//!
//! v2: `FgEvent` carries the acting user's binary SID.
//! v3: per-rule explicit deny list (`FG_CMD_SET_DENY_PROCS`); a process on
//! the deny list of the winning rule is always denied with `PROCESS_DENIED`.
//! v4: per-object exceptions (`FG_CMD_ADD_EXCEPTION`,
//! `FG_CMD_CLEAR_EXCEPTIONS`): a `(rule, process, path)` triple explicitly
//! allowed by the user in the notification window overrides the rule's
//! process lists and mode, including deny-all (the explicit deny list still
//! wins).
//! v5: a directory rename that would move a protected path (the renamed
//! directory is the protected object itself or a strict ancestor of it) is
//! denied with `FG_REASON_PROTECTED_ANCESTOR` when the rule covers renaming.
//!
//! Behaviour note (no ABI change): `FG_ACCESS_READ` covers
//! `FG_ACCESS_LIST_DIR` when a rule is matched (both in the driver and in the
//! reference evaluator below), so a read-only rule also blocks listing.

// ---- Limits ---------------------------------------------------------------

pub const FG_ABI_VERSION: u32 = 5;
pub const FG_MAX_PATH: usize = 520;
/// `SECURITY_MAX_SID_SIZE`.
pub const FG_MAX_SID: usize = 68;
pub const FG_MAX_RULE_PATHS: usize = 8;
pub const FG_MAX_PROC_PATHS: usize = 16;
pub const FG_EVENT_RING_SIZE: u32 = 512;
pub const FG_MAX_RULES: u32 = 256;
pub const FG_MAX_PROCS: u32 = 2048;
/// Maximum number of per-object exceptions kept by the driver.
pub const FG_MAX_EXCEPTIONS: u32 = 512;
/// Magic value sent as connection context so the driver only accepts the
/// FileGuard service as its client (`'FTPT'`).
pub const FG_CONNECT_MAGIC: u32 = 0x4654_5054;

// ---- Commands -------------------------------------------------------------

pub const FG_CMD_PING: u32 = 1;
pub const FG_CMD_SET_ENABLED: u32 = 2;
pub const FG_CMD_CLEAR_ALL: u32 = 3;
pub const FG_CMD_SET_RULE: u32 = 4;
pub const FG_CMD_DEL_RULE: u32 = 5;
pub const FG_CMD_SET_RULE_PROCS: u32 = 6;
pub const FG_CMD_SET_DENY_PROCS: u32 = 7;
pub const FG_CMD_CLEAR_EXCEPTIONS: u32 = 8;
pub const FG_CMD_ADD_EXCEPTION: u32 = 9;
pub const FG_CMD_GET_EVENTS: u32 = 64;
pub const FG_CMD_GET_STATS: u32 = 65;

// ---- Rule modes -----------------------------------------------------------

pub const FG_MODE_DENY_ALL: u32 = 1;
pub const FG_MODE_ALLOW_LISTED: u32 = 2;
pub const FG_MODE_DENY_LISTED: u32 = 3;
pub const FG_MODE_ASK: u32 = 4;
pub const FG_MODE_TRUSTED_ONLY: u32 = 5;

// ---- Access mask bits -----------------------------------------------------

pub const FG_ACCESS_READ: u32 = 0x0000_0001;
pub const FG_ACCESS_WRITE: u32 = 0x0000_0002;
pub const FG_ACCESS_DELETE: u32 = 0x0000_0004;
pub const FG_ACCESS_RENAME: u32 = 0x0000_0008;
pub const FG_ACCESS_CREATE: u32 = 0x0000_0010;
pub const FG_ACCESS_SET_ATTR: u32 = 0x0000_0020;
pub const FG_ACCESS_LIST_DIR: u32 = 0x0000_0040;
pub const FG_ACCESS_ALL: u32 = 0x0000_007F;

// ---- Rule flags -----------------------------------------------------------

pub const FG_RULE_FLAG_ENABLED: u32 = 0x0000_0001;
pub const FG_RULE_FLAG_RECURSIVE: u32 = 0x0000_0002;

// ---- Decisions ------------------------------------------------------------

pub const FG_DECISION_ALLOW: u32 = 0;
pub const FG_DECISION_DENY: u32 = 1;

// ---- Reasons --------------------------------------------------------------

pub const FG_REASON_NONE: u32 = 0;
pub const FG_REASON_DENY_ALL: u32 = 1;
pub const FG_REASON_NOT_LISTED: u32 = 2;
pub const FG_REASON_PROCESS_DENIED: u32 = 3;
pub const FG_REASON_ASK: u32 = 4;
pub const FG_REASON_NOT_TRUSTED: u32 = 5;
/// The renamed directory is a protected object or contains one.
pub const FG_REASON_PROTECTED_ANCESTOR: u32 = 6;

// ---- Event flags ----------------------------------------------------------

pub const FG_EVENT_FLAG_NEEDS_CONFIRMATION: u32 = 0x0000_0001;

// ---- Operation kinds (hook origin) ---------------------------------------

pub const FG_OP_CREATE: u32 = 1;
pub const FG_OP_READ: u32 = 2;
pub const FG_OP_WRITE: u32 = 3;
pub const FG_OP_SET_INFO: u32 = 4;
pub const FG_OP_DIR_CTRL: u32 = 5;

pub const FG_OP_NAMES: [&str; 6] = ["", "Создание/открытие", "Чтение", "Запись", "Изменение", "Листинг каталога"];

// ---- Structures -----------------------------------------------------------

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct FgHeader {
    pub size: u32,
    pub command: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FgSetRule {
    pub hdr: FgHeader,
    pub rule_id: u32,
    pub mode: u32,
    pub access_mask: u32,
    pub flags: u32,
    pub path_count: u32,
    pub reserved: u32,
    pub paths: [[u16; FG_MAX_PATH]; FG_MAX_RULE_PATHS],
}

impl Default for FgSetRule {
    fn default() -> Self {
        // SAFETY: all fields are integers.
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FgSetProcs {
    pub hdr: FgHeader,
    pub rule_id: u32,
    pub proc_count: u32,
    pub procs: [[u16; FG_MAX_PATH]; FG_MAX_PROC_PATHS],
}

impl Default for FgSetProcs {
    fn default() -> Self {
        // SAFETY: all fields are integers.
        unsafe { std::mem::zeroed() }
    }
}

/// Explicit deny list of a rule (`FG_CMD_SET_DENY_PROCS`). Same layout as
/// [`FgSetProcs`], sent with a different command.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FgSetDenyProcs {
    pub hdr: FgHeader,
    pub rule_id: u32,
    pub proc_count: u32,
    pub procs: [[u16; FG_MAX_PATH]; FG_MAX_PROC_PATHS],
}

impl Default for FgSetDenyProcs {
    fn default() -> Self {
        // SAFETY: all fields are integers.
        unsafe { std::mem::zeroed() }
    }
}

/// Clears exceptions of a rule (`rule_id != 0`) or all exceptions (`0`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct FgClearExceptions {
    pub hdr: FgHeader,
    pub rule_id: u32,
}

/// Adds (or refreshes) one per-object exception.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FgAddException {
    pub hdr: FgHeader,
    pub rule_id: u32,
    pub reserved: u32,
    pub process: [u16; FG_MAX_PATH],
    pub path: [u16; FG_MAX_PATH],
}

impl Default for FgAddException {
    fn default() -> Self {
        // SAFETY: all fields are integers.
        unsafe { std::mem::zeroed() }
    }
}

impl FgAddException {
    pub fn fill(&mut self, rule_id: u32, process: &str, path: &str) -> bool {
        self.hdr = FgHeader {
            size: std::mem::size_of::<FgAddException>() as u32,
            command: FG_CMD_ADD_EXCEPTION,
        };
        self.rule_id = rule_id;
        self.reserved = 0;
        self.process = [0u16; FG_MAX_PATH];
        self.path = [0u16; FG_MAX_PATH];
        write_wide(&mut self.process, process) && write_wide(&mut self.path, path)
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct FgDelRule {
    pub hdr: FgHeader,
    pub rule_id: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct FgSetEnabled {
    pub hdr: FgHeader,
    pub enabled: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct FgGetEvents {
    pub hdr: FgHeader,
    pub max_events: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FgEvent {
    pub timestamp: i64,
    pub process_id: u32,
    pub thread_id: u32,
    pub operation: u32,
    pub access_mask: u32,
    pub decision: u32,
    pub reason: u32,
    pub rule_id: u32,
    pub flags: u32,
    pub path_chars: u32,
    pub proc_chars: u32,
    pub path: [u16; FG_MAX_PATH],
    pub process_image: [u16; FG_MAX_PATH],
    /// Acting user SID length in bytes (0 = unknown).
    pub user_sid_length: u32,
    pub user_sid: [u8; FG_MAX_SID],
}

impl Default for FgEvent {
    fn default() -> Self {
        // SAFETY: all fields are integers.
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct FgReply {
    pub size: u32,
    pub status: u32,
    pub abi_version: u32,
    pub enabled: u32,
    pub rule_count: u32,
    pub proc_count: u32,
    pub event_count: u32,
    pub dropped_events: u32,
    pub total_allowed: u64,
    pub total_blocked: u64,
    pub events_pending: u32,
    pub reserved: u32,
}

/// Writes `s` into a fixed UTF-16 buffer (NUL terminated). Returns `false`
/// when the string does not fit.
pub fn write_wide(field: &mut [u16], s: &str) -> bool {
    let units: Vec<u16> = s.encode_utf16().collect();
    if units.len() + 1 > field.len() {
        return false;
    }
    field[..units.len()].copy_from_slice(&units);
    field[units.len()] = 0;
    true
}

/// Decodes a NUL-terminated UTF-16 buffer prefix of `chars` units.
pub fn read_wide(field: &[u16], chars: u32) -> String {
    let n = (chars as usize).min(field.len());
    let end = field[..n].iter().position(|&c| c == 0).unwrap_or(n);
    String::from_utf16_lossy(&field[..end])
}

impl FgEvent {
    pub fn path_string(&self) -> String {
        read_wide(&self.path, self.path_chars)
    }
    pub fn process_string(&self) -> String {
        read_wide(&self.process_image, self.proc_chars)
    }
    /// Binary SID of the acting user as `S-1-5-...`, or `None` when the
    /// driver could not capture one.
    pub fn user_sid_string(&self) -> Option<String> {
        let len = (self.user_sid_length as usize).min(self.user_sid.len());
        sid_to_string(&self.user_sid[..len])
    }
}

/// Converts a binary Windows SID (`SID` structure: revision, sub-authority
/// count, 6-byte big-endian identifier authority, little-endian 32-bit
/// sub-authorities) into its string form `S-1-5-21-...`. Returns `None` for
/// malformed input.
pub fn sid_to_string(sid: &[u8]) -> Option<String> {
    if sid.len() < 8 {
        return None;
    }
    let revision = sid[0];
    let count = sid[1] as usize;
    if count > 15 || sid.len() < 8 + count * 4 {
        return None;
    }
    let mut authority: u64 = 0;
    for &b in &sid[2..8] {
        authority = (authority << 8) | b as u64;
    }
    let mut out = format!("S-{revision}-{authority}");
    for i in 0..count {
        let off = 8 + i * 4;
        let sub = u32::from_le_bytes([sid[off], sid[off + 1], sid[off + 2], sid[off + 3]]);
        out.push('-');
        out.push_str(&sub.to_string());
    }
    Some(out)
}

impl FgSetRule {
    /// Fills the fixed header and paths. Returns `false` if any path does not
    /// fit or there are too many paths.
    pub fn fill(&mut self, rule_id: u32, mode: u32, access_mask: u32, flags: u32, paths: &[String]) -> bool {
        if paths.is_empty() || paths.len() > FG_MAX_RULE_PATHS {
            return false;
        }
        self.hdr = FgHeader { size: std::mem::size_of::<FgSetRule>() as u32, command: FG_CMD_SET_RULE };
        self.rule_id = rule_id;
        self.mode = mode;
        self.access_mask = access_mask;
        self.flags = flags;
        self.path_count = paths.len() as u32;
        self.reserved = 0;
        for (i, p) in paths.iter().enumerate() {
            self.paths[i] = [0u16; FG_MAX_PATH];
            if !write_wide(&mut self.paths[i], p) {
                return false;
            }
        }
        true
    }
}

impl FgSetProcs {
    pub fn fill(&mut self, rule_id: u32, procs: &[String]) -> bool {
        if procs.len() > FG_MAX_PROC_PATHS {
            return false;
        }
        self.hdr = FgHeader { size: std::mem::size_of::<FgSetProcs>() as u32, command: FG_CMD_SET_RULE_PROCS };
        self.rule_id = rule_id;
        self.proc_count = procs.len() as u32;
        for (i, p) in procs.iter().enumerate() {
            self.procs[i] = [0u16; FG_MAX_PATH];
            if !write_wide(&mut self.procs[i], p) {
                return false;
            }
        }
        true
    }
}

impl FgSetDenyProcs {
    pub fn fill(&mut self, rule_id: u32, procs: &[String]) -> bool {
        if procs.len() > FG_MAX_PROC_PATHS {
            return false;
        }
        self.hdr = FgHeader { size: std::mem::size_of::<FgSetDenyProcs>() as u32, command: FG_CMD_SET_DENY_PROCS };
        self.rule_id = rule_id;
        self.proc_count = procs.len() as u32;
        for (i, p) in procs.iter().enumerate() {
            self.procs[i] = [0u16; FG_MAX_PATH];
            if !write_wide(&mut self.procs[i], p) {
                return false;
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::size_of;

    #[test]
    fn abi_layout_matches_driver_header() {
        assert_eq!(FG_ABI_VERSION, 5);
        assert_eq!(size_of::<FgHeader>(), 8);
        assert_eq!(size_of::<FgSetEnabled>(), 12);
        assert_eq!(size_of::<FgDelRule>(), 12);
        assert_eq!(size_of::<FgClearExceptions>(), 12);
        // FG_ADD_EXCEPTION: 8 (hdr) + 8 + 2*520*2
        assert_eq!(size_of::<FgAddException>(), 16 + 2080);
        assert_eq!(std::mem::offset_of!(FgAddException, process), 16);
        assert_eq!(std::mem::offset_of!(FgAddException, path), 16 + 1040);
        assert_eq!(size_of::<FgGetEvents>(), 12);
        // FG_SET_RULE: 8 (hdr) + 6*4 + 8*520*2
        assert_eq!(size_of::<FgSetRule>(), 8 + 24 + 8320);
        // FG_SET_PROCS / FG_SET_DENY_PROCS: 8 (hdr) + 8 + 16*520*2
        assert_eq!(size_of::<FgSetProcs>(), 16 + 16640);
        assert_eq!(size_of::<FgSetDenyProcs>(), 16 + 16640);
        // FG_EVENT: 8 (timestamp) + 10*4 + 2*520*2 + 4 (sid length) + 68 (sid)
        assert_eq!(size_of::<FgEvent>(), 8 + 40 + 2080 + 4 + 68);
        // FG_REPLY: 8*4 + 2*8 + 2*4
        assert_eq!(size_of::<FgReply>(), 56);
        assert_eq!(std::mem::offset_of!(FgEvent, path), 48);
        assert_eq!(std::mem::offset_of!(FgEvent, process_image), 48 + 1040);
        assert_eq!(std::mem::offset_of!(FgEvent, user_sid_length), 48 + 2080);
        assert_eq!(std::mem::offset_of!(FgEvent, user_sid), 48 + 2080 + 4);
        assert_eq!(std::mem::offset_of!(FgReply, total_allowed), 32);
        assert_eq!(std::mem::offset_of!(FgReply, total_blocked), 40);
        assert_eq!(std::mem::offset_of!(FgReply, events_pending), 48);
    }

    #[test]
    fn sid_formatting() {
        // S-1-5-18 (NT AUTHORITY\SYSTEM)
        let system: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
        assert_eq!(sid_to_string(&system).as_deref(), Some("S-1-5-18"));
        // S-1-5-21-3623811015-3361044348-30300820-1013
        let mut domain_user = vec![1, 5, 0, 0, 0, 0, 0, 5];
        for sub in [21u32, 3623811015, 3361044348, 30300820, 1013] {
            domain_user.extend_from_slice(&sub.to_le_bytes());
        }
        assert_eq!(
            sid_to_string(&domain_user).as_deref(),
            Some("S-1-5-21-3623811015-3361044348-30300820-1013")
        );
        // S-1-5-21-1234-5678-512 (domain Administrators)
        let mut admins = vec![1, 4, 0, 0, 0, 0, 0, 5];
        for sub in [21u32, 1234, 5678, 512] {
            admins.extend_from_slice(&sub.to_le_bytes());
        }
        assert_eq!(sid_to_string(&admins).as_deref(), Some("S-1-5-21-1234-5678-512"));
        assert_eq!(sid_to_string(&[]), None);
        assert_eq!(sid_to_string(&[1, 1, 0, 0]), None);
        assert_eq!(sid_to_string(&[1, 2, 0, 0, 0, 0, 0, 5, 1, 0, 0, 0]), None);
        let mut ev = FgEvent::default();
        assert_eq!(ev.user_sid_string(), None);
        ev.user_sid[..12].copy_from_slice(&system);
        ev.user_sid_length = 12;
        assert_eq!(ev.user_sid_string().as_deref(), Some("S-1-5-18"));
    }

    #[test]
    fn wide_roundtrip() {
        let mut buf = [0u16; 16];
        assert!(write_wide(&mut buf, "C:\\Тест"));
        assert_eq!(read_wide(&buf, 8), "C:\\Тест");
        let long = "x".repeat(17);
        assert!(!write_wide(&mut buf, &long));
    }

    #[test]
    fn set_rule_fill() {
        let mut req = FgSetRule::default();
        assert!(req.fill(7, FG_MODE_DENY_ALL, FG_ACCESS_ALL, FG_RULE_FLAG_ENABLED | FG_RULE_FLAG_RECURSIVE, &["\\Device\\HarddiskVolume3\\Secret".into()]));
        assert_eq!(req.hdr.size, size_of::<FgSetRule>() as u32);
        assert_eq!(req.path_count, 1);
        assert_eq!(read_wide(&req.paths[0], 520), "\\Device\\HarddiskVolume3\\Secret");
        assert!(!req.fill(1, 1, 1, 1, &[]));
        assert!(!req.fill(1, 1, 1, 1, &vec!["x".to_string(); 9]));
    }
}
