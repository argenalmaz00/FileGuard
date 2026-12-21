//! Local control channel for the GUI: a byte-mode named pipe
//! (`\\.\pipe\FileGuardControl`) carrying one JSON request per line and one
//! JSON response per line.
//!
//! Security and authorization:
//!  * The pipe DACL allows SYSTEM, Administrators and Authenticated Users
//!    (the latter so a non-elevated client can display the monitoring UI and
//!    answer "ask user" prompts). Read-only RPCs are available to all.
//!  * The service, not the GUI, decides who may mutate state. Per connection
//!    it resolves the client PID (`GetNamedPipeClientProcessId`) and checks:
//!      - `elevated`: token elevation (`GetTokenInformation(TokenElevation)`);
//!      - `trusted_client`: process image equals
//!        `<service exe dir>\fileguard-gui.exe` (case-insensitive);
//!      - `admin_account`: token groups contain the Administrators SID
//!        `S-1-5-32-544` (works for a filtered, non-elevated UAC token of an
//!        administrator as well).
//!    `can_manage = elevated || (trusted_client && admin_account)`: a
//!    non-elevated PowerShell under an administrator account is NOT allowed
//!    to manage the service; only the genuine installed GUI under an
//!    administrator account, or any elevated client, is.
//!  * Mutating methods (`add_rule`, `update_rule`, `delete_rule`,
//!    `set_rule_enabled`, `allow_process`, `blacklist_process`, `allow_paths`,
//!    `ack_confirmation`, `set_protection_enabled`, `update_settings`)
//!    require `can_manage`. The only exception is answering an active
//!    "ask user" prompt: `ack_confirmation` (keep blocked) and `allow_paths`
//!    (allow the requested objects). Those two are validated in `Core` to
//!    apply only to pending confirmations/ask-mode rules, so an ordinary
//!    user can answer a prompt but cannot change rules, whitelist a program
//!    into a blocking rule, blacklist it or change any other state.
//!  * Audit entries label the caller as `admin` or `user` based on
//!    `can_manage`.

use std::ffi::c_void;
use std::io::{BufRead, BufReader, Write};
use std::mem::size_of;
use std::os::windows::io::{FromRawHandle, RawHandle};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW,
};
use windows_sys::Win32::Security::{
    EqualSid, GetTokenInformation, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
    SID_AND_ATTRIBUTES, TOKEN_ELEVATION, TOKEN_GROUPS, TOKEN_QUERY, TokenElevation, TokenGroups,
};
use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId, PIPE_READMODE_BYTE,
    PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, OpenProcessToken, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
};

use fileguard_core::*;

use crate::state::{data_dir, db_path, Core, SERVICE_VERSION};

pub const PIPE_NAME: &str = r"\\.\pipe\FileGuardControl";

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// SDDL: SYSTEM and Builtin Administrators full access, Authenticated Users
/// generic read/write (needed to exchange messages with the service).
const PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)";

fn build_security_descriptor() -> PSECURITY_DESCRIPTOR {
    let sddl = wide(PIPE_SDDL);
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: valid NUL-terminated string; returned SD is intentionally kept
    // for the process lifetime (the pipe listener lives until exit).
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), 1, &mut sd, std::ptr::null_mut())
    };
    if ok == 0 {
        std::ptr::null_mut()
    } else {
        sd
    }
}

fn handle_to_raw(h: HANDLE) -> RawHandle {
    h as *mut c_void as RawHandle
}

fn client_process_id(h: HANDLE) -> u32 {
    let mut pid: u32 = 0;
    // SAFETY: valid pipe handle.
    let ok = unsafe { GetNamedPipeClientProcessId(h, &mut pid) };
    if ok != 0 { pid } else { 0 }
}

unsafe fn is_elevated_pid(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
    if h.is_null() {
        return false;
    }
    let mut tok: HANDLE = std::ptr::null_mut();
    let ok = OpenProcessToken(h, TOKEN_QUERY, &mut tok);
    CloseHandle(h);
    if ok == 0 || tok.is_null() {
        return false;
    }
    let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut ret_len: u32 = 0;
    let ok = GetTokenInformation(
        tok,
        TokenElevation,
        &mut elev as *mut TOKEN_ELEVATION as *mut c_void,
        size_of::<TOKEN_ELEVATION>() as u32,
        &mut ret_len,
    );
    CloseHandle(tok);
    ok != 0 && elev.TokenIsElevated != 0
}

/// Authorization computed once per client connection from the client PID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ClientAuth {
    pid: u32,
    elevated: bool,
    trusted_client: bool,
    admin_account: bool,
    can_manage: bool,
}

impl ClientAuth {
    fn for_pid(pid: u32) -> Self {
        // SAFETY: is_elevated_pid only uses the PID to open the process/token.
        let elevated = unsafe { is_elevated_pid(pid) };
        let trusted_client = is_trusted_gui_pid(pid);
        let admin_account = is_admin_account_pid(pid);
        Self {
            pid,
            elevated,
            trusted_client,
            admin_account,
            can_manage: can_manage_rule(elevated, trusted_client, admin_account),
        }
    }
}

/// Pure authorization rule: any elevated client may manage FileGuard; a
/// non-elevated client only when it is the installed GUI running under an
/// account that is a member of Administrators.
fn can_manage_rule(elevated: bool, trusted_client: bool, admin_account: bool) -> bool {
    elevated || (trusted_client && admin_account)
}

fn normalize_image_path(p: &str) -> String {
    let stripped = if let Some(rest) = p.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = p.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        p.to_string()
    };
    stripped
        .trim_end_matches(|c| c == '\\' || c == '/')
        .to_lowercase()
}

fn image_path_matches(actual: &str, expected: &Path) -> bool {
    let expected_str = expected.to_string_lossy();
    if normalize_image_path(actual) == normalize_image_path(&expected_str) {
        return true;
    }
    // Fallback for 8.3 short names, junctions and different prefix forms.
    match (std::fs::canonicalize(actual), std::fs::canonicalize(expected)) {
        (Ok(a), Ok(e)) => {
            normalize_image_path(&a.to_string_lossy()) == normalize_image_path(&e.to_string_lossy())
        }
        _ => false,
    }
}

/// The client is trusted only when its process image is the installed
/// `fileguard-gui.exe` next to the service executable.
fn is_trusted_gui_pid(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    // SAFETY: valid access mask and PID; handle is closed below.
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h.is_null() {
        return false;
    }
    let mut buf = vec![0u16; 32768];
    let mut len: u32 = buf.len() as u32;
    // SAFETY: `buf` has `len` UTF-16 slots and the handle is valid.
    let ok = unsafe { QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) };
    // SAFETY: closing the process handle opened above.
    unsafe { CloseHandle(h) };
    if ok == 0 || len == 0 {
        return false;
    }
    let actual = String::from_utf16_lossy(&buf[..len as usize]);
    let Some(expected) = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join("fileguard-gui.exe")))
    else {
        return false;
    };
    image_path_matches(&actual, &expected)
}

/// Checks whether the client token contains the Administrators SID
/// (`S-1-5-32-544`). Group attributes are intentionally ignored: a
/// non-elevated (filtered UAC) token of an administrator still lists the
/// Administrators SID with `SE_GROUP_USE_FOR_DENY_ONLY`.
fn is_admin_account_pid(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    // SAFETY: valid access mask and PID; handle is closed below.
    let proc_handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if proc_handle.is_null() {
        return false;
    }
    let mut tok: HANDLE = std::ptr::null_mut();
    // SAFETY: valid process handle and out pointer.
    let ok = unsafe { OpenProcessToken(proc_handle, TOKEN_QUERY, &mut tok) };
    // SAFETY: closing the process handle opened above.
    unsafe { CloseHandle(proc_handle) };
    if ok == 0 || tok.is_null() {
        return false;
    }

    // First call with a null buffer to obtain the required size.
    let mut len: u32 = 0;
    // SAFETY: null buffer/zero size is the documented size query.
    unsafe {
        GetTokenInformation(tok, TokenGroups, std::ptr::null_mut(), 0, &mut len);
    }
    if len == 0 {
        // SAFETY: closing the token handle opened above.
        unsafe { CloseHandle(tok) };
        return false;
    }
    // Aligned storage for TOKEN_GROUPS and the trailing SID pointers.
    let word = size_of::<usize>();
    let words = (len as usize).div_ceil(word);
    let mut buf: Vec<usize> = vec![0; words];
    let byte_len = (words * word) as u32;
    // SAFETY: `buf` holds `byte_len` writable, pointer-aligned bytes.
    let ok = unsafe {
        GetTokenInformation(
            tok,
            TokenGroups,
            buf.as_mut_ptr() as *mut c_void,
            byte_len,
            &mut len,
        )
    };
    // SAFETY: closing the token handle opened above.
    unsafe { CloseHandle(tok) };
    if ok == 0 {
        return false;
    }

    let admin_sid_str = wide("S-1-5-32-544");
    let mut admin_sid: PSID = std::ptr::null_mut();
    // SAFETY: valid wide SID string and out pointer.
    let conv = unsafe { ConvertStringSidToSidW(admin_sid_str.as_ptr(), &mut admin_sid) };
    if conv == 0 || admin_sid.is_null() {
        return false;
    }

    let mut found = false;
    // SAFETY: GetTokenInformation succeeded, so the buffer starts with a
    // TOKEN_GROUPS header followed by GroupCount SID_AND_ATTRIBUTES entries;
    // the count is additionally clamped to the allocated buffer size.
    unsafe {
        let groups = buf.as_ptr() as *const TOKEN_GROUPS;
        let offset = std::mem::offset_of!(TOKEN_GROUPS, Groups);
        let max_entries =
            (byte_len as usize).saturating_sub(offset) / size_of::<SID_AND_ATTRIBUTES>();
        let count = ((*groups).GroupCount as usize).min(max_entries);
        let entries = std::ptr::addr_of!((*groups).Groups) as *const SID_AND_ATTRIBUTES;
        for i in 0..count {
            let sid = (*entries.add(i)).Sid;
            if !sid.is_null() && EqualSid(sid, admin_sid) != 0 {
                found = true;
                break;
            }
        }
        // The SID from ConvertStringSidToSidW is released with LocalFree.
        LocalFree(admin_sid as *mut c_void);
    }
    found
}

/// Starts the named-pipe listener thread. Never returns a handle: the
/// listener lives for the whole process lifetime.
pub fn spawn_listener(state: Arc<Mutex<Core>>) {
    std::thread::Builder::new()
        .name("fg-ipc-listener".into())
        .spawn(move || {
            let name = wide(PIPE_NAME);
            let sd = build_security_descriptor();
            let sa = SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd,
                bInheritHandle: 0,
            };
            loop {
                // SAFETY: valid pointers, sizes and flags.
                let h = unsafe {
                    CreateNamedPipeW(
                        name.as_ptr(),
                        PIPE_ACCESS_DUPLEX,
                        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                        PIPE_UNLIMITED_INSTANCES,
                        64 * 1024,
                        64 * 1024,
                        0,
                        &sa,
                    )
                };
                if h == INVALID_HANDLE_VALUE {
                    crate::state::log_line("Не удалось создать канал управления, повтор через 500 мс");
                    std::thread::sleep(Duration::from_millis(500));
                    continue;
                }
                // Blocking connect: a new pipe instance is created per client.
                let ok = unsafe { ConnectNamedPipe(h, std::ptr::null_mut()) };
                if ok == 0 {
                    let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                    // ERROR_PIPE_CONNECTED means a client connected between
                    // CreateNamedPipeW and ConnectNamedPipe - still serve it.
                    if err != 535 {
                        unsafe { CloseHandle(h) };
                        std::thread::sleep(Duration::from_millis(30));
                        continue;
                    }
                }
                let st = state.clone();
                let h_bits = h as usize;
                let spawned = std::thread::Builder::new()
                    .name("fg-ipc-client".into())
                    .spawn(move || {
                        // `serve_client` takes ownership of the pipe handle.
                        serve_client(h_bits as HANDLE, st);
                    });
                if spawned.is_err() {
                    // SAFETY: handle not owned by any thread in this case.
                    unsafe {
                        DisconnectNamedPipe(h);
                        CloseHandle(h);
                    }
                }
            }
        })
        .ok();
}

fn serve_client(h: HANDLE, state: Arc<Mutex<Core>>) {
    let pid = client_process_id(h);
    // Resolve the permission set once per connection, before any request.
    let auth = ClientAuth::for_pid(pid);
    // `file` owns the pipe handle and closes it on drop at the end of this
    // function; the raw `h` value is only used for DisconnectNamedPipe.
    // SAFETY: `h` is a connected pipe handle exclusively owned by this thread.
    let file = unsafe { std::fs::File::from_raw_handle(handle_to_raw(h)) };
    let reader_file = match file.try_clone() {
        Ok(f) => f,
        Err(_) => return,
    };
    let mut reader = BufReader::new(reader_file);
    let mut writer = file;
    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => break,
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = handle_line(&state, trimmed, auth);
        let mut bytes = resp.into_bytes();
        bytes.push(b'\n');
        if writer.write_all(&bytes).is_err() || writer.flush().is_err() {
            break;
        }
    }
    drop(reader);
    // SAFETY: the handle is still open (owned by `writer` until it is dropped).
    unsafe {
        DisconnectNamedPipe(h);
    }
    drop(writer);
}

fn handle_line(state: &Arc<Mutex<Core>>, line: &str, auth: ClientAuth) -> String {
    let req: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(e) => return err_response(Value::Null, format!("Некорректный JSON-запрос: {e}")),
    };
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or(Value::Null);
    match dispatch(state, method, params, auth) {
        Ok(result) => ok_response(id, result),
        Err(error) => err_response(id, error),
    }
}

fn ok_response(id: Value, result: Value) -> String {
    json!({ "id": id, "ok": true, "result": result }).to_string()
}

fn err_response(id: Value, error: String) -> String {
    json!({ "id": id, "ok": false, "error": error }).to_string()
}

fn to_value<T: serde::Serialize>(v: T) -> Result<Value, String> {
    serde_json::to_value(v).map_err(|e| format!("Ошибка сериализации ответа: {e}"))
}

fn from_value<T: serde::de::DeserializeOwned>(v: Value) -> Result<T, String> {
    serde_json::from_value(v).map_err(|e| format!("Некорректные параметры запроса: {e}"))
}

fn get_field<T: serde::de::DeserializeOwned>(params: &Value, key: &str) -> Result<T, String> {
    let v = params.get(key).cloned().unwrap_or(Value::Null);
    from_value(v)
}

/// Extracts a nested `filter` object when present, else treats `params`
/// itself as the filter.
fn filter_from(params: &Value) -> Value {
    match params.get("filter") {
        Some(f) => f.clone(),
        None => params.clone(),
    }
}

fn dispatch(state: &Arc<Mutex<Core>>, method: &str, params: Value, auth: ClientAuth) -> Result<Value, String> {
    let pid = auth.pid;
    let user = if auth.can_manage {
        format!("admin (PID {pid})")
    } else {
        format!("user (PID {pid})")
    };
    let mutating = matches!(
        method,
        "add_rule"
            | "update_rule"
            | "delete_rule"
            | "set_rule_enabled"
            | "allow_process"
            | "blacklist_process"
            | "allow_paths"
            | "ack_confirmation"
            | "set_protection_enabled"
            | "update_settings"
    );
    // Answering an active "ask user" prompt is allowed without management
    // rights; `Core::allow_paths` and the handler below enforce that
    // restriction. Everything else requires `can_manage`.
    let ask_prompt_reply = matches!(method, "ack_confirmation" | "allow_paths");
    if mutating && !auth.can_manage && !ask_prompt_reply {
        return Err("Требуются права администратора: изменение правил, настроек и защита доступны только администратору через клиент FileGuard.".into());
    }

    match method {
        "ping" => Ok(json!({ "pong": true, "version": SERVICE_VERSION })),

        "get_service_info" => {
            let exe = std::env::current_exe().ok();
            let install_dir = exe
                .as_ref()
                .and_then(|p| p.parent().map(|d| d.display().to_string()))
                .unwrap_or_default();
            let driver = std::env::var("SystemRoot")
                .unwrap_or_else(|_| r"C:\Windows".to_string());
            let (autostart, autostart_command) = crate::protect::autostart_state();
            Ok(to_value(ServiceInfo {
                version: SERVICE_VERSION.to_string(),
                db_path: db_path().display().to_string(),
                data_dir: data_dir().display().to_string(),
                driver_path: format!(r"{driver}\System32\drivers\FileGuardFilter.sys"),
                install_dir,
                can_manage: auth.can_manage,
                elevated: auth.elevated,
                trusted_client: auth.trusted_client,
                autostart,
                autostart_command,
                self_protected: crate::protect::is_self_protected(),
            })?)
        }

        "get_overview" => {
            let mut core = state.lock().unwrap_or_else(|e| e.into_inner());
            to_value(core.overview()?)
        }

        "list_rules" => {
            let core = state.lock().unwrap_or_else(|e| e.into_inner());
            to_value(core.storage.list_rules()?)
        }

        "add_rule" => {
            let rule: Rule = from_value(params)?;
            let mut core = state.lock().unwrap_or_else(|e| e.into_inner());
            to_value(core.add_rule(rule, &user)?)
        }

        "update_rule" => {
            let rule: Rule = from_value(params)?;
            let mut core = state.lock().unwrap_or_else(|e| e.into_inner());
            to_value(core.update_rule(rule, &user)?)
        }

        "delete_rule" => {
            let id: u32 = get_field(&params, "id")?;
            let mut core = state.lock().unwrap_or_else(|e| e.into_inner());
            core.delete_rule(id, &user)?;
            Ok(json!({ "deleted": true }))
        }

        "set_rule_enabled" => {
            let id: u32 = get_field(&params, "id")?;
            let enabled: bool = get_field(&params, "enabled")?;
            let mut core = state.lock().unwrap_or_else(|e| e.into_inner());
            to_value(core.set_rule_enabled(id, enabled, &user)?)
        }

        "allow_process" => {
            let rule_id: u32 = get_field(&params, "rule_id")?;
            let process: String = get_field(&params, "process")?;
            let mut core = state.lock().unwrap_or_else(|e| e.into_inner());
            to_value(core.allow_process(rule_id, &process, &user)?)
        }

        "blacklist_process" => {
            let rule_id: u32 = get_field(&params, "rule_id")?;
            let process: String = get_field(&params, "process")?;
            let mut core = state.lock().unwrap_or_else(|e| e.into_inner());
            to_value(core.blacklist_process(rule_id, &process, &user)?)
        }

        "allow_paths" => {
            let rule_id: u32 = get_field(&params, "rule_id")?;
            let process: String = get_field(&params, "process")?;
            let paths: Vec<String> = get_field(&params, "paths")?;
            let ack_ids: Vec<i64> = params
                .get("ack_ids")
                .and_then(|v| if v.is_null() { None } else { Some(v.clone()) })
                .map(from_value)
                .transpose()?
                .unwrap_or_default();
            let mut core = state.lock().unwrap_or_else(|e| e.into_inner());
            to_value(core.allow_paths(rule_id, &process, &paths, &ack_ids, &user, auth.can_manage)?)
        }

        "ack_confirmation" => {
            let id: i64 = get_field(&params, "id")?;
            let mut core = state.lock().unwrap_or_else(|e| e.into_inner());
            // A caller without management rights may only answer a
            // still-pending prompt; arbitrary event ids are rejected.
            if !auth.can_manage && core.storage.pending_confirmation(id)?.is_none() {
                return Err("Запрос подтверждения не найден или уже обработан".into());
            }
            let changed = core.ack_confirmation(id, &user)?;
            Ok(json!({ "acknowledged": changed }))
        }

        "set_protection_enabled" => {
            let enabled: bool = get_field(&params, "enabled")?;
            let mut core = state.lock().unwrap_or_else(|e| e.into_inner());
            to_value(core.set_protection_enabled(enabled, &user)?)
        }

        "get_settings" => {
            let core = state.lock().unwrap_or_else(|e| e.into_inner());
            to_value(core.storage.settings())
        }

        "update_settings" => {
            let settings: Settings = from_value(params)?;
            let mut core = state.lock().unwrap_or_else(|e| e.into_inner());
            to_value(core.update_settings(settings, &user)?)
        }

        "get_pending_confirmations" => {
            let core = state.lock().unwrap_or_else(|e| e.into_inner());
            to_value(core.storage.pending_confirmations()?)
        }

        "list_events" => {
            let filter: EventFilter = from_value(filter_from(&params))?;
            let core = state.lock().unwrap_or_else(|e| e.into_inner());
            let (events, total) = core.storage.list_events(&filter)?;
            Ok(json!({ "events": events, "total": total }))
        }

        "get_stats" => {
            let filter: StatsFilter = from_value(filter_from(&params))?;
            let core = state.lock().unwrap_or_else(|e| e.into_inner());
            to_value(core.storage.stats(&filter)?)
        }

        "list_audit" => {
            let limit: i64 = params.get("limit").and_then(|v| v.as_i64()).unwrap_or(200);
            let core = state.lock().unwrap_or_else(|e| e.into_inner());
            to_value(core.storage.list_audit(limit)?)
        }

        other => Err(format!("Неизвестный метод: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn can_manage_rule_requires_elevation_or_trusted_admin() {
        assert!(can_manage_rule(true, false, false));
        assert!(can_manage_rule(true, false, true));
        assert!(can_manage_rule(true, true, true));
        assert!(can_manage_rule(false, true, true));
        // Non-elevated GUI under a regular user cannot manage.
        assert!(!can_manage_rule(false, true, false));
        // Non-elevated PowerShell under an administrator is not trusted.
        assert!(!can_manage_rule(false, false, true));
        assert!(!can_manage_rule(false, false, false));
    }

    #[test]
    fn image_path_normalization_handles_prefix_and_case() {
        let long_prefix = r"\\?\C:\Program Files\FileGuard\FileGuard-GUI.EXE";
        let plain = r"C:\Program Files\FileGuard\fileguard-gui.exe";
        assert_eq!(normalize_image_path(long_prefix), normalize_image_path(plain));
        assert!(image_path_matches(long_prefix, Path::new(plain)));
        assert!(image_path_matches(plain, Path::new(long_prefix)));
        assert!(!image_path_matches(r"C:\Other\fileguard-gui.exe", Path::new(plain)));
        assert_eq!(
            normalize_image_path(r"\\?\UNC\server\share\fg.exe"),
            r"\\server\share\fg.exe"
        );
    }

    #[test]
    fn unknown_pids_are_untrusted() {
        assert!(!is_trusted_gui_pid(0));
        assert!(!is_admin_account_pid(0));
        assert!(!is_admin_account_pid(u32::MAX));
        let auth = ClientAuth::for_pid(0);
        assert!(!auth.can_manage);
        assert!(!auth.elevated);
        assert!(!auth.trusted_client);
    }
}
