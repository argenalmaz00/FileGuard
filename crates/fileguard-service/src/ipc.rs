//! Local control channel for the GUI: a byte-mode named pipe
//! (`\\.\pipe\FileGuardControl`) carrying one JSON request per line and one
//! JSON response per line.
//!
//! Security:
//!  * The pipe DACL allows SYSTEM, Administrators and Authenticated Users
//!    (the latter so a non-elevated GUI can display the monitoring UI and
//!    answer "ask user" prompts).
//!  * Every mutating method requires an elevated client token, verified by
//!    the service via `GetNamedPipeClientProcessId` + `GetTokenInformation(
//!    TokenElevation)`, EXCEPT answering an active "ask user" prompt:
//!    `ack_confirmation` (keep blocked) and `allow_paths` (allow the
//!    requested objects). Those two are validated in `Core` to apply only to
//!    a rule in ask mode and to currently pending confirmations, so an
//!    ordinary user can answer a prompt but cannot change rules, whitelist a
//!    program into a blocking rule, blacklist it or change any other state.

use std::ffi::c_void;
use std::io::{BufRead, BufReader, Write};
use std::mem::size_of;
use std::os::windows::io::{FromRawHandle, RawHandle};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenElevation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId, PIPE_READMODE_BYTE,
    PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION};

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
    let elevated = unsafe { is_elevated_pid(pid) };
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
        let resp = handle_line(&state, trimmed, pid, elevated);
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

fn handle_line(state: &Arc<Mutex<Core>>, line: &str, pid: u32, elevated: bool) -> String {
    let req: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(e) => return err_response(Value::Null, format!("Некорректный JSON-запрос: {e}")),
    };
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or(Value::Null);
    match dispatch(state, method, params, pid, elevated) {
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

fn dispatch(state: &Arc<Mutex<Core>>, method: &str, params: Value, pid: u32, elevated: bool) -> Result<Value, String> {
    let user = if elevated {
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
    // Answering an active "ask user" prompt is allowed without elevation;
    // `Core::allow_paths` and the handler below enforce that restriction.
    let ask_prompt_reply = matches!(method, "ack_confirmation" | "allow_paths");
    if mutating && !elevated && !ask_prompt_reply {
        return Err("Требуются права администратора: запустите графический интерфейс от имени администратора".into());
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
            Ok(to_value(ServiceInfo {
                version: SERVICE_VERSION.to_string(),
                db_path: db_path().display().to_string(),
                data_dir: data_dir().display().to_string(),
                driver_path: format!(r"{driver}\System32\drivers\FileGuardFilter.sys"),
                install_dir,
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
            to_value(core.add_rule(rule)?)
        }

        "update_rule" => {
            let rule: Rule = from_value(params)?;
            let mut core = state.lock().unwrap_or_else(|e| e.into_inner());
            to_value(core.update_rule(rule)?)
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
            to_value(core.allow_paths(rule_id, &process, &paths, &ack_ids, &user, elevated)?)
        }

        "ack_confirmation" => {
            let id: i64 = get_field(&params, "id")?;
            let core = state.lock().unwrap_or_else(|e| e.into_inner());
            // A non-elevated caller may only answer a still-pending prompt;
            // arbitrary event ids are rejected.
            if !elevated && core.storage.pending_confirmation(id)?.is_none() {
                return Err("Запрос подтверждения не найден или уже обработан".into());
            }
            let changed = core.storage.ack_confirmation(id)?;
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
