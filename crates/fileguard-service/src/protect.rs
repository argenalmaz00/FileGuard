//! Self-protection for the FileGuard service (`FileGuardService`) and the
//! MiniFilter driver service (`FileGuardFilter`).
//!
//! While running under the SCM as LocalSystem the service periodically
//! (re)applies:
//!  * a hardened DACL on both service objects: SYSTEM full control,
//!    Administrators may query, start and change the DACL (`WRITE_DAC` is
//!    deliberately kept as a recovery/maintenance path) but cannot stop,
//!    pause, reconfigure, delete or take ownership, and Interactive /
//!    Service Users are read-only;
//!  * start type `auto` for the service and `system` for the driver;
//!  * failure actions (restart after 5 s / 15 s / 60 s, reset 24 h) with
//!    non-crash failure handling so the SCM restarts the service if it is
//!    terminated;
//!  * the `HKLM\...\Run\FileGuard` autostart entry for the GUI;
//!  * restarts the driver service if it was stopped/unloaded while the
//!    service is running.
//!
//! Maintenance mode is controlled by a marker file
//! `%ProgramData%\FileGuard\maintenance.flag`. The data directory is
//! admin-only, so an unprivileged user cannot create it. While the marker
//! exists the watchdog skips all enforcement, which lets the elevated
//! installer reset the DACL, delete/kill the service and replace the
//! driver. The service removes a stale marker on startup.

use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use windows_sys::Win32::Foundation::{GetLastError, LocalFree, ERROR_SUCCESS};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE,
    KEY_QUERY_VALUE, KEY_SET_VALUE, KEY_WOW64_64KEY, REG_SZ, REG_VALUE_TYPE,
};
use windows_sys::Win32::System::Services::{
    ChangeServiceConfig2W, ChangeServiceConfigW, CloseServiceHandle, OpenSCManagerW, OpenServiceW,
    QueryServiceStatus, SC_ACTION, SC_ACTION_RESTART, SC_HANDLE, SC_MANAGER_CONNECT,
    SERVICE_ALL_ACCESS, SERVICE_AUTO_START, SERVICE_CONFIG_FAILURE_ACTIONS,
    SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, SERVICE_FAILURE_ACTIONSW, SERVICE_FAILURE_ACTIONS_FLAG,
    SERVICE_NO_CHANGE, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS,
    SERVICE_SYSTEM_START, SetServiceObjectSecurity, StartServiceW,
};

use crate::state::{data_dir, log_line};

pub const SERVICE_NAME: &str = "FileGuardService";
pub const DRIVER_NAME: &str = "FileGuardFilter";

/// Hardened service DACL (same for the service and the driver):
///   SY - SYSTEM: full control (GA)
///   BA - Administrators: query config/status, enumerate dependents, start,
///        interrogate, user-defined control, read control and WRITE_DAC.
///        No stop (WP), no change config (DC), no delete (SD), no WRITE_OWNER.
///   IU / SU - Interactive Users / Service Users: read-only.
///
/// BA deliberately keeps `WD` so an elevated administrator can always reset
/// the DACL for maintenance/recovery; no `P` prefix so `sc.exe sdset` accepts
/// the exact same string.
const HARDENED_SDDL: &str =
    "D:(A;;GA;;;SY)(A;;CCLCSWRPLOCRRCWD;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";

const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_VALUE: &str = "FileGuard";

static SELF_PROTECTED: AtomicBool = AtomicBool::new(false);
static MAINTENANCE_LOGGED: AtomicBool = AtomicBool::new(false);
static LAST_ERROR: Mutex<Option<String>> = Mutex::new(None);

/// SDDL applied by the watchdog (exposed for tests/reuse).
pub fn sddl_hardened() -> &'static str {
    HARDENED_SDDL
}

/// Path of the maintenance marker that temporarily pauses the watchdog.
fn maintenance_marker_path() -> PathBuf {
    data_dir().join("maintenance.flag")
}

/// Removes the maintenance marker (ignores a missing file). Called once by
/// the service when it starts under the SCM, and by the installer after
/// maintenance is finished.
pub fn clear_maintenance_marker() {
    match std::fs::remove_file(maintenance_marker_path()) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => log_line(&format!(
            "Не удалось удалить файл обслуживания maintenance.flag: {e}"
        )),
    }
}

pub fn is_self_protected() -> bool {
    SELF_PROTECTED.load(Ordering::SeqCst)
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn last_error_code() -> u32 {
    unsafe { GetLastError() }
}

/// Applies the hardened DACL to a service object.
fn set_service_dacl(svc: SC_HANDLE, sddl: &str) -> bool {
    let wsddl = wide(sddl);
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: `wsddl` is a valid NUL-terminated wide string; the returned
    // descriptor is released with LocalFree below.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wsddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        return false;
    }
    // SAFETY: `svc` is an open service handle and `sd` a valid descriptor.
    let applied = unsafe { SetServiceObjectSecurity(svc, DACL_SECURITY_INFORMATION, sd) };
    unsafe {
        LocalFree(sd as *mut c_void);
    }
    applied != 0
}

fn change_start_type(svc: SC_HANDLE, start_type: u32) -> bool {
    // SAFETY: `svc` is an open service handle; all optional strings/pointers
    // are null (SERVICE_NO_CHANGE keeps the corresponding setting).
    let ok = unsafe {
        ChangeServiceConfigW(
            svc,
            SERVICE_NO_CHANGE,
            start_type,
            SERVICE_NO_CHANGE,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    ok != 0
}

/// Delays (ms) for the SCM failure actions: after the service process is
/// killed the SCM restarts it repeatedly. Twelve restart actions make
/// repeated `taskkill /F` ineffective within the 24 h reset period (the
/// watchdog re-applies them every 2 s while the service runs).
const RESTART_DELAYS_MS: [u32; 12] = [
    5000, 15000, 60000, 60000, 60000, 60000, 60000, 60000, 60000, 60000, 60000, 60000,
];

/// Applies recovery actions (reset 24 h, restart with increasing delays) and
/// enables them for non-crash failures too.
fn configure_failure_actions(svc: SC_HANDLE) -> bool {
    let mut actions: Vec<SC_ACTION> = RESTART_DELAYS_MS
        .iter()
        .map(|&delay| SC_ACTION { Type: SC_ACTION_RESTART, Delay: delay })
        .collect();
    let fa = SERVICE_FAILURE_ACTIONSW {
        dwResetPeriod: 86400,
        lpRebootMsg: std::ptr::null_mut(),
        lpCommand: std::ptr::null_mut(),
        cActions: actions.len() as u32,
        lpsaActions: actions.as_mut_ptr(),
    };
    // SAFETY: `svc` is open; the struct outlives the call.
    let ok = unsafe {
        ChangeServiceConfig2W(
            svc,
            SERVICE_CONFIG_FAILURE_ACTIONS,
            &fa as *const SERVICE_FAILURE_ACTIONSW as *const c_void,
        )
    };
    if ok == 0 {
        return false;
    }
    let flag = SERVICE_FAILURE_ACTIONS_FLAG {
        fFailureActionsOnNonCrashFailures: 1,
    };
    // SAFETY: `svc` is open; the struct outlives the call.
    let ok = unsafe {
        ChangeServiceConfig2W(
            svc,
            SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
            &flag as *const SERVICE_FAILURE_ACTIONS_FLAG as *const c_void,
        )
    };
    ok != 0
}

fn ensure_service(scm: SC_HANDLE, errors: &mut Vec<String>) -> bool {
    let name = wide(SERVICE_NAME);
    // SAFETY: `scm` is an open SCM handle and `name` a valid wide string.
    let svc = unsafe { OpenServiceW(scm, name.as_ptr(), SERVICE_ALL_ACCESS) };
    if svc.is_null() {
        errors.push(format!(
            "не удалось открыть службу {SERVICE_NAME} (ошибка {})",
            last_error_code()
        ));
        return false;
    }
    let mut ok = true;
    if !change_start_type(svc, SERVICE_AUTO_START) {
        ok = false;
        errors.push(format!(
            "ChangeServiceConfigW({SERVICE_NAME}, auto): ошибка {}",
            last_error_code()
        ));
    }
    if !configure_failure_actions(svc) {
        ok = false;
        errors.push(format!(
            "ChangeServiceConfig2W({SERVICE_NAME}, failure actions): ошибка {}",
            last_error_code()
        ));
    }
    if !set_service_dacl(svc, sddl_hardened()) {
        ok = false;
        errors.push(format!(
            "SetServiceObjectSecurity({SERVICE_NAME}): ошибка {}",
            last_error_code()
        ));
    }
    // SAFETY: `svc` was opened above and is closed exactly once.
    unsafe { CloseServiceHandle(svc) };
    ok
}

fn ensure_driver(scm: SC_HANDLE, errors: &mut Vec<String>) -> bool {
    let name = wide(DRIVER_NAME);
    // SAFETY: `scm` is an open SCM handle and `name` a valid wide string.
    let drv = unsafe { OpenServiceW(scm, name.as_ptr(), SERVICE_ALL_ACCESS) };
    if drv.is_null() {
        errors.push(format!(
            "не удалось открыть {DRIVER_NAME} (ошибка {})",
            last_error_code()
        ));
        return false;
    }
    let mut ok = true;
    if !change_start_type(drv, SERVICE_SYSTEM_START) {
        ok = false;
        errors.push(format!(
            "ChangeServiceConfigW({DRIVER_NAME}, system): ошибка {}",
            last_error_code()
        ));
    }
    if !set_service_dacl(drv, sddl_hardened()) {
        ok = false;
        errors.push(format!(
            "SetServiceObjectSecurity({DRIVER_NAME}): ошибка {}",
            last_error_code()
        ));
    }
    let mut status = SERVICE_STATUS::default();
    // SAFETY: `drv` is open and `status` is a valid out pointer.
    let queried = unsafe { QueryServiceStatus(drv, &mut status) };
    if queried == 0 {
        ok = false;
        errors.push(format!(
            "QueryServiceStatus({DRIVER_NAME}): ошибка {}",
            last_error_code()
        ));
    } else if status.dwCurrentState != SERVICE_RUNNING
        && status.dwCurrentState != SERVICE_START_PENDING
    {
        // SAFETY: `drv` is open; StartServiceW takes no arguments here.
        let started = unsafe { StartServiceW(drv, 0, std::ptr::null()) };
        if started == 0 {
            let code = last_error_code();
            // 1056 = ERROR_SERVICE_ALREADY_RUNNING (benign race).
            if code != 1056 {
                ok = false;
                errors.push(format!("StartServiceW({DRIVER_NAME}): ошибка {code}"));
            }
        }
    }
    // SAFETY: `drv` was opened above and is closed exactly once.
    unsafe { CloseServiceHandle(drv) };
    ok
}

/// Pure helper: builds the expected autostart command line for a GUI path
/// (always quoted so paths with spaces work, followed by `--autostart`).
fn format_autostart_command(gui_path: &Path) -> String {
    format!("\"{}\" --autostart", gui_path.display())
}

/// Expected `HKLM\...\Run\FileGuard` value: the installed GUI next to the
/// service executable with `--autostart`.
fn expected_autostart_command() -> Option<String> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    Some(format_autostart_command(&dir.join("fileguard-gui.exe")))
}

fn read_autostart_value() -> Option<String> {
    let key = wide(RUN_KEY);
    let mut hkey: HKEY = std::ptr::null_mut();
    // SAFETY: valid wide key path and out pointer.
    let rc = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            0,
            KEY_QUERY_VALUE | KEY_WOW64_64KEY,
            &mut hkey,
        )
    };
    if rc != ERROR_SUCCESS || hkey.is_null() {
        if !hkey.is_null() {
            unsafe { RegCloseKey(hkey) };
        }
        return None;
    }
    let value = wide(RUN_VALUE);
    let mut ty: REG_VALUE_TYPE = 0;
    let mut cb: u32 = 0;
    // SAFETY: `hkey` is open; first call with null data queries the size.
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            value.as_ptr(),
            std::ptr::null(),
            &mut ty,
            std::ptr::null_mut(),
            &mut cb,
        )
    };
    if rc != ERROR_SUCCESS || ty != REG_SZ || cb == 0 || cb > (1 << 20) {
        unsafe { RegCloseKey(hkey) };
        return None;
    }
    let mut bytes = vec![0u8; cb as usize];
    // SAFETY: `bytes` has `cb` bytes; `cb` is updated with the actual size.
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            value.as_ptr(),
            std::ptr::null(),
            &mut ty,
            bytes.as_mut_ptr(),
            &mut cb,
        )
    };
    // SAFETY: closing the key handle opened above.
    unsafe { RegCloseKey(hkey) };
    if rc != ERROR_SUCCESS || ty != REG_SZ {
        return None;
    }
    bytes.truncate(cb as usize);
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
    Some(String::from_utf16_lossy(&units[..end]))
}

fn write_autostart_value(expected: &str) -> bool {
    let key = wide(RUN_KEY);
    let mut hkey: HKEY = std::ptr::null_mut();
    // SAFETY: valid wide key path and out pointer.
    let rc = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            0,
            KEY_SET_VALUE | KEY_WOW64_64KEY,
            &mut hkey,
        )
    };
    if rc != ERROR_SUCCESS || hkey.is_null() {
        if !hkey.is_null() {
            unsafe { RegCloseKey(hkey) };
        }
        return false;
    }
    let value = wide(RUN_VALUE);
    let data: Vec<u16> = expected.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: `data` is a valid REG_SZ byte buffer of `data.len() * 2` bytes.
    let rc = unsafe {
        RegSetValueExW(
            hkey,
            value.as_ptr(),
            0,
            REG_SZ,
            data.as_ptr() as *const u8,
            (data.len() * 2) as u32,
        )
    };
    // SAFETY: closing the key handle opened above.
    unsafe { RegCloseKey(hkey) };
    rc == ERROR_SUCCESS
}

/// Returns `(matches_expected, expected_command)`.
pub fn autostart_state() -> (bool, String) {
    let expected = expected_autostart_command().unwrap_or_default();
    if expected.is_empty() {
        return (false, expected);
    }
    let ok = read_autostart_value()
        .map(|v| v.eq_ignore_ascii_case(&expected))
        .unwrap_or(false);
    (ok, expected)
}

/// Ensures the Run value matches the expected command; writes it if not.
pub fn ensure_autostart() -> bool {
    let Some(expected) = expected_autostart_command() else {
        return false;
    };
    if read_autostart_value()
        .map(|v| v.eq_ignore_ascii_case(&expected))
        .unwrap_or(false)
    {
        return true;
    }
    write_autostart_value(&expected)
}

fn finish_apply(ok: bool, errors: Vec<String>) {
    let was = SELF_PROTECTED.swap(ok, Ordering::SeqCst);
    let mut last = LAST_ERROR.lock().unwrap_or_else(|e| e.into_inner());
    if errors.is_empty() {
        if last.take().is_some() {
            log_line("Самозащита FileGuard восстановлена: служба и драйвер защищены.");
        }
    } else {
        let msg = format!("Самозащита FileGuard: {}", errors.join("; "));
        if last.as_deref() != Some(msg.as_str()) {
            log_line(&msg);
            *last = Some(msg);
        }
    }
    if ok && !was {
        log_line(
            "Самозащита FileGuard применена: DACL службы и драйвера, автозапуск и перезапуск драйвера.",
        );
    }
}

/// Applies all hardening measures. Safe to call repeatedly; never panics.
/// Returns `true` when the service and driver DACLs/config were ensured.
pub fn apply_all() -> bool {
    let mut errors: Vec<String> = Vec::new();
    // SAFETY: plain SCM connect with null machine/database names.
    let scm = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
    if scm.is_null() {
        errors.push(format!("OpenSCManagerW: ошибка {}", last_error_code()));
        finish_apply(false, errors);
        return false;
    }
    let svc_ok = ensure_service(scm, &mut errors);
    let drv_ok = ensure_driver(scm, &mut errors);
    // SAFETY: `scm` was opened above and is closed exactly once.
    unsafe { CloseServiceHandle(scm) };
    if !ensure_autostart() {
        errors.push("не удалось зарегистрировать автозапуск GUI (HKLM Run\\FileGuard)".into());
    }
    let ok = svc_ok && drv_ok;
    finish_apply(ok, errors);
    ok
}

/// Called periodically by the service worker. Skips all enforcement while
/// the maintenance marker exists (log once per marker transition).
pub fn watchdog_tick() {
    if maintenance_marker_path().exists() {
        if !MAINTENANCE_LOGGED.swap(true, Ordering::SeqCst) {
            log_line(
                "Обнаружен файл обслуживания maintenance.flag: самозащита и автозапуск приостановлены.",
            );
        }
        return;
    }
    if MAINTENANCE_LOGGED.swap(false, Ordering::SeqCst) {
        log_line("Файл обслуживания maintenance.flag удалён: самозащита возобновлена.");
    }
    apply_all();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn autostart_command_quotes_path_with_spaces() {
        let with_spaces = Path::new(r"C:\Program Files\FileGuard\fileguard-gui.exe");
        assert_eq!(
            format_autostart_command(with_spaces),
            "\"C:\\Program Files\\FileGuard\\fileguard-gui.exe\" --autostart"
        );
        let plain = Path::new(r"C:\FileGuard\fileguard-gui.exe");
        assert_eq!(
            format_autostart_command(plain),
            "\"C:\\FileGuard\\fileguard-gui.exe\" --autostart"
        );
    }

    #[test]
    fn failure_actions_restart_repeatedly() {
        assert!(RESTART_DELAYS_MS.len() >= 10);
        assert_eq!(RESTART_DELAYS_MS[0], 5000);
        assert_eq!(RESTART_DELAYS_MS[1], 15000);
        assert!(RESTART_DELAYS_MS.iter().all(|&d| d >= 5000));
    }

    #[test]
    fn hardened_sddl_is_stable_for_sc_sdset() {
        let sddl = sddl_hardened();
        assert_eq!(sddl, HARDENED_SDDL);
        assert!(sddl.starts_with("D:"));
        assert!(!sddl.starts_with("D:P"));
        for part in [
            "(A;;GA;;;SY)",
            "(A;;CCLCSWRPLOCRRCWD;;;BA)",
            "(A;;CCLCSWLOCRRC;;;IU)",
            "(A;;CCLCSWLOCRRC;;;SU)",
        ] {
            assert!(sddl.contains(part), "missing {part}");
        }
        // No stop/pause/change-config/delete/write-owner for Administrators.
        let ba = sddl
            .split("(A;;")
            .find(|s| s.starts_with("CCLCSWRPLOCRRCWD;;;BA)"))
            .expect("BA ACE present");
        let perms = ba.split(';').next().unwrap_or("");
        for forbidden in ["WP", "DT", "DC", "SD", "WO"] {
            assert!(!perms.contains(forbidden), "BA must not have {forbidden}");
        }
    }
}
