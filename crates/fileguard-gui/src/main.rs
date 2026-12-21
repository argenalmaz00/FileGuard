#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! FileGuard GUI: Russian-language egui/eframe desktop client for the
//! FileGuard service. Talks to the service over the local control pipe
//! (see `ipc.rs`); all protection decisions are taken in the kernel driver.
//!
//! The GUI is a client of the service: whether the user may change rules and
//! settings is decided by the service (`ServiceInfo::can_manage`); the client
//! only renders that state. The separate settings window (`--settings`), the
//! rule editor (`--rule-editor`) and the quick rule wizard (`--rule-wizard`)
//! are all opened WITHOUT elevation: the user can browse and prepare changes
//! right away, and administrator rights (UAC) are requested only when the
//! user clicks «Сохранить» / «Создать правило». That click starts an elevated
//! helper (`--apply-settings` / `--apply-rule`) which applies the change to
//! the service and reports the result back to the window. The same pattern
//! (`--apply-notif-action`) lets the «Разрешить» button of a blocked-application
//! notification request UAC elevation when the service did not grant this
//! client management rights.
//! The visual language is the "Paper Ledger" design (`theme.rs`): the
//! palette follows the Windows light/dark app setting live.

mod ipc;
mod sound;
mod theme;
mod tray;
mod winicons;

use std::collections::{HashMap, HashSet};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, CursorIcon, FontData, FontDefinitions, FontFamily,
    FontId, Frame, Layout, Margin, PointerButton, Rect, ResizeDirection, RichText, ScrollArea,
    Sense, Stroke, StrokeKind, TextStyle, Ui, ViewportCommand,
};
use fileguard_core::*;
use fileguard_protocol::paths::normalize_dos_path;
use fileguard_protocol::*;
use ipc::{Command, Snapshot};
use theme::*;

// ---------------------------------------------------------------------------
// Palette
// ---------------------------------------------------------------------------
// Colours live in `theme` (Impeccable "Paper and Instruments": light
// "Paper Ledger" and its dark counterpart; the active palette follows the
// Windows app-mode setting). Use the `col_*()` accessors below instead of
// hard-coded colours.

// Custom window chrome geometry (logical points).
/// Height of the custom title bar.
const TITLEBAR_H: f32 = 36.0;
/// Width of one caption button (minimize / maximize / close).
const CAPTION_BTN_W: f32 = 46.0;
/// Thickness of the invisible resize handles along the window edges.
const RESIZE_BORDER: f32 = 6.0;
/// Size of the invisible square resize handles in the window corners.
const RESIZE_CORNER: f32 = 14.0;

// Geometry and timing of the separate bottom-right notification window.
const NOTIF_W: f32 = 432.0;
const NOTIF_MARGIN: f32 = 14.0;
/// Vertical gap between stacked notification cards.
const NOTIF_GAP: f32 = 10.0;
/// At most this many cards are visible at once; the rest wait in the queue.
const NOTIF_MAX_VISIBLE: usize = 3;
/// Visible rows of the object list before the list becomes scrollable.
const NOTIF_LIST_MAX_ROWS: usize = 3;
const NOTIF_ROW_H: f32 = 28.0;
const ENTER_SECS: f32 = 0.30;
const LEAVE_SECS: f32 = 0.22;
const NOTIF_AUTO_CLOSE_SECS: u64 = 18;
/// Idle time after which the auto-close countdown of notification cards
/// pauses: a user who stepped away for a short while must find the card still
/// on screen when they come back. The countdown resumes on the next input.
const NOTIF_IDLE_PAUSE_MS: u64 = 10_000;
const NOTIF_MAX_ENTRIES: usize = 64;
const NOTIF_MAX_QUEUE: usize = 24;
/// How many missed notifications are kept for the Overview list.
const MISSED_MAX_ITEMS: usize = 50;
/// Compact missed-notification rows shown on the Overview before the full list.
const MISSED_COMPACT_ROWS: usize = 2;
/// Maximum height of the object list inside the missed-notification modal.
const MISSED_ENTRIES_MAX_H: f32 = 150.0;

// ---------------------------------------------------------------------------
// Small utilities
// ---------------------------------------------------------------------------

/// True when the process was started by the HKLM Run autostart entry, i.e.
/// with the `--autostart` switch. Such a launch only puts the GUI into the
/// notification area; it must not open or focus the main window at logon.
fn is_autostart_launch(args: &[String]) -> bool {
    args.iter().any(|a| a.eq_ignore_ascii_case("--autostart"))
}

/// True when the GUI was started as the separate settings window. The main
/// window launches this mode through `ShellExecuteW("runas")`, so the process
/// runs elevated and does not set up a tray icon or the notification window.
fn is_settings_launch(args: &[String]) -> bool {
    args.iter().any(|a| a.eq_ignore_ascii_case("--settings"))
}

/// How the current process was launched. The main window owns the tray icon
/// and notifications; the settings, rule-editor and quick rule-wizard windows
/// are separate plain (non-elevated) native windows without a tray icon that
/// ask for UAC only when the user saves.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum WindowMode {
    Main,
    Settings,
    RuleEditor,
    RuleWizard,
}

/// Request passed on the command line to the separate rule-editor window:
/// either compose a new rule (optionally prefilled with one protected path
/// and its kind `file`/`folder`/`disk`) or edit an existing rule by id.
#[derive(Clone, Debug, PartialEq)]
enum RuleEditorLaunch {
    New { path: Option<(String, String)> },
    Edit(u32),
}

/// Parses the `--rule-editor` launch switches. Returns `None` when the process
/// was not started as the rule-editor window (e.g. plain launch, `--settings`
/// or `--autostart`), or when `--edit` carries a missing/invalid identifier.
fn parse_rule_editor_launch(args: &[String]) -> Option<RuleEditorLaunch> {
    let mut rule_editor = false;
    let mut edit_seen = false;
    let mut edit_id: Option<u32> = None;
    let mut path: Option<String> = None;
    let mut kind: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a.eq_ignore_ascii_case("--rule-editor") {
            rule_editor = true;
        } else if a.eq_ignore_ascii_case("--new") {
            // `--new` is the default when no sub-switch is given.
        } else if a.eq_ignore_ascii_case("--edit") {
            edit_seen = true;
            edit_id = args.get(i + 1).and_then(|v| v.parse::<u32>().ok());
            i += 1;
        } else if a.eq_ignore_ascii_case("--path") {
            if let Some(v) = args.get(i + 1) {
                path = Some(v.clone());
                i += 1;
            }
        } else if a.eq_ignore_ascii_case("--kind") {
            if let Some(v) = args.get(i + 1) {
                kind = Some(v.to_ascii_lowercase());
                i += 1;
            }
        }
        i += 1;
    }
    if !rule_editor {
        return None;
    }
    if edit_seen {
        return edit_id.map(RuleEditorLaunch::Edit);
    }
    let path = path.map(|p| {
        let k = match kind.as_deref() {
            Some("file") => "file",
            Some("disk") => "disk",
            _ => "folder",
        };
        (p, k.to_string())
    });
    Some(RuleEditorLaunch::New { path })
}

fn is_rule_editor_launch(args: &[String]) -> bool {
    parse_rule_editor_launch(args).is_some()
}

/// True when the GUI was started as the quick step-by-step rule creator
/// (`--rule-wizard`, optionally with `--path`/`--kind`). The wizard is an
/// ordinary non-elevated window; elevation happens only on «Создать правило».
fn is_rule_wizard_launch(args: &[String]) -> bool {
    args.iter().any(|a| a.eq_ignore_ascii_case("--rule-wizard"))
}

/// Parses the `--rule-wizard` launch switches. Returns `None` when the process
/// was not started as the wizard; otherwise `New { path }` with an optional
/// preselected protected object.
fn parse_rule_wizard_launch(args: &[String]) -> Option<RuleEditorLaunch> {
    if !is_rule_wizard_launch(args) {
        return None;
    }
    let mut path: Option<String> = None;
    let mut kind: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a.eq_ignore_ascii_case("--path") {
            if let Some(v) = args.get(i + 1) {
                path = Some(v.clone());
                i += 1;
            }
        } else if a.eq_ignore_ascii_case("--kind") {
            if let Some(v) = args.get(i + 1) {
                kind = Some(v.to_ascii_lowercase());
                i += 1;
            }
        }
        i += 1;
    }
    let path = path.map(|p| {
        let k = match kind.as_deref() {
            Some("file") => "file",
            Some("disk") => "disk",
            _ => "folder",
        };
        (p, k.to_string())
    });
    Some(RuleEditorLaunch::New { path })
}

/// Quotes one argument following the standard Windows `CommandLineToArgvW`
/// rules, so paths with spaces, quotes or trailing backslashes survive the
/// trip through `ShellExecuteW` and `std::env::args`.
fn quote_windows_arg(arg: &str) -> String {
    if arg.is_empty() {
        return "\"\"".to_string();
    }
    let needs_quotes = arg
        .chars()
        .any(|c| matches!(c, ' ' | '\t' | '\n' | '\r' | '"'));
    if !needs_quotes {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for c in arg.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            _ => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(c);
            }
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Logical arguments passed to the rule-editor process for `launch`.
fn rule_editor_params(launch: &RuleEditorLaunch) -> Vec<String> {
    let mut params = vec!["--rule-editor".to_string()];
    match launch {
        RuleEditorLaunch::New { path } => {
            params.push("--new".to_string());
            if let Some((path, kind)) = path {
                params.push("--path".to_string());
                params.push(path.clone());
                params.push("--kind".to_string());
                params.push(kind.clone());
            }
        }
        RuleEditorLaunch::Edit(id) => {
            params.push("--edit".to_string());
            params.push(id.to_string());
        }
    }
    params
}

/// One command-line string for `ShellExecuteW`, with every argument quoted.
/// Kept for the launch-flag tests (the windows are now started as plain
/// processes with an argument vector, see [`launch_plain_with_args`]).
#[cfg(test)]
fn rule_editor_command_line(launch: &RuleEditorLaunch) -> String {
    rule_editor_params(launch)
        .iter()
        .map(|a| quote_windows_arg(a))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Launches the current executable elevated (UAC `runas`) with `params`.
/// Returns a user-facing error when elevation was cancelled or unavailable.
fn launch_elevated_with_params(params: &str, window_name: &str) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let exe = std::env::current_exe()
        .map_err(|e| format!("Не удалось определить путь к FileGuard: {e}"))?;
    let exe_w: Vec<u16> = exe
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let verb_w: Vec<u16> = "runas".encode_utf16().chain(std::iter::once(0)).collect();
    let params_w: Vec<u16> = params.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: all pointers are valid NUL-terminated UTF-16 strings that live
    // for the duration of the call; ShellExecuteW does not retain them.
    let r = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb_w.as_ptr(),
            exe_w.as_ptr(),
            params_w.as_ptr(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    // ShellExecuteW returns a value > 32 on success, otherwise an error code.
    if r as isize > 32 {
        Ok(())
    } else {
        Err(format!(
            "{window_name}: запуск от имени администратора отменён или недоступен (код {})",
            r as isize
        ))
    }
}

/// Launches the current executable as a plain (non-elevated) detached process
/// with `args`. Used for the settings, rule-editor and quick-wizard windows:
/// opening any of them never triggers UAC.
fn launch_plain_with_args(args: &[String], fail_prefix: &str) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    use std::process::{Command as ProcCommand, Stdio};
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    let exe = std::env::current_exe()
        .map_err(|e| format!("Не удалось определить путь к FileGuard: {e}"))?;
    let mut cmd = ProcCommand::new(exe);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS);
    cmd.spawn()
        .map(|_| ())
        .map_err(|e| format!("{fail_prefix}: {e}"))
}

/// Launches the separate settings window as a plain (non-elevated) process.
/// Opening settings never triggers UAC: the window shows the stored values
/// immediately, and elevation is requested only when the user saves a change
/// (`--apply-settings`, see [`parse_apply_settings`]). Failure to spawn is
/// returned as a user-facing message.
fn launch_settings_plain() -> Result<(), String> {
    launch_plain_with_args(&["--settings".to_string()], "Окно настроек не открыто")
}

/// Launches the separate rule-editor window WITHOUT elevation. The window
/// prepares the rule locally; UAC is requested only when the user clicks
/// «Создать правило» / «Сохранить изменения» (`--apply-rule`).
fn launch_rule_editor_plain(launch: &RuleEditorLaunch) -> Result<(), String> {
    launch_plain_with_args(&rule_editor_params(launch), "Окно правила защиты не открыто")
}

/// Launches the separate quick rule wizard (`--rule-wizard`) WITHOUT elevation.
fn launch_rule_wizard_plain() -> Result<(), String> {
    launch_plain_with_args(&["--rule-wizard".to_string()], "Окно быстрого создания правила не открыто")
}

/// Parses the elevated helper switches `--apply-settings <0|1> <days>`.
/// Returns `Some((protection_enabled, retention_days))` when the process was
/// started by the "Сохранить" button of a non-elevated settings window, which
/// relaunches itself through UAC with exactly these arguments.
fn parse_apply_settings(args: &[String]) -> Option<(bool, i64)> {
    let mut i = 0;
    while i < args.len() {
        if args[i].eq_ignore_ascii_case("--apply-settings") {
            let enabled = match args.get(i + 1)?.as_str() {
                "1" => true,
                "0" => false,
                _ => return None,
            };
            let days: i64 = args.get(i + 2)?.parse().ok()?;
            if days < 0 {
                return None;
            }
            return Some((enabled, days));
        }
        i += 1;
    }
    None
}

/// True when the current process token is elevated (started through UAC or
/// from an already elevated parent). The rule editor and wizard use this to
/// decide whether a save can go straight to the service or must be handed to
/// the elevated `--apply-rule` helper.
fn is_process_elevated() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    // SAFETY: the token handle is opened for the current process, queried for
    // a fixed-size TOKEN_ELEVATION value and closed before returning.
    unsafe {
        let mut tok: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) == 0 || tok.is_null() {
            return false;
        }
        let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut len: u32 = 0;
        let ok = GetTokenInformation(
            tok,
            TokenElevation,
            &mut elev as *mut TOKEN_ELEVATION as *mut core::ffi::c_void,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        );
        CloseHandle(tok);
        ok != 0 && elev.TokenIsElevated != 0
    }
}

/// Request written to a temporary JSON file by the non-elevated rule editor
/// (or quick wizard) and executed by the elevated `--apply-rule` helper.
#[derive(serde::Serialize, serde::Deserialize)]
struct ApplyRuleRequest {
    /// `false` — add a new rule, `true` — update the rule with `id`.
    #[serde(default)]
    update: bool,
    #[serde(default)]
    id: u32,
    rule: Rule,
}

/// Parses the elevated helper switches
/// `--apply-rule <request.json> <result-file>`. The helper reads the rule,
/// calls `add_rule`/`update_rule`, writes `ok` or `err:<message>` to the
/// result file and exits without opening a window.
fn parse_apply_rule(args: &[String]) -> Option<(String, String)> {
    let idx = args
        .iter()
        .position(|a| a.eq_ignore_ascii_case("--apply-rule"))?;
    let request = args.get(idx + 1)?.clone();
    let result = args.get(idx + 2)?.clone();
    Some((request, result))
}

/// Executes one `--apply-rule` request against the service (synchronous).
fn apply_rule_from_file(request_path: &str) -> Result<(), String> {
    let text = std::fs::read_to_string(request_path)
        .map_err(|e| format!("Не удалось прочитать задание правила: {e}"))?;
    let mut req: ApplyRuleRequest = serde_json::from_str(&text)
        .map_err(|e| format!("Некорректное задание правила: {e}"))?;
    let op = 1;
    let cmd = if req.update {
        req.rule.id = req.id;
        Command::UpdateRule { op, rule: req.rule }
    } else {
        req.rule.id = 0;
        Command::AddRule { op, rule: req.rule }
    };
    ipc::execute_sync(cmd)
}

/// Result-file format shared by the elevated helpers: `ok` on success and
/// `err:<message>` on failure.
fn helper_result_text(outcome: &Result<(), String>) -> String {
    match outcome {
        Ok(()) => "ok".to_string(),
        Err(e) => format!("err:{e}"),
    }
}

/// Parses the result file written by an elevated helper. An empty error text
/// falls back to a generic failure message.
fn parse_helper_result(text: &str) -> Result<(), String> {
    let text = text.trim();
    if text == "ok" {
        Ok(())
    } else {
        let msg = text.strip_prefix("err:").unwrap_or(text).trim();
        Err(if msg.is_empty() {
            "Операция не выполнена".to_string()
        } else {
            msg.to_string()
        })
    }
}

/// Request written to a temporary JSON file and executed by the elevated
/// `--apply-notif-action` helper when the «Разрешить» action of a notification
/// card changes protection rules and this client lacks management rights.
/// Plain-denial allows carry an empty `ack_ids` list (they answer no «Спрашивать
/// пользователя» prompt); pending confirmation rows acknowledge their event id.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum NotifActionRequest {
    AllowPaths {
        rule_id: u32,
        process: String,
        paths: Vec<String>,
        #[serde(default)]
        ack_ids: Vec<i64>,
    },
    BlacklistProcess {
        rule_id: u32,
        process: String,
    },
}

impl NotifActionRequest {
    /// The synchronous IPC command the helper sends to the service.
    fn into_command(self) -> Command {
        match self {
            NotifActionRequest::AllowPaths {
                rule_id,
                process,
                paths,
                ack_ids,
            } => Command::AllowPaths {
                op: 1,
                rule_id,
                process,
                paths,
                ack_ids,
            },
            NotifActionRequest::BlacklistProcess { rule_id, process } => {
                Command::BlacklistProcess {
                    op: 1,
                    rule_id,
                    process,
                }
            }
        }
    }
}

/// Parses the elevated helper switches
/// `--apply-notif-action <request.json> <result-file>`. The helper executes
/// the notification action synchronously against the service, writes `ok` or
/// `err:<message>` to the result file and exits without opening a window.
fn parse_apply_notif_action(args: &[String]) -> Option<(String, String)> {
    let idx = args
        .iter()
        .position(|a| a.eq_ignore_ascii_case("--apply-notif-action"))?;
    let request = args.get(idx + 1)?.clone();
    let result = args.get(idx + 2)?.clone();
    Some((request, result))
}

/// Executes one `--apply-notif-action` request against the service
/// (synchronous; the helper process runs elevated).
fn apply_notif_action_from_file(request_path: &str) -> Result<(), String> {
    let text = std::fs::read_to_string(request_path)
        .map_err(|e| format!("Не удалось прочитать задание действия: {e}"))?;
    let req: NotifActionRequest = serde_json::from_str(&text)
        .map_err(|e| format!("Некорректное задание действия: {e}"))?;
    ipc::execute_sync(req.into_command())
}

/// State of a notification action waiting for the elevated
/// `--apply-notif-action` helper.
struct ElevatedNotifAction {
    request_path: std::path::PathBuf,
    result_path: std::path::PathBuf,
    started: Instant,
    /// Notification card to slide out once the helper reports success.
    /// `None` for pending-list rows (the next snapshot drops the resolved row).
    card_uid: Option<u64>,
    /// Banner text shown when the helper reports `ok`.
    success_msg: String,
}

/// Hands a notification action to an elevated helper process: writes the
/// request to a temp JSON file and starts `--apply-notif-action` through UAC.
/// Returns the temp paths polled for the helper's result. On a cancelled UAC
/// prompt (`Err`) the request file is removed and the card stays on screen.
fn launch_notif_action_elevated(
    req: &NotifActionRequest,
    card_uid: Option<u64>,
    success_msg: &str,
) -> Result<ElevatedNotifAction, String> {
    let stamp = chrono::Local::now().timestamp_millis();
    let pid = std::process::id();
    let tag = match card_uid {
        Some(uid) => format!("{pid}-{stamp}-{uid}"),
        None => format!("{pid}-{stamp}"),
    };
    let base = std::env::temp_dir();
    let request_path = base.join(format!("fileguard-notif-action-{tag}.json"));
    let result_path = base.join(format!("fileguard-notif-action-{tag}.res"));
    let payload = serde_json::to_string(req)
        .map_err(|e| format!("Не удалось подготовить действие: {e}"))?;
    std::fs::write(&request_path, payload)
        .map_err(|e| format!("Не удалось записать задание действия: {e}"))?;
    let params = format!(
        "--apply-notif-action {} {}",
        quote_windows_arg(&request_path.to_string_lossy()),
        quote_windows_arg(&result_path.to_string_lossy()),
    );
    match launch_elevated_with_params(&params, "Разрешение доступа") {
        Ok(()) => Ok(ElevatedNotifAction {
            request_path,
            result_path,
            started: Instant::now(),
            card_uid,
            success_msg: success_msg.to_string(),
        }),
        Err(e) => {
            let _ = std::fs::remove_file(&request_path);
            Err(e)
        }
    }
}

/// State of a rule save waiting for the elevated `--apply-rule` helper.
struct ElevatedRuleSave {
    request_path: std::path::PathBuf,
    result_path: std::path::PathBuf,
    started: Instant,
}

/// Hands the edited rule to an elevated helper process: writes the request to
/// a temp JSON file and starts `--apply-rule` through UAC. Returns the paths
/// needed to pick up the helper's result file.
fn launch_rule_apply_elevated(rule: &Rule, kind: EditorKind) -> Result<ElevatedRuleSave, String> {
    let stamp = chrono::Local::now().timestamp_millis();
    let pid = std::process::id();
    let base = std::env::temp_dir();
    let request_path = base.join(format!("fileguard-apply-rule-{pid}-{stamp}.json"));
    let result_path = base.join(format!("fileguard-apply-rule-{pid}-{stamp}.res"));
    let req = ApplyRuleRequest {
        update: matches!(kind, EditorKind::Edit(_)),
        id: match kind {
            EditorKind::Edit(id) => id,
            EditorKind::New => 0,
        },
        rule: rule.clone(),
    };
    let payload = serde_json::to_string(&req)
        .map_err(|e| format!("Не удалось подготовить правило: {e}"))?;
    std::fs::write(&request_path, payload)
        .map_err(|e| format!("Не удалось записать задание правила: {e}"))?;
    let params = format!(
        "--apply-rule {} {}",
        quote_windows_arg(&request_path.to_string_lossy()),
        quote_windows_arg(&result_path.to_string_lossy()),
    );
    match launch_elevated_with_params(&params, "Сохранение правила защиты") {
        Ok(()) => Ok(ElevatedRuleSave {
            request_path,
            result_path,
            started: Instant::now(),
        }),
        Err(e) => {
            let _ = std::fs::remove_file(&request_path);
            Err(e)
        }
    }
}

/// Acquires the session-local single-instance mutex. Returns `None` when
/// another FileGuard GUI already owns it. On success the returned handle is
/// kept open for the whole process lifetime (the OS releases the mutex on
/// exit or crash, so there is no stale state to clean up).
///
/// If the mutex cannot be created at all, `Some(null)` is returned and the
/// GUI runs without single-instance protection instead of refusing to start.
fn acquire_single_instance_named(name: &str) -> Option<windows_sys::Win32::Foundation::HANDLE> {
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, HANDLE,
    };
    use windows_sys::Win32::System::Threading::CreateMutexW;
    let name: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: `name` is a valid NUL-terminated UTF-16 string; the mutex has no
    // security descriptor and is not initially owned.
    unsafe {
        let handle: HANDLE = CreateMutexW(std::ptr::null(), 0, name.as_ptr());
        if handle.is_null() {
            // ERROR_ACCESS_DENIED means the mutex exists but was created by a
            // GUI with a different token (e.g. an elevated instance): treat it
            // as already running. Any other failure falls back to starting
            // without single-instance protection instead of refusing to run.
            if GetLastError() == ERROR_ACCESS_DENIED {
                return None;
            }
            return Some(std::ptr::null_mut());
        }
        if GetLastError() == ERROR_ALREADY_EXISTS {
            CloseHandle(handle);
            None
        } else {
            Some(handle)
        }
    }
}

fn acquire_single_instance() -> Option<windows_sys::Win32::Foundation::HANDLE> {
    acquire_single_instance_named("Local\\FileGuardGuiInstance")
}

fn acquire_settings_instance() -> Option<windows_sys::Win32::Foundation::HANDLE> {
    acquire_single_instance_named("Local\\FileGuardGuiSettingsInstance")
}

fn acquire_rule_editor_instance() -> Option<windows_sys::Win32::Foundation::HANDLE> {
    acquire_single_instance_named("Local\\FileGuardGuiRuleEditorInstance")
}

fn acquire_rule_wizard_instance() -> Option<windows_sys::Win32::Foundation::HANDLE> {
    acquire_single_instance_named("Local\\FileGuardGuiRuleWizardInstance")
}

fn is_drive_root(p: &str) -> bool {
    let b = p.as_bytes();
    b.len() == 3 && b[1] == b':' && b[2] == b'\\'
}

fn default_rule_name_for(path: &str) -> String {
    if is_drive_root(path) {
        format!("Диск {}", &path[..2])
    } else {
        let trimmed = path.trim_end_matches('\\');
        trimmed
            .rsplit('\\')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or(path)
            .to_string()
    }
}

fn drives() -> Vec<String> {
    (0..26u8)
        .filter_map(|i| {
            let letter = (b'A' + i) as char;
            let root = format!("{letter}:\\");
            if std::path::Path::new(&root).exists() {
                Some(root)
            } else {
                None
            }
        })
        .collect()
}

fn proc_short(path: &str) -> String {
    let p = path.trim();
    if p.is_empty() {
        return "(не определён)".to_string();
    }
    p.rsplit(['\\', '/'])
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(p)
        .to_string()
}

/// Clock time `HH:MM` for the tray journal lines.
fn tray_time(ms: i64) -> String {
    match chrono::DateTime::from_timestamp_millis(ms) {
        Some(dt) => dt.with_timezone(&chrono::Local).format("%H:%M").to_string(),
        None => "--:--".to_string(),
    }
}

/// One compact journal line for the tray tooltip and context menu:
/// `17:02 Доступ запрещён: node.exe → Cookies`.
/// (The tray agent builds the final tooltip/menu text from these lines.)
fn tray_event_line(ev: &EventRecord) -> String {
    let what = if ev.flags & FG_EVENT_FLAG_NEEDS_CONFIRMATION != 0 && ev.acknowledged == 0 {
        "Запрос доступа"
    } else if ev.decision == FG_DECISION_DENY {
        "Доступ запрещён"
    } else {
        "Доступ разрешён"
    };
    format!(
        "{} {what}: {} → {}",
        tray_time(ev.timestamp_ms),
        proc_short(&ev.process),
        proc_short(&ev.path)
    )
}

/// Builds the tray state (`TrayInfo`) from the current snapshot: protection
/// status, counters, uptime and the latest journal entries. It is published
/// to the tray icon every frame; the tray deduplicates identical states.
fn tray_content(s: &Snapshot, uptime: String) -> tray::TrayInfo {
    let base = if !s.connected {
        "Служба недоступна"
    } else if !s.overview.protection_enabled {
        "Защита отключена"
    } else {
        "Файлы защищены"
    };
    let status = if s.connected && !s.overview.pending.is_empty() {
        format!("{base} · запросов: {}", s.overview.pending.len())
    } else {
        base.to_string()
    };
    let recent = s
        .overview
        .recent
        .iter()
        .take(8)
        .map(tray_event_line)
        .collect();
    tray::TrayInfo {
        status,
        blocked: s.overview.events_blocked,
        allowed: s.overview.events_allowed,
        recent,
        uptime,
    }
}

fn fmt_num(n: i64) -> String {
    let neg = n < 0;
    let digits = n.unsigned_abs().to_string();
    let mut out = String::new();
    for (i, ch) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push(' ');
        }
        out.push(ch);
    }
    if neg {
        format!("-{out}")
    } else {
        out
    }
}

fn time_full(ms: i64) -> String {
    match chrono::DateTime::from_timestamp_millis(ms) {
        Some(dt) => dt
            .with_timezone(&chrono::Local)
            .format("%d.%m.%Y %H:%M:%S")
            .to_string(),
        None => "—".to_string(),
    }
}

/// Foreground/background pair for the access mode of a rule. Paper Ledger tag
/// semantics: "ask" is the gold call-to-action, allow is patina (outlined),
/// deny-all is vermilion, deny-listed and trusted-only are ink/neutral tags.
fn mode_color(mode: u32) -> (Color32, Color32) {
    match mode {
        FG_MODE_DENY_ALL => (col_vermilion_deep(), col_vermilion_pale()),
        FG_MODE_ALLOW_LISTED => (col_patina_deep(), col_patina_pale()),
        FG_MODE_DENY_LISTED => (col_ink(), col_neutral_bg()),
        FG_MODE_ASK => (col_on_gold(), col_gold()),
        FG_MODE_TRUSTED_ONLY => (col_ink(), col_neutral_bg()),
        _ => (col_muted(), col_card()),
    }
}

fn kind_color(kind: &str) -> (Color32, Color32) {
    match kind {
        "file" => (col_ink(), col_neutral_bg()),
        "folder" => (col_ink(), col_neutral_bg()),
        "disk" => (col_ink(), col_neutral_bg()),
        _ => (col_muted(), col_card()),
    }
}

fn mask_for_editor(mask: u32) -> u32 {
    mask & FG_ACCESS_ALL
}

/// Application emblem: 64x64 straight RGBA, generated from the source PNG by
/// tools\make_icon.py. Used for the in-app emblem (title bar, editor/wizard
/// headers), drawn as a texture.
const ICON_64: &[u8] = include_bytes!("../assets/icon_64.rgba");

/// Application icon: 256x256 straight RGBA (the 256 px frame of the .ico),
/// written by tools\make_icon.py. Handed to Windows for the taskbar, Alt+Tab
/// and the window class so the shell does not have to upscale a 64 px frame.
const ICON_256: &[u8] = include_bytes!("../assets/icon_256.rgba");

/// Linearly interpolates two opaque colours (`t` in `0.0..=1.0`).
fn mix_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let ch = |x: u8, y: u8| {
        (x as f32 + (y as f32 - x as f32) * t)
            .round()
            .clamp(0.0, 255.0) as u8
    };
    Color32::from_rgb(ch(a.r(), b.r()), ch(a.g(), b.g()), ch(a.b(), b.b()))
}

/// `c` with alpha multiplied by `t` (`0.0..=1.0`), for fade-in/out painting.
fn fade_color(c: Color32, t: f32) -> Color32 {
    let a = (t.clamp(0.0, 1.0) * c.a() as f32).round().clamp(0.0, 255.0) as u8;
    Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), a)
}

/// Returns (and caches in egui memory) the texture of the application emblem.
fn logo_texture(ctx: &egui::Context) -> egui::TextureHandle {
    let id = egui::Id::unique("fg_logo_texture");
    if let Some(tex) = ctx.data(|d| d.get_temp::<egui::TextureHandle>(id)) {
        return tex;
    }
    let img = egui::ColorImage::from_rgba_unmultiplied([64, 64], ICON_64);
    let tex = ctx.load_texture("fg_logo", img, egui::TextureOptions::LINEAR);
    ctx.data_mut(|d| d.insert_temp(id, tex.clone()));
    tex
}

/// Paints the application emblem (aspect ratio preserved) into `rect`.
fn draw_logo_at(painter: &egui::Painter, rect: Rect) {
    let tex = logo_texture(painter.ctx());
    painter.image(
        tex.id(),
        rect,
        Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
        Color32::WHITE,
    );
}

/// Allocates a square of `size` points and paints the application emblem there.
fn draw_logo(ui: &mut Ui, size: f32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(size, size), Sense::hover());
    draw_logo_at(ui.painter(), rect);
}

/// Applies rounded corners (Windows 11) to the frameless main window through
/// DWM. Maximized windows must stay square so their corners reach the screen
/// edges. Silently ignored on older Windows versions (the call just fails).
fn apply_dwm_corners(hwnd: isize, maximized: bool) {
    if hwnd == 0 {
        return;
    }
    use windows_sys::Win32::Graphics::Dwm::{
        DwmSetWindowAttribute, DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_DONOTROUND, DWMWCP_ROUND,
    };
    let pref: i32 = if maximized {
        DWMWCP_DONOTROUND
    } else {
        DWMWCP_ROUND
    };
    // SAFETY: `hwnd` is the live top-level window handle of the main viewport;
    // `pref` is a valid 4-byte DWM_WINDOW_CORNER_PREFERENCE value.
    unsafe {
        DwmSetWindowAttribute(
            hwnd as *mut core::ffi::c_void,
            DWMWA_WINDOW_CORNER_PREFERENCE as u32,
            &pref as *const i32 as *const core::ffi::c_void,
            std::mem::size_of::<i32>() as u32,
        );
    }
}

// ---------------------------------------------------------------------------
// Reusable widgets
// ---------------------------------------------------------------------------

/// Display face (Bahnschrift / DIN-like) used for page titles, KPI values and
/// card headings — the "instrument" voice of the Paper Ledger design.
pub fn display_font(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("display".into()))
}

/// Monospace face (Consolas) for labels, timestamps, paths and tags.
pub fn mono_font(size: f32) -> FontId {
    FontId::new(size, FontFamily::Monospace)
}

/// A paper sheet: raised paper, hairline rule border, crisp 4 px corners.
fn card_frame() -> Frame {
    Frame::NONE
        .fill(col_card())
        .stroke(Stroke::new(1.0, col_border()))
        .corner_radius(CornerRadius::same(4))
        .inner_margin(Margin::same(14))
}

/// A full-width 1 px ledger rule (`col_border`) with the standard 6 pt gap on
/// both sides. Replaces egui's default separator inside cards and forms.
fn hairline(ui: &mut Ui) {
    ui.add_space(6.0);
    let (r, _) = ui.allocate_exact_size(
        egui::vec2(ui.available_width(), 1.0),
        Sense::hover(),
    );
    ui.painter().rect_filled(r, CornerRadius::ZERO, col_border());
    ui.add_space(6.0);
}

/// A card whose content always uses a plain left-aligned vertical layout, even
/// when placed inside `ui.columns` (which creates justified layouts in egui).
fn card<R>(ui: &mut Ui, add_contents: impl FnOnce(&mut Ui) -> R) -> R {
    card_frame()
        .show(ui, |ui| {
            ui.vertical(|ui| {
                ui.set_min_width(ui.available_width());
                add_contents(ui)
            })
            .inner
        })
        .inner
}

/// Small paper tag: monospace uppercase label, 2 px corners, never stretches
/// in horizontal rows because it is painted directly.
fn badge(ui: &mut Ui, text: &str, fg: Color32, bg: Color32) {
    let font = mono_font(9.5);
    let galley = ui.painter().layout_no_wrap(ensure_upper(text), font, fg);
    let pad_x = 5.0;
    let size = egui::vec2(galley.size().x + pad_x * 2.0, 17.0);
    let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
    ui.painter().rect_filled(rect, CornerRadius::same(2), bg);
    let text_pos = egui::pos2(rect.left() + pad_x, rect.center().y - galley.size().y / 2.0);
    ui.painter().galley(text_pos, galley, fg);
}

/// Uppercases ASCII/lowercase Cyrillic for tag labels; tags are always drawn
/// in the monospace small-caps style of the design.
fn ensure_upper(text: &str) -> String {
    text.to_uppercase()
}

// ---------------------------------------------------------------------------
// Custom title bar (client-side window chrome)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum CaptionKind {
    Minimize,
    Maximize,
    Close,
}

/// One Windows 11-style caption button with animated hover/press feedback and
/// a hand-painted glyph (no font glyphs that could be missing). Returns `true`
/// when the button was clicked.
fn caption_button(ui: &mut Ui, kind: CaptionKind, maximized: bool) -> bool {
    let (rect, resp) =
        ui.allocate_exact_size(egui::vec2(CAPTION_BTN_W, TITLEBAR_H), Sense::click());
    let hover = ui
        .ctx()
        .animate_bool_with_time(resp.id.with("hover"), resp.hovered(), 0.12);
    let pressed = resp.is_pointer_button_down_on();

    // Solid background (the title bar is flat, so compositing by hand keeps
    // the restore glyph's masking square exactly matched to the button fill).
    let bg = match kind {
        CaptionKind::Close => {
            let target = if pressed { col_close_pressed() } else { col_close_hover() };
            mix_color(col_titlebar_bg(), target, hover)
        }
        _ => {
            let pressed_bg = col_active();
            mix_color(col_titlebar_bg(), pressed_bg, if pressed { hover } else { hover * 0.8 })
        }
    };
    let painter = ui.painter();
    if hover > 0.001 {
        painter.rect_filled(rect, CornerRadius::ZERO, bg);
    }

    let center = rect.center();
    let icon_color = match kind {
        CaptionKind::Close if hover > 0.35 => Color32::from_rgb(255, 255, 255),
        _ => mix_color(col_text(), col_ink(), hover),
    };
    let stroke = Stroke::new(1.15, icon_color);
    match kind {
        CaptionKind::Minimize => {
            // Crisp 10 px horizontal line, snapped to the pixel grid.
            let y = center.y.round() - 0.5;
            painter.line_segment(
                [egui::pos2(center.x - 5.0, y), egui::pos2(center.x + 5.0, y)],
                stroke,
            );
        }
        CaptionKind::Maximize if maximized => {
            // "Restore": two overlapping squares (front one masks the back).
            let back = Rect::from_center_size(center + egui::vec2(1.4, -1.4), egui::vec2(8.2, 8.2));
            let front =
                Rect::from_center_size(center + egui::vec2(-1.4, 1.4), egui::vec2(8.2, 8.2));
            painter.rect_stroke(back, CornerRadius::same(1), stroke, StrokeKind::Inside);
            painter.rect_filled(front.expand(0.8), CornerRadius::ZERO, bg);
            painter.rect_stroke(front, CornerRadius::same(1), stroke, StrokeKind::Inside);
        }
        CaptionKind::Maximize => {
            // "Maximize": single square outline.
            let r = Rect::from_center_size(center, egui::vec2(9.6, 9.6));
            painter.rect_stroke(r, CornerRadius::same(1), stroke, StrokeKind::Inside);
        }
        CaptionKind::Close => {
            let d = 4.6;
            painter.line_segment(
                [center + egui::vec2(-d, -d), center + egui::vec2(d, d)],
                Stroke::new(1.15, icon_color),
            );
            painter.line_segment(
                [center + egui::vec2(-d, d), center + egui::vec2(d, -d)],
                Stroke::new(1.15, icon_color),
            );
        }
    }

    let tip = match kind {
        CaptionKind::Minimize => "Свернуть",
        CaptionKind::Maximize if maximized => "Восстановить",
        CaptionKind::Maximize => "Развернуть",
        CaptionKind::Close => "Закрыть",
    };
    resp.on_hover_text(tip).clicked()
}

/// The one primary action on a surface: gold cap with ink label.
fn accent_button(text: &str) -> egui::Button<'static> {
    egui::Button::new(RichText::new(text.to_owned()).color(col_on_gold()).strong())
        .fill(col_gold())
        .stroke(Stroke::new(1.0, col_gold_deep()))
        .corner_radius(CornerRadius::same(3))
}

/// Action button that opens an administrator window or workflow. The Windows
/// UAC shield is shown before the label when the icon is available.
fn shielded_button(
    text: &str,
    shield: Option<&egui::TextureHandle>,
    primary: bool,
) -> egui::Button<'static> {
    // The shield is a dark-on-light bitmap; on the gold primary cap it is
    // still readable, on the paper secondary cap it matches the ink label.
    let fg = if primary { col_on_gold() } else { col_ink() };
    let label = RichText::new(text.to_owned()).color(fg).strong();
    let btn = match shield {
        Some(tex) => {
            let img = egui::Image::new(egui::load::SizedTexture::new(
                tex.id(),
                egui::vec2(14.0, 15.0),
            ));
            egui::Button::new((img, label)).gap(5.0)
        }
        None => egui::Button::new(label),
    };
    let btn = if primary {
        btn.fill(col_gold())
            .stroke(Stroke::new(1.0, col_gold_deep()))
    } else {
        btn
    };
    btn.corner_radius(CornerRadius::same(3))
}

/// Selectable tab used in the rule editor and the separate settings window.
/// Flat paper tab: muted label, ink when active with a 2 px gold underline
/// (the "ledger tab" of the instrument panel).
fn tab_button(ui: &mut Ui, text: &str, active: bool) -> egui::Response {
    let font = if active {
        display_font(13.0)
    } else {
        display_font(13.0)
    };
    let galley = ui
        .painter()
        .layout_no_wrap(text.to_owned(), font.clone(), if active { col_ink() } else { col_muted() });
    let pad_x = 4.0;
    let size = egui::vec2(galley.size().x + pad_x * 2.0, 30.0);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    let hovered = resp.hovered();
    let fg = if active {
        col_ink()
    } else if hovered {
        col_ink()
    } else {
        col_muted()
    };
    let galley = ui.painter().layout_no_wrap(text.to_owned(), font, fg);
    let painter = ui.painter();
    if active {
        painter.rect_filled(
            Rect::from_min_max(
                egui::pos2(rect.left(), rect.bottom() - 2.0),
                egui::pos2(rect.right(), rect.bottom()),
            ),
            CornerRadius::ZERO,
            col_gold(),
        );
    } else if hovered {
        painter.rect_filled(
            Rect::from_min_max(
                egui::pos2(rect.left(), rect.bottom() - 1.0),
                egui::pos2(rect.right(), rect.bottom()),
            ),
            CornerRadius::ZERO,
            col_border_strong(),
        );
    }
    painter.galley(
        egui::pos2(rect.left() + pad_x, rect.center().y - galley.size().y / 2.0),
        galley,
        fg,
    );
    resp
}

/// Destructive-action cap: vermilion with paper-white label.
fn danger_button(text: &str) -> egui::Button<'static> {
    egui::Button::new(
        RichText::new(text.to_owned())
            .color(col_on_vermilion())
            .strong(),
    )
    .fill(col_vermilion())
    .stroke(Stroke::new(1.0, col_vermilion_deep()))
    .corner_radius(CornerRadius::same(3))
}

/// Primary positive action ("Разрешить") of the pending-request list.
/// `shield` adds the Windows UAC shield when allowing would change a rule and
/// this client has no management rights.
fn success_button(text: &str, shield: Option<&egui::TextureHandle>) -> egui::Button<'static> {
    let label = RichText::new(text.to_owned())
        .color(col_on_patina())
        .strong();
    let btn = match shield {
        Some(tex) => {
            let img = egui::Image::new(egui::load::SizedTexture::new(
                tex.id(),
                egui::vec2(13.0, 14.0),
            ));
            egui::Button::new((img, label)).gap(5.0)
        }
        None => egui::Button::new(label),
    };
    btn.fill(col_patina_solid())
        .corner_radius(CornerRadius::same(3))
}

/// "Разрешить" button of a blocked notification. When `shield` is set, the
/// Windows UAC shield is shown before the label: allowing a plain denial
/// changes the protection rule, which a read-only client cannot do directly.
/// The button stays clickable and starts an elevated helper (UAC prompt). The
/// shield therefore only appears when the service did not grant this client
/// management rights (`ServiceInfo::can_manage`). For "ask user" prompts
/// (mode 4) the shield is omitted because an ordinary user answers them
/// directly.
fn allow_button(
    label: &str,
    shield: Option<&egui::TextureHandle>,
    size: f32,
) -> egui::Button<'static> {
    let text = RichText::new(label.to_owned())
        .size(size)
        .color(col_on_gold())
        .strong();
    let btn = match shield {
        Some(tex) => {
            let img = egui::Image::new(egui::load::SizedTexture::new(
                tex.id(),
                egui::vec2(13.0, 14.0),
            ));
            egui::Button::new((img, text)).gap(5.0)
        }
        None => egui::Button::new(text),
    };
    // "Разрешить" is the primary action of the card: the same gold cap that is
    // used everywhere else for the single main action (patina is reserved for
    // a stored "allowed" state, not for a pending decision).
    btn.fill(col_gold())
        .stroke(Stroke::new(1.0, col_gold_deep()))
        .corner_radius(CornerRadius::same(3))
}

/// "Оставить блокировку" button of a notification card (slightly smaller text
/// so all three card buttons, including the shield icon, fit on one row).
/// Secondary paper cap: no `.fill()` so the style's hover state shows through.
fn card_keep_button(label: &str) -> egui::Button<'static> {
    egui::Button::new(RichText::new(label.to_owned()).size(12.5).color(col_ink()))
        .corner_radius(CornerRadius::same(3))
}

/// "В чёрный список" button of a notification card (same compact size).
fn card_danger_button(label: &str) -> egui::Button<'static> {
    egui::Button::new(
        RichText::new(label.to_owned())
            .size(12.5)
            .color(col_on_vermilion())
            .strong(),
    )
    .fill(col_vermilion())
    .stroke(Stroke::new(1.0, col_vermilion_deep()))
    .corner_radius(CornerRadius::same(3))
}

fn short_time(ms: i64) -> String {
    match chrono::DateTime::from_timestamp_millis(ms) {
        Some(dt) => dt
            .with_timezone(&chrono::Local)
            .format("%H:%M:%S")
            .to_string(),
        None => "—".to_string(),
    }
}

/// Quiet secondary button ("ghost"): transparent cap, ink on paper. The style
/// supplies the hover fill, so no `.fill()` override here.
fn ghost_button(text: &str) -> egui::Button<'static> {
    egui::Button::new(RichText::new(text.to_owned()).color(col_ink()))
        .frame(false)
        .corner_radius(CornerRadius::same(3))
}

/// Paper secondary button: a visible input-paper cap with a hairline border
/// and a semibold ink label. Used for window-level secondary actions such as
/// «Быстрое правило» so they read as real buttons instead of plain text.
fn secondary_button(text: &str) -> egui::Button<'static> {
    egui::Button::new(
        RichText::new(text.to_owned())
            .size(12.5)
            .color(col_ink())
            .strong(),
    )
    .fill(col_input())
    .stroke(Stroke::new(1.0, col_border_strong()))
    .corner_radius(CornerRadius::same(3))
}

/// Decision buttons of one pending request: [Разрешить] [Оставить блокировку]
/// [В чёрный список]. They are added right-to-left, so the layout must be
/// `Layout::right_to_left`.
fn pending_buttons(
    ui: &mut Ui,
    allow_ok: bool,
    deny_ok: bool,
    allow_tip: &str,
    deny_tip: &str,
    allow_shield: Option<&egui::TextureHandle>,
) -> Option<NotifAction> {
    let mut action = None;
    ui.spacing_mut().item_spacing.x = 6.0;
    let deny = ui.add_enabled(deny_ok, danger_button("В чёрный список"));
    if deny.clicked() {
        action = Some(NotifAction::Blacklist);
    }
    if !deny_ok && !deny_tip.is_empty() {
        deny.on_disabled_hover_text(deny_tip);
    }
    if ui
        .add(ghost_button("Оставить блокировку"))
        .on_hover_text("Закрыть запрос; доступ остаётся запрещён")
        .clicked()
    {
        action = Some(NotifAction::KeepBlocked);
    }
    let allow = ui.add_enabled(allow_ok, success_button("Разрешить", allow_shield));
    if allow.clicked() {
        action = Some(NotifAction::Allow);
    }
    if !allow_ok && !allow_tip.is_empty() {
        allow.on_disabled_hover_text(allow_tip);
    }
    action
}

/// One-line object summary of a missed notification plus the full list for a
/// tooltip: the first requested path, «ещё N» and how many objects are checked
/// for the Allow action.
fn missed_object_summary(item: &NotifItem) -> (String, String) {
    if item.entries.is_empty() {
        return ("Объекты не указаны".to_string(), String::new());
    }
    let first = &item.entries[0];
    let mut line = first.path.clone();
    if item.entries.len() > 1 {
        line.push_str(&format!("  ·  ещё {}", item.entries.len() - 1));
    }
    let checked = item.checked_count();
    if checked != item.entries.len() {
        line.push_str(&format!("  ·  отмечено {checked}/{}", item.entries.len()));
    }
    let tip = item
        .entries
        .iter()
        .map(|e| e.path.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    (line, tip)
}

/// Text block of one missed notification, shared by the compact Overview row
/// and the full list modal. Returns `true` when «Подробнее» was clicked.
fn missed_item_text(ui: &mut Ui, item: &NotifItem, compact: bool) -> bool {
    let ask = item.kind == NotifKind::Ask;
    let mut more = false;
    ui.spacing_mut().item_spacing.y = 2.0;
    ui.horizontal(|ui| {
        let title = if ask {
            "Запрос доступа"
        } else {
            "Доступ запрещён"
        };
        let color = if ask { col_ink() } else { col_vermilion_deep() };
        ui.label(
            RichText::new(title)
                .font(display_font(if compact { 15.0 } else { 16.0 }))
                .color(color),
        );
        if item.count > 1 {
            badge(ui, &format!("×{}", item.count), col_muted(), col_neutral_bg());
        }
    });
    let w = ui.available_width().max(120.0);
    let app_line = if item.process.trim().is_empty() {
        format!("Процесс не определён  ·  PID {}", item.pid)
    } else {
        format!("{}  ·  PID {}", proc_short(&item.process), item.pid)
    };
    let r = ui.add_sized(
        [w, 15.0],
        egui::Label::new(
            RichText::new(&app_line)
                .font(mono_font(10.5))
                .color(col_ink()),
        )
        .truncate(),
    );
    let app_tip = if item.process.trim().is_empty() {
        app_line.clone()
    } else {
        item.process.clone()
    };
    let _ = r.on_hover_text(app_tip);
    let (obj_line, obj_tip) = missed_object_summary(item);
    let r = ui.add_sized(
        [w, 15.0],
        egui::Label::new(RichText::new(&obj_line).size(11.0).color(col_text())).truncate(),
    );
    let _ = r.on_hover_text(obj_tip);
    let when = if compact {
        short_time(item.timestamp_ms)
    } else {
        time_full(item.timestamp_ms)
    };
    let meta = format!("{when}  ·  {}", item.rule_label());
    let r = ui.add_sized(
        [w, 15.0],
        egui::Label::new(RichText::new(&meta).size(11.0).color(col_muted())).truncate(),
    );
    let _ = r.on_hover_text(&meta);
    if compact {
        let link = ui.add(
            egui::Label::new(
                RichText::new("Подробнее →")
                    .size(10.5)
                    .color(col_patina_deep()),
            )
            .sense(Sense::click()),
        );
        if link.on_hover_cursor(CursorIcon::PointingHand).clicked() {
            more = true;
        }
    }
    more
}

/// Decision buttons of one missed notification: [Разрешить] [Закрыть /
/// Оставить блокировку] [В чёрный список]. Must be called inside a
/// right-to-left layout. `busy` disables every action while an elevated helper
/// or an asynchronous service command for this item is in flight.
#[allow(clippy::too_many_arguments)]
fn missed_action_buttons(
    ui: &mut Ui,
    item: &NotifItem,
    allow_ok: bool,
    deny_ok: bool,
    keep_ok: bool,
    allow_tip: &str,
    deny_tip: &str,
    shield: Option<&egui::TextureHandle>,
    busy: bool,
) -> Option<NotifAction> {
    let mut action = None;
    ui.spacing_mut().item_spacing.x = 5.0;
    let deny = ui.add_enabled(!busy && deny_ok, card_danger_button("В чёрный список"));
    if deny.clicked() {
        action = Some(NotifAction::Blacklist);
    }
    if !deny_ok && !deny_tip.is_empty() {
        deny.on_disabled_hover_text(deny_tip);
    }
    let keep_label = if item.kind == NotifKind::Ask {
        "Оставить блокировку"
    } else {
        "Закрыть"
    };
    let keep = ui.add_enabled(!busy && keep_ok, card_keep_button(keep_label));
    if keep.clicked() {
        action = Some(NotifAction::KeepBlocked);
    }
    let n_entries = item.entries.len();
    let n_checked = item.checked_count();
    let allow_label = if n_entries > 1 {
        format!("Разрешить ({n_checked}/{n_entries})")
    } else {
        "Разрешить".to_string()
    };
    let ask_ready = item.kind != NotifKind::Ask || !item.event_ids.is_empty();
    let allow = ui.add_enabled(
        !busy && allow_ok && n_checked > 0 && ask_ready,
        allow_button(&allow_label, shield, 12.0),
    );
    if allow.clicked() {
        action = Some(NotifAction::AllowPaths);
    }
    if !allow_ok && !allow_tip.is_empty() {
        allow.on_disabled_hover_text(allow_tip);
    }
    action
}

/// Page header of the ledger: the monospace crumb "FILEGUARD / 0N" with a
/// short ledger rule, a DIN-style display title and a muted one-line
/// subtitle, all in a clean left-aligned column. The application emblem is
/// not repeated here: it lives once in the title bar, while the navigation
/// rail carries its own icon for every page.
fn page_header(ui: &mut Ui, title: &str, subtitle: &str) {
    let page = page_number_for_title(title);
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = 3.0;
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            ui.label(
                RichText::new(format!("FILEGUARD / {page}"))
                    .font(mono_font(9.5))
                    .color(col_faint()),
            );
            let (rule_rect, _) = ui.allocate_exact_size(egui::vec2(22.0, 8.0), Sense::hover());
            ui.painter().line_segment(
                [
                    egui::pos2(rule_rect.left(), rule_rect.center().y),
                    egui::pos2(rule_rect.right(), rule_rect.center().y),
                ],
                Stroke::new(1.0, col_border_strong()),
            );
        });
        ui.label(
            RichText::new(title)
                .font(display_font(26.0))
                .color(col_ink()),
        );
        ui.label(RichText::new(subtitle).size(12.0).color(col_muted()));
    });
    ui.add_space(10.0);
}

/// Ledger page number for the crumb of [`page_header`].
fn page_number_for_title(title: &str) -> &'static str {
    match title {
        "Обзор" => "01",
        "Защищённые файлы" => "02",
        "Правила доступа" => "03",
        "Мониторинг" => "04",
        "Статистика" => "05",
        "История событий" => "06",
        _ => "00",
    }
}

/// Section heading inside a page: display face with a hairline rule that runs
/// to the right edge (`.section` in the design).
fn section_header(ui: &mut Ui, title: &str) {
    ui.add_space(6.0);
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 10.0;
        ui.label(
            RichText::new(title)
                .font(display_font(14.0))
                .color(col_ink()),
        );
        let rest = ui.available_width().max(0.0);
        let (rect, _) = ui.allocate_exact_size(egui::vec2(rest, 14.0), Sense::hover());
        let y = rect.center().y.round() + 0.5;
        ui.painter().line_segment(
            [
                egui::pos2(rect.left(), y),
                egui::pos2(rect.right(), y),
            ],
            Stroke::new(1.0, col_border()),
        );
    });
    ui.add_space(4.0);
}

fn card_title(ui: &mut Ui, title: &str) {
    ui.label(
        RichText::new(title)
            .font(display_font(15.5))
            .color(col_ink()),
    );
    ui.add_space(8.0);
}

/// KPI tile: monospace label, big display number, one-line hint and a 2 px
/// accent rule along the bottom — a paper instrument readout.
fn stat_card(ui: &mut Ui, title: &str, value: &str, hint: &str, accent: Color32) {
    card(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.set_min_height(86.0);
        ui.label(
            RichText::new(ensure_upper(title))
                .font(mono_font(9.5))
                .color(col_faint()),
        );
        ui.add_space(2.0);
        ui.label(RichText::new(value).font(display_font(30.0)).color(accent));
        ui.add_space(1.0);
        ui.label(RichText::new(hint).size(11.0).color(col_muted()));
        ui.add_space(6.0);
        let w = ui.available_width().max(0.0);
        let (rect, _) = ui.allocate_exact_size(egui::vec2(w, 2.0), Sense::hover());
        ui.painter().rect_filled(rect, CornerRadius::same(1), col_bar_track());
        let seg = egui::Rect::from_min_size(rect.min, egui::vec2((w * 0.38).max(12.0), 2.0));
        ui.painter().rect_filled(seg, CornerRadius::same(1), accent);
    });
}

/// Key/value row of a specification sheet: muted key on the left, monospace
/// ink value right-aligned in the second column.
fn kv_row(ui: &mut Ui, key: &str, value: &str) {
    ui.label(RichText::new(key).size(12.0).color(col_muted()));
    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
        ui.add(
            egui::Label::new(
                RichText::new(value)
                    .font(mono_font(11.5))
                    .color(col_ink()),
            )
            .truncate(),
        );
    });
    ui.end_row();
}

fn status_dot(ui: &mut Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(10.0, 10.0), Sense::hover());
    ui.painter().circle_filled(rect.center(), 3.2, color);
}

/// Status cell of the ledger table: a small dot and a coloured verdict word
/// (vermilion for denials, patina for allows), painted as one unit.
fn state_cell(ui: &mut Ui, allowed: bool) {
    let (label, color, dot) = if allowed {
        ("Разрешено", col_patina_deep(), col_patina())
    } else {
        ("Заблокировано", col_vermilion_deep(), col_vermilion())
    };
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_owned(), FontId::proportional(12.0), color);
    let size = egui::vec2(galley.size().x + 14.0, 18.0);
    let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
    let painter = ui.painter();
    painter.circle_filled(egui::pos2(rect.left() + 3.5, rect.center().y), 3.0, dot);
    painter.galley(
        egui::pos2(
            rect.left() + 13.0,
            rect.center().y - galley.size().y / 2.0,
        ),
        galley,
        color,
    );
}

/// Fixed column widths of the kernel-events ledger (logical points). Their
/// sum plus the gaps is always wider than the content area of the main
/// window, so the table keeps its readable layout and scrolls sideways
/// instead of squeezing its columns.
const EVENTS_COL_W: [f32; 10] = [
    124.0, // Время
    128.0, // Решение
    124.0, // Приложение
    54.0,  // PID
    140.0, // Пользователь
    112.0, // Операция
    150.0, // Доступ
    280.0, // Объект
    128.0, // Правило
    136.0, // Причина
];

/// Horizontal gap between columns of the events ledger.
const EVENTS_COL_GAP: f32 = 12.0;

/// Maximum visible height of the events table box for long journals. The table
/// scrolls its rows vertically inside this bound, so the horizontal scroll bar
/// stays pinned at the bottom of the visible box even when the journal has
/// hundreds of rows.
const EVENTS_TABLE_MAX_H: f32 = 400.0;

/// Largest number of event rows used without the bounded viewport: a header
/// row plus this many rows (about 23 + 25 px per row with the paper style)
/// still fit under [`EVENTS_TABLE_MAX_H`] with some margin. Shorter and equal
/// lists get a horizontal-only scroll area, so no idle vertical scroll bar is
/// drawn and the mouse wheel stays with the page.
const EVENTS_FITTING_ROWS: usize = 14;

/// Minimum content width of the events ledger grid: all ten column widths
/// plus the nine gaps between them.
fn events_grid_min_width() -> f32 {
    EVENTS_COL_W.iter().sum::<f32>()
        + EVENTS_COL_GAP * (EVENTS_COL_W.len().saturating_sub(1)) as f32
}

/// Puts one cell of the events ledger into a fixed-width box so every column
/// keeps its width from [`EVENTS_COL_W`].
fn events_cell(ui: &mut Ui, width: f32, add_contents: impl FnOnce(&mut Ui)) {
    ui.allocate_ui_with_layout(
        egui::vec2(width, 18.0),
        Layout::left_to_right(Align::Center),
        |ui| {
            ui.set_min_width(width);
            ui.set_max_width(width);
            add_contents(ui);
        },
    );
}

/// Ledger table of kernel events: monospace uppercase heads, hairline rows,
/// ink paths, muted reasons. The ten columns keep fixed widths wider than the
/// page, so the table scrolls sideways instead of squeezing its columns. Long
/// journals are bounded to [`EVENTS_TABLE_MAX_H`], so the rows scroll inside a
/// visible viewport and the always-visible horizontal bar sits at the bottom
/// of that viewport instead of hundreds of rows below. A plain mouse wheel
/// scrolls the rows (and the page outside the box), never the table sideways.
fn draw_events_table(ui: &mut Ui, events: &[EventRecord]) {
    if events.is_empty() {
        ui.add_space(4.0);
        ui.label(RichText::new("Событий пока нет").size(12.0).color(col_muted()));
        ui.add_space(4.0);
        return;
    }
    let table_w = ui.available_width().max(1.0);
    let min_w = events_grid_min_width();
    let long = events.len() > EVENTS_FITTING_ROWS;
    // Scope the scroll-bar colours: the paper style draws bar handles with
    // the inactive widget background, which is too faint on the card. Use
    // stroke colours instead — muted at rest, ink on hover, gold while dragged.
    ui.scope(|ui| {
        let style = ui.style_mut();
        style.spacing.scroll.foreground_color = true;
        style.visuals.widgets.inactive.fg_stroke.color = col_muted();
        style.visuals.widgets.hovered.fg_stroke.color = col_ink();
        style.visuals.widgets.active.fg_stroke.color = col_gold_deep();
        // Long journals get a bounded two-axis viewport: the rows scroll
        // vertically inside EVENTS_TABLE_MAX_H, so the horizontal bar stays
        // pinned to the bottom of the visible box. Short lists fit as they
        // are: a horizontal-only area that leaves the mouse wheel to the page
        // and draws no idle vertical scroll bar.
        let area = if long {
            ScrollArea::both().max_height(EVENTS_TABLE_MAX_H)
        } else {
            ScrollArea::horizontal().scroll_source(egui::scroll_area::ScrollSource {
                mouse_wheel: false,
                ..egui::scroll_area::ScrollSource::default()
            })
        };
        area.id_salt("fg_events_scroll")
            .max_width(table_w)
            .auto_shrink([false, true])
            .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysVisible)
            .show(ui, |ui| {
                ui.set_min_width(min_w);
                egui::Grid::new("fg_events_grid")
                    .num_columns(EVENTS_COL_W.len())
                    .spacing([EVENTS_COL_GAP, 5.0])
                    .show(ui, |ui| {
                        for (h, w) in [
                            "Время",
                            "Решение",
                            "Приложение",
                            "PID",
                            "Пользователь",
                            "Операция",
                            "Доступ",
                            "Объект",
                            "Правило",
                            "Причина",
                        ]
                        .into_iter()
                        .zip(EVENTS_COL_W)
                        {
                            events_cell(ui, w, |ui| {
                                ui.label(
                                    RichText::new(ensure_upper(h))
                                        .font(mono_font(9.5))
                                        .color(col_faint()),
                                );
                            });
                        }
                        ui.end_row();
                        for e in events {
                            // Время
                            events_cell(ui, EVENTS_COL_W[0], |ui| {
                                ui.label(
                                    RichText::new(time_full(e.timestamp_ms))
                                        .font(mono_font(10.5))
                                        .color(col_muted()),
                                );
                            });
                            // Решение
                            events_cell(ui, EVENTS_COL_W[1], |ui| {
                                state_cell(ui, e.decision != FG_DECISION_DENY);
                            });
                            // Приложение
                            events_cell(ui, EVENTS_COL_W[2], |ui| {
                                let pname = proc_short(&e.process);
                                let r = ui.add(
                                    egui::Label::new(
                                        RichText::new(pname)
                                            .font(mono_font(11.5))
                                            .color(col_ink()),
                                    )
                                    .truncate(),
                                );
                                let tip = if e.process.is_empty() {
                                    "Процесс не определён (системный/сетевой запрос)".to_string()
                                } else {
                                    e.process.clone()
                                };
                                let _ = r.on_hover_text(tip);
                            });
                            // PID
                            events_cell(ui, EVENTS_COL_W[3], |ui| {
                                ui.label(
                                    RichText::new(e.pid.to_string())
                                        .font(mono_font(10.5))
                                        .color(col_muted()),
                                );
                            });
                            // Пользователь
                            events_cell(ui, EVENTS_COL_W[4], |ui| {
                                let user_txt = if e.user_name.is_empty() {
                                    "не определён".to_string()
                                } else {
                                    e.user_name.clone()
                                };
                                let r = ui.add(
                                    egui::Label::new(
                                        RichText::new(&user_txt).size(12.0).color(
                                            if e.user_name.is_empty() {
                                                col_muted()
                                            } else {
                                                col_text()
                                            },
                                        ),
                                    )
                                    .truncate(),
                                );
                                let user_tip = if e.user_sid.is_empty() {
                                    user_txt.clone()
                                } else {
                                    format!("{user_txt}\nSID: {}", e.user_sid)
                                };
                                let _ = r.on_hover_text(user_tip);
                            });
                            // Операция
                            events_cell(ui, EVENTS_COL_W[5], |ui| {
                                ui.label(RichText::new(operation_name(e.operation)).size(12.0));
                            });
                            // Доступ
                            events_cell(ui, EVENTS_COL_W[6], |ui| {
                                let mask_txt = access_mask_names(e.access_mask);
                                let r = ui.add(
                                    egui::Label::new(
                                        RichText::new(&mask_txt)
                                            .size(11.5)
                                            .color(col_muted()),
                                    )
                                    .truncate(),
                                );
                                let _ = r.on_hover_text(mask_txt);
                            });
                            // Объект
                            events_cell(ui, EVENTS_COL_W[7], |ui| {
                                let r = ui.add(
                                    egui::Label::new(
                                        RichText::new(&e.path)
                                            .font(mono_font(11.5))
                                            .color(col_ink()),
                                    )
                                    .truncate(),
                                );
                                let _ = r.on_hover_text(&e.path);
                            });
                            // Правило
                            events_cell(ui, EVENTS_COL_W[8], |ui| {
                                let rule_txt = if e.rule_name.is_empty() {
                                    format!("Правило #{}", e.rule_id)
                                } else {
                                    e.rule_name.clone()
                                };
                                let r = ui.add(
                                    egui::Label::new(RichText::new(&rule_txt).size(12.0))
                                        .truncate(),
                                );
                                let _ = r.on_hover_text(rule_txt);
                            });
                            // Причина
                            events_cell(ui, EVENTS_COL_W[9], |ui| {
                                let mut reason = reason_name(e.reason).to_string();
                                if e.flags & FG_EVENT_FLAG_NEEDS_CONFIRMATION != 0 {
                                    reason.push_str(" · запрос");
                                }
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(reason).size(11.5).color(
                                            if e.decision == FG_DECISION_DENY {
                                                col_vermilion_deep()
                                            } else {
                                                col_muted()
                                            },
                                        ),
                                    )
                                    .truncate(),
                                );
                            });
                            ui.end_row();
                        }
                    });
                ui.add_space(2.0);
            });
    });
}

/// One horizontal bar of a breakdown: truncated label, recessed track with a
/// flat fill, right-aligned monospace value. `color` is the fill colour.
fn bar_row(
    ui: &mut Ui,
    label: &str,
    value: i64,
    max: i64,
    color: Color32,
    suffix: &str,
    tooltip: &str,
) {
    let frac = if max > 0 {
        (value as f32 / max as f32).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let text = if suffix.is_empty() {
        fmt_num(value)
    } else {
        format!("{}  {suffix}", fmt_num(value))
    };
    let h = 18.0;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 8.0;
        let r = ui.add_sized(
            [136.0, h],
            egui::Label::new(
                RichText::new(label)
                    .font(mono_font(11.0))
                    .color(col_text()),
            )
            .truncate(),
        );
        if !tooltip.is_empty() {
            let _ = r.on_hover_text(tooltip);
        }
        let val_w = 56.0;
        let track_w = (ui.available_width() - val_w - 6.0).clamp(40.0, 320.0);
        let (rect, _) = ui.allocate_exact_size(egui::vec2(track_w, h), Sense::hover());
        let track = Rect::from_center_size(rect.center(), egui::vec2(track_w, 8.0));
        let painter = ui.painter();
        painter.rect_filled(track, CornerRadius::same(1), col_bar_track());
        let fill_w = if frac > 0.0 {
            (track_w * frac).max(2.0)
        } else {
            0.0
        };
        if fill_w > 0.0 {
            let fill = Rect::from_min_size(track.min, egui::vec2(fill_w, 8.0));
            painter.rect_filled(fill, CornerRadius::same(1), color);
        }
        let (vrect, _) = ui.allocate_exact_size(egui::vec2(val_w, h), Sense::hover());
        let galley = ui
            .painter()
            .layout_no_wrap(text, mono_font(10.5), col_muted());
        ui.painter().galley(
            egui::pos2(
                vrect.right() - galley.size().x,
                vrect.center().y - galley.size().y / 2.0,
            ),
            galley,
            col_muted(),
        );
    });
}

fn empty_state(ui: &mut Ui, title: &str, hint: &str) {
    card(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.vertical_centered(|ui| {
            ui.add_space(18.0);
            ui.label(RichText::new(title).font(display_font(16.0)).color(col_ink()));
            ui.label(RichText::new(hint).size(12.0).color(col_muted()));
            ui.add_space(18.0);
        });
    });
}

// ---------------------------------------------------------------------------
// App state types
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Overview,
    Files,
    Rules,
    Monitoring,
    Stats,
    Audit,
}

impl Page {
    const ALL: [Page; 6] = [
        Page::Overview,
        Page::Files,
        Page::Rules,
        Page::Monitoring,
        Page::Stats,
        Page::Audit,
    ];

    fn title(self) -> &'static str {
        match self {
            Page::Overview => "Обзор",
            Page::Files => "Защищённые файлы",
            Page::Rules => "Правила доступа",
            Page::Monitoring => "Мониторинг",
            Page::Stats => "Статистика",
            Page::Audit => "История событий",
        }
    }

    fn hint(self) -> &'static str {
        match self {
            Page::Overview => "Сводка состояния защиты",
            Page::Files => "Объекты под защитой",
            Page::Rules => "Режимы и списки доступа",
            Page::Monitoring => "Журнал в реальном времени",
            Page::Stats => "Сводные показатели",
            Page::Audit => "Аудит изменений",
        }
    }

    /// Distinct vector icon shown next to this page in the navigation rail.
    fn icon(self) -> PageIcon {
        match self {
            Page::Overview => PageIcon::Gauge,
            Page::Files => PageIcon::Shield,
            Page::Rules => PageIcon::Sliders,
            Page::Monitoring => PageIcon::Pulse,
            Page::Stats => PageIcon::Bars,
            Page::Audit => PageIcon::Clock,
        }
    }
}

/// Vector icon kinds of the navigation rail: one distinct icon per [`Page`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum PageIcon {
    /// Speedometer gauge — Overview.
    Gauge,
    /// Shield with a check mark — Protected files.
    Shield,
    /// Three sliders — Access rules.
    Sliders,
    /// Heartbeat trace — Monitoring.
    Pulse,
    /// Bar chart — Statistics.
    Bars,
    /// Clock face — Event history.
    Clock,
}

impl PageIcon {
    const ALL: [PageIcon; 6] = [
        PageIcon::Gauge,
        PageIcon::Shield,
        PageIcon::Sliders,
        PageIcon::Pulse,
        PageIcon::Bars,
        PageIcon::Clock,
    ];
}

/// Geometry of one navigation-rail entry (logical points, relative to the
/// entry's left edge): `[icon 20 px][ledger number][title/hint column]`. The
/// icon sits near the left edge, the number and the text column follow to its
/// right, and the text column ends 8 px before the rail edge (see
/// [`paint_nav_line`], which elides the longest hints when needed).
const NAV_ICON_X: f32 = 9.0;
const NAV_ICON_SIZE: f32 = 20.0;
const NAV_NUM_X: f32 = 35.0;
const NAV_TEXT_X: f32 = 63.0;

/// Outer width of the navigation rail (including its 8 px side margins). The
/// shifted text column still leaves a gap before the rail edge; the longest
/// hint («Журнал в реальном времени») is elided with an ellipsis.
const NAV_RAIL_W: f32 = 214.0;

/// Height of one navigation-rail entry.
const NAV_ITEM_H: f32 = 46.0;

/// Paints one line of navigation-rail text (title or hint), starting at
/// `top_left`, and elides it with an ellipsis if it does not fit into
/// `max_width` (for instance while the rail's scroll bar is shown). Keeps the
/// shifted icon layout from spilling the longest hints over the rail edge.
fn paint_nav_line(
    painter: &egui::Painter,
    top_left: egui::Pos2,
    max_width: f32,
    text: &str,
    font: FontId,
    color: Color32,
) {
    let mut job = egui::text::LayoutJob::simple(text.to_owned(), font, color, max_width.max(8.0));
    job.wrap.max_rows = 1;
    job.wrap.overflow_character = Some('…');
    let galley = painter.layout_job(job);
    painter.galley(top_left, galley, color);
}

/// Paints the navigation-rail icon of `page` into `rect` (a square box, about
/// 20 px) using `color`. Every icon is drawn from egui primitives on a 20×20
/// design grid, so it stays crisp at any DPI and follows the active palette.
fn page_icon(painter: &egui::Painter, rect: Rect, page: Page, color: Color32) {
    debug_assert!(PageIcon::ALL.contains(&page.icon()));
    let map = |x: f32, y: f32| {
        egui::pos2(
            rect.left() + x / 20.0 * rect.width(),
            rect.top() + y / 20.0 * rect.height(),
        )
    };
    let k = rect.width() / 20.0;
    let stroke = Stroke::new((1.5 * k).max(1.0), color);
    let thin = Stroke::new((1.2 * k).max(1.0), color);
    match page.icon() {
        PageIcon::Gauge => {
            // Speedometer arc opening downward, needle and hub.
            let c = map(10.0, 12.5);
            let r = 8.0 * k;
            let arc: Vec<egui::Pos2> = (0..=14)
                .map(|i| {
                    let deg = 200.0 - 220.0 * (i as f32 / 14.0);
                    let a = deg.to_radians();
                    egui::pos2(c.x + r * a.cos(), c.y - r * a.sin())
                })
                .collect();
            painter.add(egui::Shape::line(arc, stroke));
            painter.line_segment([c, map(13.8, 6.6)], stroke);
            painter.circle_filled(c, 1.7 * k, color);
            painter.line_segment([map(4.0, 16.8), map(16.0, 16.8)], thin);
        }
        PageIcon::Shield => {
            // Shield outline with a check mark in the middle.
            painter.add(egui::Shape::line(
                vec![
                    map(10.0, 2.4),
                    map(16.0, 4.6),
                    map(16.0, 9.2),
                    map(14.6, 13.0),
                    map(10.0, 17.4),
                    map(5.4, 13.0),
                    map(4.0, 9.2),
                    map(4.0, 4.6),
                    map(10.0, 2.4),
                ],
                stroke,
            ));
            painter.add(egui::Shape::line(
                vec![map(7.4, 9.9), map(9.3, 11.8), map(12.9, 7.9)],
                stroke,
            ));
        }
        PageIcon::Sliders => {
            // Three horizontal tracks with knobs at different positions.
            for (y, knob_x) in [(5.5, 12.8), (10.0, 7.0), (14.5, 14.0)] {
                painter.line_segment([map(2.6, y), map(17.4, y)], thin);
                painter.circle_filled(map(knob_x, y), 2.1 * k, color);
            }
        }
        PageIcon::Pulse => {
            // Monitoring trace: flat, spike up, deep dip, flat.
            painter.add(egui::Shape::line(
                vec![
                    map(2.0, 10.6),
                    map(5.4, 10.6),
                    map(7.4, 5.0),
                    map(10.6, 15.6),
                    map(12.6, 10.6),
                    map(18.0, 10.6),
                ],
                stroke,
            ));
        }
        PageIcon::Bars => {
            // Bar chart on a baseline: three columns of different heights.
            painter.line_segment([map(3.0, 16.6), map(17.6, 16.6)], thin);
            for (x0, y0) in [(4.4, 10.4), (8.6, 5.0), (12.8, 8.0)] {
                painter.rect_filled(
                    Rect::from_min_max(map(x0, y0), map(x0 + 3.0, 16.6)),
                    CornerRadius::same(1),
                    color,
                );
            }
        }
        PageIcon::Clock => {
            // Clock face with hour and minute hands (event history).
            let c = map(10.0, 10.6);
            painter.circle_stroke(c, 7.2 * k, stroke);
            painter.line_segment([c, map(10.0, 6.2)], stroke);
            painter.line_segment([c, map(13.3, 12.3)], stroke);
            painter.circle_filled(c, 1.4 * k, color);
        }
    }
}

/// Sections of the separate settings window. Each tab fits on its own screen,
/// so no option is hidden below the fold.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SettingsTab {
    Protection,
    Journal,
    Service,
}

impl SettingsTab {
    const ALL: [SettingsTab; 3] = [
        SettingsTab::Protection,
        SettingsTab::Journal,
        SettingsTab::Service,
    ];

    fn title(self) -> &'static str {
        match self {
            SettingsTab::Protection => "Защита",
            SettingsTab::Journal => "Журнал событий",
            SettingsTab::Service => "Служба и драйвер",
        }
    }

    fn hint(self) -> &'static str {
        match self {
            SettingsTab::Protection => "Включение и отключение глобальной защиты",
            SettingsTab::Journal => "Срок хранения записей журнала",
            SettingsTab::Service => "Состояние службы, драйвера и автозагрузки",
        }
    }
}

/// Sections of the rule editor. Applications and per-object exceptions live
/// together on one tab: there is no separate "profiles" concept.
#[derive(Clone, Copy, PartialEq, Eq)]
enum EditorTab {
    General,
    Objects,
    Apps,
}

impl EditorTab {
    const ALL: [EditorTab; 3] = [EditorTab::General, EditorTab::Objects, EditorTab::Apps];

    fn title(self) -> &'static str {
        match self {
            EditorTab::General => "Основное",
            EditorTab::Objects => "Защищаемые объекты",
            EditorTab::Apps => "Приложения и исключения",
        }
    }
}

/// Access modes offered in the editor, from the strictest to the most
/// permissive, each explained by `mode_description`.
const EDITOR_MODES: [u32; 4] = [
    FG_MODE_DENY_ALL,
    FG_MODE_ALLOW_LISTED,
    FG_MODE_DENY_LISTED,
    FG_MODE_ASK,
];

/// Short badge text for a rule mode in the editor.
fn mode_tag(mode: u32) -> &'static str {
    match mode {
        FG_MODE_DENY_ALL => "никому нельзя",
        FG_MODE_ALLOW_LISTED | FG_MODE_TRUSTED_ONLY => "только из списка",
        FG_MODE_DENY_LISTED => "всем, кроме списка",
        FG_MODE_ASK => "список сразу, остальные — с вопросом",
        _ => "",
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StatsRange {
    All,
    Today,
    Days7,
    Days30,
}

impl StatsRange {
    const ALL: [StatsRange; 4] = [
        StatsRange::All,
        StatsRange::Today,
        StatsRange::Days7,
        StatsRange::Days30,
    ];

    fn label(self) -> &'static str {
        match self {
            StatsRange::All => "За всё время",
            StatsRange::Today => "За сегодня",
            StatsRange::Days7 => "За 7 дней",
            StatsRange::Days30 => "За 30 дней",
        }
    }

    fn from_ms(self, anchor_ms: i64) -> Option<i64> {
        match self {
            StatsRange::All => None,
            StatsRange::Today => {
                use chrono::{Local, TimeZone};
                let today = Local::now().date_naive().and_hms_opt(0, 0, 0)?;
                Local
                    .from_local_datetime(&today)
                    .single()
                    .map(|dt| dt.timestamp_millis())
            }
            StatsRange::Days7 => Some(anchor_ms - 7 * 86_400_000),
            StatsRange::Days30 => Some(anchor_ms - 30 * 86_400_000),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum EditorKind {
    New,
    Edit(u32),
}

/// Step of the quick rule wizard (all steps live in one integrated window).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum WizardStep {
    Target,
    Mode,
    Apps,
    Summary,
}

impl WizardStep {
    const ALL: [WizardStep; 4] = [
        WizardStep::Target,
        WizardStep::Mode,
        WizardStep::Apps,
        WizardStep::Summary,
    ];

    fn number(self) -> &'static str {
        match self {
            WizardStep::Target => "1",
            WizardStep::Mode => "2",
            WizardStep::Apps => "3",
            WizardStep::Summary => "4",
        }
    }

    fn title(self) -> &'static str {
        match self {
            WizardStep::Target => "Объект",
            WizardStep::Mode => "Уровень доступа",
            WizardStep::Apps => "Приложения",
            WizardStep::Summary => "Итог",
        }
    }
}

/// Next step of the quick wizard for a rule in `mode`:
/// «Запретить всем» skips the application list and goes straight to the
/// summary; all other modes pass through the application step.
fn wizard_next_step(step: WizardStep, mode: u32) -> WizardStep {
    match step {
        WizardStep::Target => WizardStep::Mode,
        WizardStep::Mode => {
            if mode == FG_MODE_DENY_ALL {
                WizardStep::Summary
            } else {
                WizardStep::Apps
            }
        }
        WizardStep::Apps => WizardStep::Summary,
        WizardStep::Summary => WizardStep::Summary,
    }
}

/// Previous step of the quick wizard for a rule in `mode`.
fn wizard_prev_step(step: WizardStep, mode: u32) -> WizardStep {
    match step {
        WizardStep::Target => WizardStep::Target,
        WizardStep::Mode => WizardStep::Target,
        WizardStep::Apps => WizardStep::Mode,
        WizardStep::Summary => {
            if mode == FG_MODE_DENY_ALL {
                WizardStep::Mode
            } else {
                WizardStep::Apps
            }
        }
    }
}

struct RuleEditor {
    kind: EditorKind,
    rule: Rule,
    /// Currently visible editor tab (ignored by the quick wizard).
    tab: EditorTab,
    /// Current step of the quick wizard (ignored by the full editor).
    wizard_step: WizardStep,
    new_process: String,
    manual_path: String,
    manual_kind: String,
    /// Protected objects ticked for the access profile being composed.
    grant_paths: Vec<String>,
    /// Applications selected for the access profile being composed.
    grant_processes: Vec<String>,
    new_grant_process: String,
    error: Option<String>,
    pending_op: Option<u64>,
    /// Set while an elevated `--apply-rule` helper is saving this rule.
    elevated: Option<ElevatedRuleSave>,
}

// ---------------------------------------------------------------------------
// Notification model (separate frameless window + pending list in main window)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum NotifKind {
    /// Rule mode 4 ("Спрашивать пользователя"): a pending confirmation.
    Ask,
    /// Plain denial by a rule (modes 1/2/3/5).
    Denied,
}

/// One protected object in a notification card, with the user's checkbox
/// choice ("what to allow"). Repeated requests for the same object are merged
/// into this entry and keep the user's choice.
#[derive(Clone, PartialEq)]
struct NotifEntry {
    path: String,
    operation: u32,
    access_mask: u32,
    pid: u32,
    timestamp_ms: i64,
    /// Pending confirmation event ids that refer to this object.
    event_ids: Vec<i64>,
    latest_event_id: i64,
    count: u32,
    checked: bool,
}

#[derive(Clone, PartialEq)]
struct NotifItem {
    /// Stable identifier of this notification (does not change when repeated
    /// events or new objects are merged into it).
    uid: u64,
    kind: NotifKind,
    rule_id: u32,
    process: String,
    pid: u32,
    user: String,
    user_sid: String,
    reason: u32,
    timestamp_ms: i64,
    rule_name: String,
    rule_mode: Option<u32>,
    /// Pending confirmation event ids of the whole card (all objects).
    event_ids: Vec<i64>,
    entries: Vec<NotifEntry>,
    /// How many events were merged into this notification.
    count: u32,
    /// Total time this card has actually been visible in the notification
    /// window (the auto-close lifetime of plain denials counts only this).
    visible_for: Duration,
    /// Set while the card is in the visible stack and its lifetime is
    /// running; queued cards that do not fit into the work area stay paused.
    visible_since: Option<Instant>,
    /// Whole seconds left before a plain-denial card closes automatically
    /// (rendered in the card footer).
    remaining_secs: u32,
    /// When the user resolved the card: it slides out and is then removed.
    leaving: Option<Instant>,
    /// True when the user made a decision (allow/keep blocked/blacklist).
    /// Such cards never land in the missed-notification list; cards that
    /// auto-close or are dismissed with «Закрыть» keep this `false`.
    resolved: bool,
}

/// Human-readable reference to a protection rule for notification cards and
/// the pending list: `Правило защиты № 209 «Загрузки»`.
///
/// The rule mode is already conveyed by the card badge/title and by the block
/// reason, so it is deliberately not repeated here (the old format appended
/// the mode again, which read like a dump: `#209 «Имя» · Спрашивать пользователя`).
fn rule_ref(rule_id: u32, rule_name: &str) -> String {
    let name = rule_name.trim();
    if name.is_empty() {
        format!("Правило защиты № {rule_id}")
    } else {
        format!("Правило защиты № {rule_id} «{name}»")
    }
}

impl NotifItem {
    fn rule_label(&self) -> String {
        match self.rule_mode {
            Some(_) => rule_ref(self.rule_id, &self.rule_name),
            None => format!("Правило защиты № {} (удалено)", self.rule_id),
        }
    }

    fn checked_paths(&self) -> Vec<String> {
        self.entries
            .iter()
            .filter(|e| e.checked)
            .map(|e| e.path.clone())
            .collect()
    }

    fn checked_count(&self) -> usize {
        self.entries.iter().filter(|e| e.checked).count()
    }
}

/// Identity of a missed notification: repeated denials/requests for the same
/// rule, process and reason are merged into one entry instead of flooding the
/// Overview list.
fn missed_same_key(a: &NotifItem, b: &NotifItem) -> bool {
    a.kind == b.kind
        && a.rule_id == b.rule_id
        && a.reason == b.reason
        && a.process.trim().eq_ignore_ascii_case(b.process.trim())
}

/// Merges a repeated notification into an existing missed item. The user's
/// checkbox choices are kept, new objects are appended checked, and the item
/// keeps its `uid` so a pending elevated action can still find it.
fn merge_missed_item(existing: &mut NotifItem, item: &NotifItem) {
    existing.pid = item.pid;
    existing.user = item.user.clone();
    existing.user_sid = item.user_sid.clone();
    existing.timestamp_ms = existing.timestamp_ms.max(item.timestamp_ms);
    existing.rule_name = item.rule_name.clone();
    existing.rule_mode = item.rule_mode;
    existing.count = existing.count.saturating_add(item.count);
    existing.remaining_secs = 0;
    existing.visible_for = Duration::ZERO;
    existing.visible_since = None;
    existing.leaving = None;
    for id in &item.event_ids {
        if !existing.event_ids.contains(id) && existing.event_ids.len() < NOTIF_MAX_ENTRIES * 4 {
            existing.event_ids.push(*id);
        }
    }
    for e in &item.entries {
        if let Some(dst) = existing
            .entries
            .iter_mut()
            .find(|d| d.path.eq_ignore_ascii_case(&e.path))
        {
            for id in &e.event_ids {
                if !dst.event_ids.contains(id) && dst.event_ids.len() < 64 {
                    dst.event_ids.push(*id);
                }
            }
            dst.latest_event_id = dst.latest_event_id.max(e.latest_event_id);
            dst.timestamp_ms = dst.timestamp_ms.max(e.timestamp_ms);
            dst.operation = e.operation;
            dst.access_mask = e.access_mask;
            dst.pid = e.pid;
            dst.count = dst.count.saturating_add(e.count);
            // Keep dst.checked: the user's choice for this object.
        } else if existing.entries.len() < NOTIF_MAX_ENTRIES {
            existing.entries.push(e.clone());
        }
    }
}

/// Newest first; the uid breaks ties so the order is deterministic.
fn sort_missed(missed: &mut [NotifItem]) {
    missed.sort_by(|a, b| {
        b.timestamp_ms
            .cmp(&a.timestamp_ms)
            .then_with(|| b.uid.cmp(&a.uid))
    });
}

/// Records a notification that left the stack without a user decision.
/// Resolved items are ignored, repeated events merge into the existing entry
/// and the list is capped to the newest [`MISSED_MAX_ITEMS`].
fn record_missed(missed: &mut Vec<NotifItem>, mut item: NotifItem, next_uid: &mut u64) {
    if item.resolved {
        return;
    }
    item.leaving = None;
    item.visible_since = None;
    item.visible_for = Duration::ZERO;
    item.remaining_secs = 0;
    if let Some(existing) = missed.iter_mut().find(|m| missed_same_key(m, &item)) {
        merge_missed_item(existing, &item);
        sort_missed(missed);
        missed.truncate(MISSED_MAX_ITEMS);
        return;
    }
    let highest = missed.iter().map(|m| m.uid).max().unwrap_or(0);
    if item.uid == 0 || missed.iter().any(|m| m.uid == item.uid) {
        *next_uid = (*next_uid).max(highest) + 1;
        item.uid = *next_uid;
    } else {
        *next_uid = (*next_uid).max(item.uid);
    }
    missed.push(item);
    sort_missed(missed);
    missed.truncate(MISSED_MAX_ITEMS);
}

/// Removes one missed item by uid. Returns `true` when the item was present.
fn drop_missed(missed: &mut Vec<NotifItem>, uid: u64) -> bool {
    let before = missed.len();
    missed.retain(|m| m.uid != uid);
    missed.len() != before
}

/// Drops event ids of missed "ask user" items that are no longer pending in
/// the service. Such ids cannot be acknowledged or allowed any more; an item
/// without any live ids disappears from the missed list.
///
/// `muted_pending` is deliberately not applied here: it is set exactly when
/// the user dismisses an "ask user" card, which is what puts the item into the
/// missed list in the first place. Muting only suppresses the pop-up again; it
/// must not hide the dismissed prompt from this list.
fn prune_missed_ask(missed: &mut Vec<NotifItem>, pending_ids: &HashSet<i64>) {
    for item in missed.iter_mut().filter(|m| m.kind == NotifKind::Ask) {
        item.event_ids.retain(|id| pending_ids.contains(id));
        for e in &mut item.entries {
            e.event_ids.retain(|id| pending_ids.contains(id));
        }
        item.entries.retain(|e| !e.event_ids.is_empty());
    }
    missed.retain(|m| {
        m.kind != NotifKind::Ask || (!m.event_ids.is_empty() && !m.entries.is_empty())
    });
}

/// The Overview list and its modal do not repeat "ask user" prompts that are
/// still shown in the pending card: that card already offers the decision.
/// A prompt dismissed from the notification window is recorded in the missed
/// list as a fallback and becomes visible only if the pending card no longer
/// covers it (normally it is pruned as stale instead).
fn missed_hidden_by_pending(item: &NotifItem, pending_ids: &HashSet<i64>) -> bool {
    item.kind == NotifKind::Ask && item.event_ids.iter().any(|id| pending_ids.contains(id))
}

fn visible_missed<'a>(
    missed: &'a [NotifItem],
    pending_ids: &HashSet<i64>,
) -> Vec<&'a NotifItem> {
    missed
        .iter()
        .filter(|m| !missed_hidden_by_pending(m, pending_ids))
        .collect()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum NotifAction {
    /// Add the whole application to the rule's allow list (main window's
    /// pending confirmation list).
    Allow,
    /// Allow only the checked objects of a notification card.
    AllowPaths,
    KeepBlocked,
    Blacklist,
    Close,
}

/// Result of applying a notification action. It separates "the user decided"
/// (never recorded as missed) from "dismissed without a decision" (recorded).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum NotifOutcome {
    /// The decision was applied locally (Keep blocked); no service answer is
    /// awaited. The card can leave and a missed-list item is dropped.
    Resolved,
    /// An asynchronous service command was sent; its op result reports
    /// success. Notification cards leave optimistically, missed items stay
    /// until the op succeeds.
    PendingOp(u64),
    /// The elevated helper is running; the card/missed item stays until it
    /// reports success.
    PendingElevation,
    /// The user closed the card without deciding; it lands in the missed list.
    Dismissed,
    /// Nothing was done (action unavailable, no objects checked, or UAC was
    /// cancelled).
    Ignored,
}

/// State shared between the main viewport and the deferred viewport of the
/// separate notification window. The main viewport owns the queue, merging
/// and animations; the deferred viewport renders the published stack of
/// cards and posts clicks/toggles back.
#[derive(Clone, PartialEq)]
struct NotifShared {
    /// Cards to draw, bottom-to-top (bottom is the first queue item).
    cards: Vec<NotifItem>,
    /// Queue items that do not fit into the visible stack.
    waiting: usize,
    /// Total height of the stacked cards in logical points.
    total_h: f32,
    /// The service authorized this client to change rules and settings.
    can_manage: bool,
    connected: bool,
}

struct NotifView {
    shared: NotifShared,
    icons: HashMap<String, Option<egui::TextureHandle>>,
    /// Actions queued by the notification window as `(item uid, action)`.
    actions: Vec<(u64, NotifAction)>,
    /// Checkbox changes from the window: `(item uid, path or all, checked)`.
    toggles: Vec<(u64, Option<String>, bool)>,
    /// Whether the pointer was over the notification viewport on its last
    /// paint. Written by the deferred viewport and read by the root viewport to
    /// pause the auto-close countdown while the user reads the card. Kept
    /// outside `NotifShared` so hover changes never republish the card stack.
    hovered: bool,
}

impl NotifView {
    fn new() -> Self {
        Self {
            shared: NotifShared {
                cards: Vec::new(),
                waiting: 0,
                total_h: 0.0,
                can_manage: false,
                connected: false,
            },
            icons: HashMap::new(),
            actions: Vec::new(),
            toggles: Vec::new(),
            hovered: false,
        }
    }
}

/// Availability of the "Разрешить" and "В чёрный список" actions for an
/// event/notification, with explanatory tooltips when disabled.
///
/// Privilege model (decided by the service, see `ServiceInfo::can_manage`):
///  * "ask user" prompts (rule mode 4) are runtime questions to the person at
///    the console: an ordinary user may allow the requested objects directly
///    or keep them blocked;
///  * a plain denial from a blocking rule (allow-list, deny-list, trusted
///    only, deny-all) is policy enforcement. Allowing the application changes
///    the rule, so the service only accepts it from a client with management
///    rights. Without them the «Разрешить» button stays enabled, shows the
///    Windows UAC shield and runs the change through the elevated
///    `--apply-notif-action` helper (one UAC prompt; see
///    [`notif_allow_needs_admin`]);
///  * "В чёрный список" still requires management rights directly, so it is
///    disabled with an explanatory tooltip on a read-only client.
fn notif_button_flags(
    can_manage: bool,
    connected: bool,
    process: &str,
    rule_mode: Option<u32>,
    ask: bool,
) -> (bool, bool, &'static str, &'static str) {
    if !connected {
        let t = "Нет связи со службой FileGuard";
        return (false, false, t, t);
    }
    if process.trim().is_empty() {
        let t = "Процесс не определён (системный или сетевой запрос) — действие недоступно";
        return (false, false, t, t);
    }
    match rule_mode {
        None => {
            let t = "Правило этого события больше не существует";
            (false, false, t, t)
        }
        // «Запретить всем» can still be relaxed for one application through
        // a per-object exception, which changes the rule: the action is
        // available, with UAC elevation when the client cannot manage rules
        // itself. Blacklisting an already-denied process needs no action.
        Some(FG_MODE_DENY_ALL) => (
            true,
            false,
            "",
            "Правило «Запретить всем» уже блокирует все процессы",
        ),
        Some(FG_MODE_ASK) if ask => (
            true,
            can_manage,
            "",
            if can_manage {
                ""
            } else {
                "Добавление в чёрный список требует прав администратора"
            },
        ),
        Some(_) => (
            true,
            can_manage,
            "",
            if can_manage {
                ""
            } else {
                "Изменение правил требует прав администратора"
            },
        ),
    }
}

/// True when the «Разрешить» action is available but changes protection rules
/// and therefore needs administrator rights that this client lacks
/// (`!can_manage`). Such clicks show the UAC shield and run through the
/// elevated `--apply-notif-action` helper. An "ask user" prompt (mode 4)
/// answered by its own confirmation stays a direct, non-elevated action.
fn notif_allow_needs_admin(
    can_manage: bool,
    connected: bool,
    process: &str,
    rule_mode: Option<u32>,
    ask: bool,
) -> bool {
    if can_manage || !connected || process.trim().is_empty() || rule_mode.is_none() {
        return false;
    }
    !(ask && rule_mode == Some(FG_MODE_ASK))
}

fn hash_str(s: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    s.hash(&mut h);
    h.finish()
}

/// Resolves a bare application name (e.g. `chrome.exe`) to a full executable
/// path via the Windows search path so that [`draw_exe_icon`] can extract its
/// icon. Values that already contain a path separator or drive prefix are
/// returned unchanged; if Windows cannot find the program, the cleaned original
/// string is returned and the icon falls back to a letter tile.
fn resolve_process_icon_path(process: &str) -> String {
    let trimmed = process.trim();
    let unquoted = trimmed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(trimmed)
        .trim();
    let has_drive = unquoted
        .as_bytes()
        .get(1)
        .map(|c| *c == b':')
        .unwrap_or(false);
    if unquoted.is_empty() || unquoted.contains(['\\', '/']) || has_drive {
        return unquoted.to_string();
    }
    let mut wide: Vec<u16> = unquoted.encode_utf16().collect();
    wide.push(0);
    let mut buf = vec![0u16; 32768];
    let found = unsafe {
        windows_sys::Win32::Storage::FileSystem::SearchPathW(
            std::ptr::null(),
            wide.as_ptr(),
            std::ptr::null(),
            buf.len() as u32,
            buf.as_mut_ptr(),
            std::ptr::null_mut(),
        )
    };
    if found > 0 && (found as usize) < buf.len() {
        String::from_utf16_lossy(&buf[..found as usize])
    } else {
        unquoted.to_string()
    }
}

/// Access-right label and badge colours (foreground, background) for the
/// applications listed in a card's «Процессы» row, depending on the rule mode.
fn process_access_right(mode: u32) -> (&'static str, Color32, Color32) {
    match mode {
        FG_MODE_DENY_LISTED => (
            "Доступ запрещён",
            col_vermilion_deep(),
            col_vermilion_pale(),
        ),
        _ => ("Доступ разрешён", col_patina_deep(), col_patina_pale()),
    }
}

/// Returns (and caches) the texture of the executable's real icon.
fn exe_texture(
    icons: &mut HashMap<String, Option<egui::TextureHandle>>,
    ctx: &egui::Context,
    path: &str,
    px: u32,
) -> Option<egui::TextureHandle> {
    let path = path.trim().trim_matches('"');
    if path.is_empty() {
        return None;
    }
    let key = path.to_ascii_lowercase();
    if let Some(v) = icons.get(&key) {
        return v.clone();
    }
    if icons.len() >= 128 {
        icons.clear();
    }
    let tex = winicons::extract_exe_icon(path, px).and_then(|ic| {
        let img = egui::ColorImage::from_rgba_unmultiplied(
            [ic.width as usize, ic.height as usize],
            &ic.rgba,
        );
        Some(ctx.load_texture(
            format!("fg_exe_{:x}", hash_str(&key)),
            img,
            egui::TextureOptions::LINEAR,
        ))
    });
    icons.insert(key, tex.clone());
    tex
}

/// Returns (and caches) the Windows UAC shield used on the "Разрешить" button
/// of blocked notifications. It marks actions that need administrator
/// permission, exactly like UAC shields elsewhere in Windows. Shown only when
/// this read-only client cannot manage rules itself.
fn shield_texture(
    icons: &mut HashMap<String, Option<egui::TextureHandle>>,
    ctx: &egui::Context,
) -> Option<egui::TextureHandle> {
    // The exe-icon cache is keyed by executable paths; a NUL prefix can never
    // collide with one of them.
    const KEY: &str = "\u{0}uac-shield";
    if let Some(v) = icons.get(KEY) {
        return v.clone();
    }
    let tex = winicons::stock_shield_icon().and_then(|ic| {
        let img = egui::ColorImage::from_rgba_unmultiplied(
            [ic.width as usize, ic.height as usize],
            &ic.rgba,
        );
        Some(ctx.load_texture("fg_uac_shield", img, egui::TextureOptions::LINEAR))
    });
    icons.insert(KEY.to_string(), tex.clone());
    tex
}

/// Paints the application icon: the real executable icon when available,
/// otherwise a coloured tile with the first letter of the program name.
fn draw_exe_icon(
    ui: &mut Ui,
    icons: &mut HashMap<String, Option<egui::TextureHandle>>,
    path: &str,
    size: f32,
) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(size, size), Sense::hover());
    let radius = (size * 0.18).round().clamp(2.0, 40.0) as u8;
    ui.painter().rect_filled(
        rect,
        CornerRadius::same(radius),
        col_input(),
    );
    ui.painter().rect_stroke(
        rect,
        CornerRadius::same(radius),
        Stroke::new(1.0, col_border()),
        StrokeKind::Inside,
    );
    let tex = exe_texture(icons, ui.ctx(), path, 64);
    if let Some(tex) = tex {
        let r = rect.shrink(size * 0.08);
        ui.painter().image(
            tex.id(),
            r,
            egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
            Color32::WHITE,
        );
    } else {
        let name = if path.trim().is_empty() {
            "?".to_string()
        } else {
            proc_short(path)
        };
        let letter = name
            .chars()
            .find(|c| c.is_alphanumeric())
            .map(|c| c.to_uppercase().next().unwrap_or('?'))
            .unwrap_or('?');
        // Paper Ledger tile: ink, patina, gold or neutral plate with a
        // contrasting letter (never a rainbow palette).
        let variants = [
            (col_ink(), col_bg()),
            (col_patina_solid(), col_on_patina()),
            (col_gold(), col_on_gold()),
            (col_neutral(), col_bg()),
        ];
        let (col, fg) = variants[(hash_str(&name) as usize) % variants.len()];
        let r = rect.shrink(size * 0.1);
        ui.painter()
            .rect_filled(r, CornerRadius::same(radius.saturating_sub(1)), col);
        ui.painter().text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            letter.to_string(),
            display_font((size * 0.46).max(11.0)),
            fg,
        );
    }
}

/// Number of object rows a card's list occupies before it scrolls.
fn notif_rows(item: &NotifItem) -> usize {
    item.entries.len().clamp(1, NOTIF_LIST_MAX_ROWS)
}

/// Fixed height of one notification card in logical points. It depends only
/// on the number of object rows (1..=3), so merging new objects into a card
/// changes its height once and never flickers. Two 3-row cards plus the gap
/// (298 + 10 + 298 = 606 pt) fit comfortably into a 816 pt work area; a third
/// card is only shown when the work area is tall enough (see `notif_fit_count`).
fn notif_card_height(item: &NotifItem) -> f32 {
    214.0 + notif_rows(item) as f32 * NOTIF_ROW_H
}

/// Remaining auto-close time of a plain-denial card, rounded up to whole
/// seconds, after it has been visible for `visible_elapsed`.
fn notif_remaining_secs(visible_elapsed: Duration) -> u32 {
    let total = Duration::from_secs(NOTIF_AUTO_CLOSE_SECS);
    total.saturating_sub(visible_elapsed).as_secs_f32().ceil() as u32
}

/// Chooses how many cards from the front of the queue (bottom-to-top) fit
/// into the free height of the work area, in logical points.
///
/// At most `NOTIF_MAX_VISIBLE` cards are shown at once. A card is included
/// only when it fits completely together with the gap to the previous card,
/// so the window never extends past the work area and a card that does not
/// fit is simply kept in the queue instead of being drawn off-screen. The
/// first card is always shown, even on a work area smaller than one card.
fn notif_fit_count(heights: &[f32], free_h: f32) -> usize {
    let mut count = 0usize;
    let mut total = 0.0f32;
    for &h in heights {
        if count >= NOTIF_MAX_VISIBLE {
            break;
        }
        let add = if count == 0 { h } else { NOTIF_GAP + h };
        if count > 0 && total + add > free_h {
            break;
        }
        total += add;
        count += 1;
    }
    count
}

/// Total height of the first `count` stacked cards, including the gaps.
fn notif_stack_height(heights: &[f32], count: usize) -> f32 {
    let count = count.min(heights.len());
    heights[..count].iter().sum::<f32>() + NOTIF_GAP * count.saturating_sub(1) as f32
}

/// Elapsed milliseconds between two 32-bit tick counts (`GetTickCount` /
/// `LASTINPUTINFO::dwTime`), tolerant of the 49-day `u32` wraparound.
fn input_idle_ms(last_input_tick: u32, now_tick: u32) -> u64 {
    now_tick.wrapping_sub(last_input_tick) as u64
}

/// The notification auto-close countdown pauses while the pointer is over the
/// notification window (`hovered`) or while the user has been idle for at
/// least [`NOTIF_IDLE_PAUSE_MS`]: a user who stepped away for a short while
/// must still see the card when they return.
fn notif_countdown_paused(hovered: bool, idle_ms: u64) -> bool {
    hovered || idle_ms >= NOTIF_IDLE_PAUSE_MS
}

/// Milliseconds since the last keyboard or mouse input in this session
/// (Win32 `GetLastInputInfo`). Returns 0 when the API is unavailable, so a
/// failure never freezes the auto-close countdown.
fn current_input_idle_ms() -> u64 {
    use windows_sys::Win32::System::SystemInformation::GetTickCount;
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};
    let mut info = LASTINPUTINFO {
        cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32,
        dwTime: 0,
    };
    // SAFETY: `info` is a valid LASTINPUTINFO with `cbSize` set; the call only
    // writes the tick of the last input event into it.
    let ok = unsafe { GetLastInputInfo(&mut info) };
    if ok == 0 {
        return 0;
    }
    // SAFETY: `GetTickCount` has no preconditions and cannot fail.
    let now = unsafe { GetTickCount() };
    input_idle_ms(info.dwTime, now)
}

/// Advances the on-screen lifetime of the notification queue.
///
/// Plain-denial cards count towards their automatic close only while they are
/// actually visible in the notification window (`index < visible_count`, not
/// sliding out) and the countdown is not paused (`paused`: pointer over the
/// card or the user is idle). Pausing folds the time elapsed up to the pause
/// into `visible_for` and clears `visible_since`; the countdown resumes from
/// exactly that remainder once the pause ends. Cards waiting in the queue keep
/// their remaining lifetime untouched, so they are never closed unseen; a card
/// that is pushed out of the visible stack (for example when the bottom card
/// grows) pauses its timer and resumes when it is shown again.
fn advance_notif_visibility(
    notifs: &mut [NotifItem],
    visible_count: usize,
    now: Instant,
    paused: bool,
) {
    let lifetime = Duration::from_secs(NOTIF_AUTO_CLOSE_SECS);
    for (i, n) in notifs.iter_mut().enumerate() {
        if n.kind != NotifKind::Denied || n.leaving.is_some() {
            if let Some(since) = n.visible_since.take() {
                n.visible_for += now.saturating_duration_since(since);
            }
            continue;
        }
        if i < visible_count && !paused {
            let since = *n.visible_since.get_or_insert(now);
            let elapsed = n.visible_for + now.saturating_duration_since(since);
            if elapsed >= lifetime {
                n.visible_since = None;
                n.remaining_secs = 0;
                n.leaving = Some(now);
            } else {
                n.remaining_secs = notif_remaining_secs(elapsed);
            }
        } else {
            // Hidden in the queue or paused: keep only the lifetime already
            // accrued before this instant, never expiring while paused.
            if let Some(since) = n.visible_since.take() {
                n.visible_for += now.saturating_duration_since(since);
            }
            n.remaining_secs = notif_remaining_secs(n.visible_for);
        }
    }
}

/// One-shot painted-pass gate for a minimized/occluded root window.
///
/// `App::logic` runs on every pass, including logic-only passes where eframe
/// skips `ui` for a minimized window. When notification cards are pending in
/// that state, `logic` asks for a painted pass (`RequestPaintWhileHidden`) so
/// the notification viewport is created and advanced. Once `ui` has run, the
/// next `logic` must not ask again: otherwise the forced repaint would re-arm
/// itself on every painted pass and keep the minimized window spinning.
#[derive(Default)]
struct HiddenPaintGate {
    /// A `RequestPaintWhileHidden` was sent and `ui` has not run since.
    forced: bool,
    /// `ui` ran in the previous pass.
    ui_ran: bool,
}

impl HiddenPaintGate {
    /// Called from `logic` with whether the root window is minimized with
    /// pending notification cards. Returns `true` when a one-shot painted
    /// pass must be requested; after a pass that reached `ui` it stays quiet
    /// and only re-arms if a later pass turns out to be logic-only.
    fn on_logic(&mut self, minimized_with_cards: bool) -> bool {
        let ui_ran = std::mem::take(&mut self.ui_ran);
        if !minimized_with_cards {
            self.forced = false;
            return false;
        }
        if ui_ran || self.forced {
            return false;
        }
        self.forced = true;
        true
    }

    /// Called from `ui` once a painted pass has actually run.
    fn on_ui(&mut self) {
        self.ui_ran = true;
        self.forced = false;
    }
}

fn short_op_name(op: u32) -> &'static str {
    match op {
        FG_OP_CREATE => "Открытие",
        FG_OP_READ => "Чтение",
        FG_OP_WRITE => "Запись",
        FG_OP_SET_INFO => "Изменение",
        FG_OP_DIR_CTRL => "Листинг",
        _ => "Доступ",
    }
}

/// Draws the body of one notification card. Returns the action chosen by the
/// user, if any; checkbox changes are appended to `toggles` as
/// `(path, checked)`.
#[allow(clippy::too_many_arguments)]
fn draw_notification_card(
    ui: &mut Ui,
    item: &mut NotifItem,
    queue_waiting: usize,
    show_queue_hint: bool,
    interactive: bool,
    can_manage: bool,
    connected: bool,
    icons: &mut HashMap<String, Option<egui::TextureHandle>>,
    toggles: &mut Vec<(Option<String>, bool)>,
) -> Option<NotifAction> {
    let mut action: Option<NotifAction> = None;
    let card = ui.max_rect();
    let ask = item.kind == NotifKind::Ask;
    // Paper Ledger notification: a raised paper sheet with an edge frame at
    // 8 px corners; the verdict is carried by the tag and the display title,
    // never by a tinted card background.
    {
        let painter = ui.painter();
        painter.rect_filled(card, CornerRadius::same(8), col_panel());
        painter.rect_stroke(
            card.shrink(0.5),
            CornerRadius::same(8),
            Stroke::new(1.0, col_edge()),
            egui::StrokeKind::Inside,
        );
    }
    let inner = card.shrink2(egui::vec2(12.0, 8.0));
    ui.scope_builder(egui::UiBuilder::new().max_rect(inner), |ui| {
        ui.set_clip_rect(inner);
        ui.spacing_mut().item_spacing = egui::vec2(8.0, 0.0);

        // ---- top row: verdict tag, time, close
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 7.0;
            if ask {
                badge(ui, "Запрос доступа", col_on_gold(), col_gold());
            } else {
                badge(ui, "Запрещено", col_vermilion_deep(), col_vermilion_pale());
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                let close = egui::Button::new(RichText::new("✕").size(10.5).color(col_muted()))
                    .frame(false)
                    .corner_radius(CornerRadius::same(3))
                    .min_size(egui::vec2(20.0, 20.0));
                // No hover tooltips inside the notification card: the child
                // viewport is only as tall as the cards, so a popup would be
                // clipped by the window edges and overlap neighbouring cards.
                if ui.add_enabled(interactive, close).clicked() {
                    action = Some(NotifAction::Close);
                }
                ui.label(
                    RichText::new(short_time(item.timestamp_ms))
                        .font(mono_font(10.0))
                        .color(col_faint()),
                );
            });
        });
        ui.add_space(4.0);

        // ---- verdict header: large application icon right beside the display
        // title, with the application name and PID directly under the title.
        // The icon used to sit in a separate 26 px row below the title; it now
        // anchors the verdict itself without changing the card height.
        let title = if ask {
            "Запрос доступа"
        } else {
            "Доступ запрещён"
        };
        let app_line = if item.process.trim().is_empty() {
            format!("Процесс не определён  ·  PID {}", item.pid)
        } else {
            format!("{}  ·  PID {}", proc_short(&item.process), item.pid)
        };
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 10.0;
            draw_exe_icon(ui, icons, &item.process, 42.0);
            let w = ui.available_width().max(80.0);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 1.0;
                ui.add_sized(
                    [w, 24.0],
                    egui::Label::new(
                        RichText::new(title)
                            .font(display_font(17.5))
                            .color(if ask { col_ink() } else { col_vermilion_deep() }),
                    )
                    .truncate(),
                );
                ui.add_sized(
                    [w, 16.0],
                    egui::Label::new(
                        RichText::new(&app_line)
                            .font(mono_font(10.5))
                            .color(col_ink()),
                    )
                    .truncate(),
                );
            });
        });
        ui.add_space(5.0);

        // ---- reason and rule reference
        let subtitle = if ask {
            "Приложение запрашивает доступ к защищённым объектам. Отметьте объекты, которые можно открыть."
        } else {
            match item.reason {
                FG_REASON_DENY_ALL => "Доступ к объекту запрещён всем приложениям",
                FG_REASON_NOT_LISTED => {
                    "Приложение не входит в список разрешённых для этого правила"
                }
                FG_REASON_PROCESS_DENIED => "Приложение внесено в чёрный список этого правила",
                FG_REASON_NOT_TRUSTED => {
                    "Приложение не входит в число доверенных для этого правила"
                }
                _ => "Доступ заблокирован правилом защиты FileGuard",
            }
        };
        ui.add_sized(
            [ui.available_width(), 15.0],
            egui::Label::new(RichText::new(subtitle).size(11.5).color(col_text())).truncate(),
        );
        ui.add_space(3.0);
        let rl = item.rule_label();
        let meta = if item.entries.len() > 1 {
            format!(
                " · объектов: {} · повторов: {}",
                item.entries.len(),
                item.count
            )
        } else if item.count > 1 {
            format!(" · повторов: {}", item.count)
        } else {
            String::new()
        };
        ui.add_sized(
            [ui.available_width(), 15.0],
            egui::Label::new(
                RichText::new(format!("{rl}{meta}"))
                    .size(11.0)
                    .color(col_muted()),
            )
            .truncate(),
        );
        ui.add_space(5.0);

        // ---- protected objects with checkboxes (hairline ledger list)
        let rows = notif_rows(item);
        let panel_h = 32.0 + rows as f32 * NOTIF_ROW_H;
        Frame::NONE
            .fill(col_card())
            .stroke(Stroke::new(1.0, col_border()))
            .corner_radius(CornerRadius::same(3))
            .inner_margin(Margin::symmetric(9, 6))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.set_min_height(panel_h - 12.0);
                ui.spacing_mut().item_spacing = egui::vec2(6.0, 0.0);
                let n_entries = item.entries.len();
                let all_checked = item.entries.iter().all(|e| e.checked);
                let none_checked = item.entries.iter().all(|e| !e.checked);
                ui.horizontal(|ui| {
                    let head = if n_entries == 1 {
                        "ОБЪЕКТ (1)".to_string()
                    } else {
                        format!("ОБЪЕКТЫ ({n_entries})")
                    };
                    ui.label(
                        RichText::new(head)
                            .font(mono_font(9.0))
                            .color(col_faint()),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let clear = ui.add_enabled(
                            interactive && !none_checked,
                            egui::Label::new(
                                RichText::new("Снять")
                                    .size(10.5)
                                    .color(col_patina_deep()),
                            )
                            .sense(Sense::click()),
                        );
                        if clear
                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                            .clicked()
                        {
                            for e in item.entries.iter_mut() {
                                if e.checked {
                                    e.checked = false;
                                    toggles.push((Some(e.path.clone()), false));
                                }
                            }
                        }
                        let all = ui.add_enabled(
                            interactive && !all_checked,
                            egui::Label::new(
                                RichText::new("Все").size(10.5).color(col_patina_deep()),
                            )
                            .sense(Sense::click()),
                        );
                        if all
                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                            .clicked()
                        {
                            for e in item.entries.iter_mut() {
                                if !e.checked {
                                    e.checked = true;
                                    toggles.push((Some(e.path.clone()), true));
                                }
                            }
                        }
                    });
                });
                ui.add_space(2.0);
                ScrollArea::vertical()
                    .id_salt(("fg_notif_entries", item.uid))
                    .max_height(rows as f32 * NOTIF_ROW_H)
                    // ScrollArea's default minimum is 64 pt; without this a
                    // one-object list would be taller than its 28 pt row.
                    .min_scrolled_height(0.0)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        let row_w = ui.available_width();
                        let n_rows = item.entries.len();
                        for idx in 0..n_rows {
                            let entry = &mut item.entries[idx];
                            let (row_rect, _) = ui.allocate_exact_size(
                                egui::vec2(row_w, NOTIF_ROW_H - 1.0),
                                Sense::hover(),
                            );
                            let resp = ui.interact(
                                row_rect,
                                ui.make_persistent_id(("fg_notif_row", item.uid, idx)),
                                Sense::click(),
                            );
                            let resp = if interactive {
                                resp.on_hover_cursor(egui::CursorIcon::PointingHand)
                            } else {
                                resp
                            };
                            if interactive && resp.clicked() {
                                entry.checked = !entry.checked;
                                toggles.push((Some(entry.path.clone()), entry.checked));
                            }
                            if interactive && resp.hovered() {
                                ui.painter().rect_filled(
                                    row_rect,
                                    CornerRadius::ZERO,
                                    col_hover(),
                                );
                            }
                            // hairline between object rows
                            if idx + 1 < n_rows {
                                let y = row_rect.bottom().round() + 0.5;
                                ui.painter().line_segment(
                                    [
                                        egui::pos2(row_rect.left(), y),
                                        egui::pos2(row_rect.right(), y),
                                    ],
                                    Stroke::new(1.0, col_border()),
                                );
                            }
                            // paper checkbox: gold when checked, recessed paper when not
                            let cb = egui::Rect::from_center_size(
                                row_rect.left_center() + egui::vec2(8.0, 0.0),
                                egui::vec2(13.0, 13.0),
                            );
                            if entry.checked {
                                ui.painter().rect_filled(cb, CornerRadius::same(2), col_gold());
                                ui.painter().rect_stroke(
                                    cb,
                                    CornerRadius::same(2),
                                    Stroke::new(1.0, col_gold_deep()),
                                    egui::StrokeKind::Inside,
                                );
                                ui.painter().text(
                                    cb.center(),
                                    egui::Align2::CENTER_CENTER,
                                    "✓",
                                    FontId::proportional(9.5),
                                    col_on_gold(),
                                );
                            } else {
                                ui.painter().rect_filled(
                                    cb,
                                    CornerRadius::same(2),
                                    col_input(),
                                );
                                ui.painter().rect_stroke(
                                    cb,
                                    CornerRadius::same(2),
                                    Stroke::new(1.0, col_edge()),
                                    egui::StrokeKind::Inside,
                                );
                            }
                            // operation + path + repeat counter
                            let content = egui::Rect::from_min_max(
                                egui::pos2(row_rect.left() + 21.0, row_rect.top() + 3.0),
                                egui::pos2(row_rect.right() - 6.0, row_rect.bottom() - 3.0),
                            );
                            ui.scope_builder(
                                egui::UiBuilder::new()
                                    .max_rect(content)
                                    .layout(Layout::left_to_right(Align::Center)),
                                |ui| {
                                    // Keep the ScrollArea's clip rect: setting
                                    // it to the row rect would let rows beyond
                                    // the visible three paint over the card.
                                    ui.spacing_mut().item_spacing = egui::vec2(6.0, 0.0);
                                    ui.add_sized(
                                        [52.0, 16.0],
                                        egui::Label::new(
                                            RichText::new(short_op_name(entry.operation))
                                                .size(10.0)
                                                .color(col_faint()),
                                        )
                                        .truncate(),
                                    );
                                    let cnt_w = if entry.count > 1 { 34.0 } else { 0.0 };
                                    let path_w = (ui.available_width() - cnt_w).max(40.0);
                                    ui.add_sized(
                                        [path_w, 18.0],
                                        egui::Label::new(
                                            RichText::new(&entry.path)
                                                .font(mono_font(11.0))
                                                .color(if entry.checked {
                                                    col_ink()
                                                } else {
                                                    col_muted()
                                                }),
                                        )
                                        .truncate(),
                                    );
                                    if entry.count > 1 {
                                        ui.add_sized(
                                            [cnt_w, 16.0],
                                            egui::Label::new(
                                                RichText::new(format!("×{}", entry.count))
                                                    .font(mono_font(10.0))
                                                    .color(col_muted()),
                                            )
                                            .truncate(),
                                        );
                                    }
                                },
                            );
                        }
                    });
            });
        ui.add_space(5.0);

        // ---- actions: allow checked objects, keep blocked, blacklist
        let (allow_ok, deny_ok, _, _) =
            notif_button_flags(can_manage, connected, &item.process, item.rule_mode, ask);
        // Allowing a plain denial changes the rule and needs administrator
        // rights. A client without `can_manage` still gets an enabled button,
        // marked with the Windows UAC shield: clicking it starts the elevated
        // `--apply-notif-action` helper (UAC prompt). A client with
        // `can_manage` (including a non-elevated administrator client) acts
        // directly, without a shield. Ask-mode prompts are answered directly.
        let admin_allow = allow_ok
            && notif_allow_needs_admin(
                can_manage,
                connected,
                &item.process,
                item.rule_mode,
                ask,
            );
        let shield_tex = if admin_allow {
            shield_texture(icons, ui.ctx())
        } else {
            None
        };
        let n_entries = item.entries.len();
        let n_checked = item.checked_count();
        ui.scope(|ui| {
            ui.spacing_mut().button_padding = egui::vec2(9.0, 4.0);
            ui.spacing_mut().item_spacing.x = 4.0;
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                let allow_label = if n_entries > 1 {
                    format!("Разрешить ({n_checked}/{n_entries})")
                } else {
                    "Разрешить".to_string()
                };
                let allow_enabled = interactive && allow_ok && n_checked > 0;
                let allow = ui.add_enabled(
                    allow_enabled,
                    allow_button(&allow_label, shield_tex.as_ref(), 12.5),
                );
                if allow.clicked() {
                    action = Some(NotifAction::AllowPaths);
                }
                if ui
                    .add_enabled(interactive, card_keep_button("Оставить блокировку"))
                    .clicked()
                {
                    action = Some(NotifAction::KeepBlocked);
                }
                let deny_enabled = interactive && deny_ok;
                let deny = ui.add_enabled(deny_enabled, card_danger_button("В чёрный список"));
                if deny.clicked() {
                    action = Some(NotifAction::Blacklist);
                }
            });
        });
        ui.add_space(4.0);
        let queue_suffix = if show_queue_hint && queue_waiting > 0 {
            format!(" · ещё в очереди: {queue_waiting}")
        } else {
            String::new()
        };
        let hint = if ask {
            format!("Доступ заблокирован до принятия решения{queue_suffix}")
        } else {
            // Remaining lifetime counts only the time this card has been
            // visible; queued cards are not drawn and keep their full time.
            let left = item.remaining_secs as u64;
            let base = if can_manage {
                format!("Закроется через {left} с")
            } else {
                format!("Закроется через {left} с · разрешить может администратор (UAC)")
            };
            format!("{base}{queue_suffix}")
        };
        let _ = ui.add_sized(
            [ui.available_width(), 14.0],
            egui::Label::new(
                RichText::new(hint)
                    .font(mono_font(9.5))
                    .color(col_faint()),
            )
            .truncate(),
        );
    });
    action
}

struct FileGuardApp {
    tx: Sender<Command>,
    rx: Receiver<Snapshot>,
    snap: Snapshot,
    page: Page,
    // notification window queue (ask-mode confirmations + plain denials)
    notif_ready: bool,
    seen_event_id: i64,
    notifs: Vec<NotifItem>,
    notif_uid: u64,
    /// One-shot paint request for a minimized/occluded root window while
    /// notification cards are pending; see `HiddenPaintGate`.
    hidden_paint: HiddenPaintGate,
    seen_pending: HashSet<i64>,
    muted_pending: HashSet<i64>,
    /// Start of the window slide-in animation while it is shown.
    notif_enter: Option<Instant>,
    notif_last_x: Option<f32>,
    notif_last_h: Option<f32>,
    exe_icons: HashMap<String, Option<egui::TextureHandle>>,
    notif_view: Arc<Mutex<NotifView>>,
    /// Elevated `--apply-notif-action` helper in flight, if any (started by
    /// «Разрешить» on a blocked card when this client lacks `can_manage`).
    notif_elevated: Option<ElevatedNotifAction>,
    /// Notifications that left the window without a user decision (auto-closed
    /// denials, cards dismissed with «Закрыть»). Newest first, capped.
    missed: Vec<NotifItem>,
    /// Whether the full missed-notification list modal is open.
    missed_open: bool,
    /// Missed item to scroll to when the modal opens from «Подробнее».
    missed_focus: Option<u64>,
    /// Asynchronous Allow/Blacklist commands started from the missed list:
    /// op number -> missed item uid. Success removes the item.
    missed_ops: HashMap<u64, u64>,
    /// Notification-area icon (system tray): restore the main window, open
    /// settings and show protection status plus the latest journal entries.
    tray: Option<tray::Tray>,
    /// Native handle of the main window, used for DWM rounded corners.
    hwnd: isize,
    /// Last maximized state applied to DWM (round corners vs. square).
    dwm_maximized: Option<bool>,
    /// When this GUI instance was started (shown as uptime in the tray menu).
    started: Instant,
    next_op: u64,
    op_success: HashMap<u64, String>,
    action_msg: Option<(bool, String, Instant)>,
    /// Rule editor / quick wizard state (separate non-elevated windows).
    editor: Option<RuleEditor>,
    delete_confirm: Option<Rule>,
    /// Which window this process hosts (main, settings or rule editor).
    window_mode: WindowMode,
    /// Rule id still to be resolved from the first connected snapshot in the
    /// separate rule-editor window (`--edit <ID>`).
    rule_edit_id: Option<u32>,
    /// Error shown in the rule-editor window when the rule was not found.
    rule_edit_error: Option<String>,
    /// Set once the rule-editor window must close (saved, cancelled, error
    /// closed); the next `ui` pass sends `ViewportCommand::Close`.
    close_window: bool,
    /// Active tab of the separate settings window.
    settings_tab: SettingsTab,
    // monitoring filters
    ev_proc: String,
    ev_user: String,
    ev_path: String,
    ev_decision: Option<u32>,
    ev_op: Option<u32>,
    ev_rule: Option<u32>,
    ev_only_conf: bool,
    last_event_filter: Option<EventFilter>,
    // statistics filters
    stats_range: StatsRange,
    stats_anchor_ms: i64,
    stats_rule: Option<u32>,
    stats_decision: Option<u32>,
    stats_op: Option<u32>,
    last_stats_filter: Option<StatsFilter>,
    // misc form state
    rules_search: String,
    audit_search: String,
    settings_retention: i64,
    settings_protection: bool,
    last_settings: Option<(bool, i64)>,
    /// Last Windows app-mode value observed: `true` while the dark palette is
    /// active. Polled from the registry so the window re-themes on the fly
    /// when Windows switches between light and dark mode.
    dark_theme: bool,
}

impl FileGuardApp {
    fn new(
        cc: &eframe::CreationContext<'_>,
        window_mode: WindowMode,
        rule_launch: Option<RuleEditorLaunch>,
    ) -> Self {
        let dark_theme = theme::prefers_dark();
        theme::set_dark(dark_theme);
        setup_fonts(&cc.egui_ctx);
        setup_style(&cc.egui_ctx);
        let (tx, rx) = ipc::spawn_worker(cc.egui_ctx.clone());
        let now = chrono::Local::now().timestamp_millis();
        let main_hwnd = {
            use raw_window_handle::{HasWindowHandle, RawWindowHandle};
            cc.window_handle()
                .ok()
                .and_then(|h| match h.as_raw() {
                    RawWindowHandle::Win32(w) => Some(w.hwnd.get() as isize),
                    _ => None,
                })
                .unwrap_or(0)
        };
        // Only the main window owns the tray icon and notification cards; the
        // elevated settings and rule-editor windows are plain native windows.
        let tray = if window_mode == WindowMode::Main {
            tray::Tray::start(cc.egui_ctx.clone())
        } else {
            None
        };
        // A `--new` rule opens the editor immediately (without any extra
        // picker screen); `--edit <ID>` waits for the first connected snapshot
        // to resolve the rule by id. The quick wizard stores its own state in
        // `editor` too and starts at the "Объект" step.
        let (editor, rule_edit_id) = if window_mode == WindowMode::RuleEditor {
            match rule_launch.unwrap_or(RuleEditorLaunch::New { path: None }) {
                RuleEditorLaunch::New { path } => {
                    let path_was_none = path.is_none();
                    let mut ed = new_rule_editor(EditorKind::New, path);
                    if path_was_none {
                        // Nothing to protect yet: start where the objects are added.
                        ed.tab = EditorTab::Objects;
                    }
                    (Some(ed), None)
                }
                RuleEditorLaunch::Edit(id) => (None, Some(id)),
            }
        } else if window_mode == WindowMode::RuleWizard {
            let path = match rule_launch {
                Some(RuleEditorLaunch::New { path }) => path,
                _ => None,
            };
            let mut ed = new_rule_editor(EditorKind::New, path);
            ed.wizard_step = WizardStep::Target;
            (Some(ed), None)
        } else {
            (None, None)
        };
        apply_dwm_corners(main_hwnd, false);
        Self {
            tx,
            rx,
            snap: Snapshot::default(),
            page: Page::Overview,
            notif_ready: false,
            seen_event_id: 0,
            notifs: Vec::new(),
            notif_uid: 0,
            hidden_paint: HiddenPaintGate::default(),
            seen_pending: HashSet::new(),
            muted_pending: HashSet::new(),
            notif_enter: None,
            notif_last_x: None,
            notif_last_h: None,
            exe_icons: HashMap::new(),
            notif_view: Arc::new(Mutex::new(NotifView::new())),
            notif_elevated: None,
            missed: Vec::new(),
            missed_open: false,
            missed_focus: None,
            missed_ops: HashMap::new(),
            tray,
            hwnd: main_hwnd,
            dwm_maximized: Some(false),
            started: Instant::now(),
            next_op: 1,
            op_success: HashMap::new(),
            action_msg: None,
            editor,
            delete_confirm: None,
            window_mode,
            rule_edit_id,
            rule_edit_error: None,
            close_window: false,
            settings_tab: SettingsTab::Protection,
            ev_proc: String::new(),
            ev_user: String::new(),
            ev_path: String::new(),
            ev_decision: None,
            ev_op: None,
            ev_rule: None,
            ev_only_conf: false,
            last_event_filter: None,
            stats_range: StatsRange::All,
            stats_anchor_ms: now,
            stats_rule: None,
            stats_decision: None,
            stats_op: None,
            last_stats_filter: None,
            rules_search: String::new(),
            audit_search: String::new(),
            settings_retention: 30,
            settings_protection: true,
            last_settings: None,
            dark_theme,
        }
    }

    /// Re-reads the Windows app-mode setting and re-applies the egui style
    /// when it changed. Cheap enough to call on every logic pass (a single
    /// registry read), and it makes the GUI follow Windows light/dark mode
    /// live, without a restart.
    fn sync_theme(&mut self, ctx: &egui::Context) {
        let dark = theme::prefers_dark();
        if dark != self.dark_theme {
            self.dark_theme = dark;
            theme::set_dark(dark);
            setup_style(ctx);
            ctx.request_repaint();
        }
    }

    // ---- IPC helpers -------------------------------------------------------

    /// The service authorized this client to change rules, settings and
    /// protection. Decided entirely by the service (`ServiceInfo::can_manage`),
    /// so a non-elevated administrator client can manage directly while an
    /// ordinary user gets a read-only UI.
    fn can_manage(&self) -> bool {
        self.snap.connected && self.snap.info.can_manage
    }

    /// Polls tray requests and publishes the current status, counters and
    /// journal lines to the notification-area icon (the tray deduplicates
    /// identical states, so it is safe to call every frame).
    fn handle_tray(&mut self, ctx: &egui::Context) {
        let action = self
            .tray
            .as_ref()
            .map(|t| t.take_action())
            .unwrap_or(tray::ACTION_NONE);
        match action {
            tray::ACTION_OPEN => {
                if let Some(t) = &self.tray {
                    t.show_main_window();
                }
                ctx.request_repaint();
            }
            tray::ACTION_SETTINGS => {
                // Settings open in a separate elevated window rather than as
                // another page of the main window.
                self.open_settings_window();
            }
            _ => {}
        }
        if let Some(t) = &self.tray {
            let info = tray_content(&self.snap, tray::format_uptime(self.started.elapsed()));
            t.set_info(info);
        }
    }

    /// Invisible resize handles along the window edges and corners. They are
    /// registered before any panel/widget, so an interactive element at the
    /// very edge (e.g. a caption button in the top-right corner) wins the
    /// click; everywhere else dragging an edge resizes the frameless window.
    fn resize_zones(&mut self, ui: &mut Ui) {
        let maximized = ui.ctx().input(|i| i.viewport().maximized.unwrap_or(false));
        if maximized {
            return;
        }
        let screen = ui.max_rect();
        let (l, r, t, b) = (screen.left(), screen.right(), screen.top(), screen.bottom());
        let ev = RESIZE_BORDER;
        let c = RESIZE_CORNER;
        let zones: [(Rect, ResizeDirection, CursorIcon, &str); 8] = [
            (
                Rect::from_min_max(egui::pos2(l + c, t), egui::pos2(r - c, t + ev)),
                ResizeDirection::North,
                CursorIcon::ResizeNorth,
                "n",
            ),
            (
                Rect::from_min_max(egui::pos2(l + c, b - ev), egui::pos2(r - c, b)),
                ResizeDirection::South,
                CursorIcon::ResizeSouth,
                "s",
            ),
            (
                Rect::from_min_max(egui::pos2(l, t + c), egui::pos2(l + ev, b - c)),
                ResizeDirection::West,
                CursorIcon::ResizeWest,
                "w",
            ),
            (
                Rect::from_min_max(egui::pos2(r - ev, t + c), egui::pos2(r, b - c)),
                ResizeDirection::East,
                CursorIcon::ResizeEast,
                "e",
            ),
            (
                Rect::from_min_max(egui::pos2(l, t), egui::pos2(l + c, t + c)),
                ResizeDirection::NorthWest,
                CursorIcon::ResizeNorthWest,
                "nw",
            ),
            (
                Rect::from_min_max(egui::pos2(r - c, t), egui::pos2(r, t + c)),
                ResizeDirection::NorthEast,
                CursorIcon::ResizeNorthEast,
                "ne",
            ),
            (
                Rect::from_min_max(egui::pos2(l, b - c), egui::pos2(l + c, b)),
                ResizeDirection::SouthWest,
                CursorIcon::ResizeSouthWest,
                "sw",
            ),
            (
                Rect::from_min_max(egui::pos2(r - c, b - c), egui::pos2(r, b)),
                ResizeDirection::SouthEast,
                CursorIcon::ResizeSouthEast,
                "se",
            ),
        ];
        let primary_pressed = ui.input(|i| i.pointer.primary_pressed());
        for (rect, dir, cursor, name) in zones {
            if !rect.is_positive() {
                continue;
            }
            let resp = ui.interact(
                rect,
                egui::Id::unique(("fg_resize_zone", name)),
                Sense::drag(),
            );
            if resp.hovered() || resp.is_pointer_button_down_on() {
                ui.ctx().set_cursor_icon(cursor);
            }
            if primary_pressed && resp.is_pointer_button_down_on() {
                ui.ctx()
                    .send_viewport_cmd(ViewportCommand::BeginResize(dir));
            }
        }
    }

    /// Custom client-side title bar: emblem + app name on the left, the
    /// draggable area in the middle and minimize / maximize / close buttons on
    /// the right. Double-clicking the bar toggles maximization.
    fn title_bar(&mut self, root: &mut Ui) {
        let maximized = root
            .ctx()
            .input(|i| i.viewport().maximized.unwrap_or(false));
        let mut min_clicked = false;
        let mut max_clicked = false;
        let mut close_clicked = false;
        let mut drag_started = false;
        let mut toggle_maximize = false;

        egui::Panel::top("fg_titlebar")
            .exact_size(TITLEBAR_H)
            .resizable(false)
            .show_separator_line(false)
            .frame(Frame::NONE.fill(col_titlebar_bg()))
            .show(root, |ui| {
                let full = ui.max_rect();
                let painter = ui.painter().clone();
                painter.rect_filled(full, CornerRadius::ZERO, col_titlebar_bg());
                painter.hline(
                    full.x_range(),
                    full.bottom() - 0.5,
                    Stroke::new(1.0, col_titlebar_line()),
                );

                // Left: emblem (26 px) + "FileGuard" + muted subtitle.
                let emblem = 26.0;
                let logo = Rect::from_min_size(
                    egui::pos2(full.left() + 12.0, full.center().y - emblem / 2.0),
                    egui::vec2(emblem, emblem),
                );
                draw_logo_at(&painter, logo);
                let name_galley =
                    painter.layout_no_wrap("FileGuard".to_owned(), display_font(14.0), col_ink());
                let name_pos = egui::pos2(logo.right() + 9.0, full.center().y);
                let name_w = name_galley.size().x;
                painter.galley(
                    egui::pos2(name_pos.x, name_pos.y - name_galley.size().y / 2.0),
                    name_galley,
                    col_ink(),
                );
                painter.text(
                    egui::pos2(name_pos.x + name_w + 10.0, full.center().y),
                    Align2::LEFT_CENTER,
                    "ЗАЩИТА ФАЙЛОВ",
                    mono_font(9.0),
                    col_faint(),
                );

                // Right: caption buttons flush with the window corner.
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    close_clicked = caption_button(ui, CaptionKind::Close, false);
                    max_clicked = caption_button(ui, CaptionKind::Maximize, maximized);
                    min_clicked = caption_button(ui, CaptionKind::Minimize, false);
                });

                // Draggable middle: everything left of the caption buttons,
                // inset by the resize strips so edge/corner resizing works.
                let drag_rect = Rect::from_min_max(
                    egui::pos2(full.left() + RESIZE_BORDER, full.top() + RESIZE_BORDER),
                    egui::pos2(full.right() - CAPTION_BTN_W * 3.0, full.bottom()),
                );
                if drag_rect.is_positive() {
                    let resp = ui.interact(
                        drag_rect,
                        egui::Id::unique("fg_titlebar_drag"),
                        Sense::click_and_drag(),
                    );
                    if resp.double_clicked() {
                        toggle_maximize = true;
                    }
                    if resp.drag_started_by(PointerButton::Primary) {
                        drag_started = true;
                    }
                }
            });

        let ctx = root.ctx().clone();
        if close_clicked {
            // Goes through the normal close-request path below, which hides
            // the window to the notification area while the tray is present.
            ctx.send_viewport_cmd(ViewportCommand::Close);
        }
        if min_clicked {
            ctx.send_viewport_cmd(ViewportCommand::Minimized(true));
        }
        if max_clicked || toggle_maximize {
            ctx.send_viewport_cmd(ViewportCommand::Maximized(!maximized));
        }
        if drag_started {
            ctx.send_viewport_cmd(ViewportCommand::StartDrag);
        }
    }

    fn send(&self, cmd: Command) {
        let _ = self.tx.send(cmd);
    }

    fn begin_op(&mut self, success_msg: &str) -> u64 {
        let op = self.next_op;
        self.next_op += 1;
        self.op_success.insert(op, success_msg.to_string());
        op
    }

    fn note(&mut self, ok: bool, text: impl Into<String>) {
        self.action_msg = Some((ok, text.into(), Instant::now()));
    }

    /// Opens the separate settings window as a plain process: no UAC prompt
    /// here. Elevation is requested only when the user saves a change in that
    /// window. The settings process is started with `--settings` and does not
    /// embed into the main window.
    fn open_settings_window(&mut self) {
        if let Err(e) = launch_settings_plain() {
            self.note(false, e);
        }
    }

    fn apply_snapshot(&mut self, s: Snapshot) {
        // keep the settings form in sync when the stored settings change
        let cur = (s.settings.protection_enabled, s.settings.retention_days);
        if self.last_settings != Some(cur) {
            self.settings_retention = s.settings.retention_days;
            self.settings_protection = s.settings.protection_enabled;
            self.last_settings = Some(cur);
        }

        if let Some(r) = s.op_result.clone() {
            let ok_msg = self.op_success.remove(&r.op).unwrap_or_else(|| {
                if r.ok {
                    "Операция выполнена".to_string()
                } else {
                    String::new()
                }
            });
            // An Allow/Blacklist action started from the missed list: remove
            // the item only after the service confirms success. On failure it
            // stays in the list (and the error banner explains why).
            if let Some(uid) = self.missed_ops.remove(&r.op) {
                if r.ok {
                    self.remove_missed(uid);
                }
            }
            let mut handled = false;
            let mut close_editor = false;
            if let Some(ed) = self.editor.as_mut() {
                if ed.pending_op == Some(r.op) {
                    ed.pending_op = None;
                    if r.ok {
                        if matches!(
                            self.window_mode,
                            WindowMode::RuleEditor | WindowMode::RuleWizard
                        ) {
                            // Saved from the separate rule-editor/wizard window:
                            // keep the editor until `ui` closes the OS window so
                            // no blank window lingers between the two passes.
                            self.close_window = true;
                        } else {
                            close_editor = true;
                        }
                    } else {
                        ed.error = Some(r.message.clone());
                    }
                    handled = true;
                }
            }
            if close_editor {
                self.editor = None;
            }
            if r.ok {
                self.action_msg = Some((true, ok_msg, Instant::now()));
            } else if !handled {
                self.action_msg = Some((false, format!("Ошибка: {}", r.message), Instant::now()));
            }
        }

        // Notification feed: ask-mode confirmations (persistent until decided
        // or hidden with the close button) and plain denials (auto-expire).
        // The first snapshot seeds the journal cursor so old history never
        // pops up, but unresolved confirmations already in the journal are
        // shown right away.
        let pending = s.overview.pending.clone();
        let recent = s.overview.recent.clone();
        let rules = s.rules.clone();
        if !self.notif_ready {
            if s.connected {
                self.notif_ready = true;
                self.seen_event_id = recent.iter().map(|e| e.id).max().unwrap_or(0);
                for ev in &pending {
                    if !self.muted_pending.contains(&ev.id) {
                        self.enqueue_event(ev, &rules, true);
                    }
                }
            }
        } else {
            for ev in &pending {
                if !self.seen_pending.contains(&ev.id) && !self.muted_pending.contains(&ev.id) {
                    self.enqueue_event(ev, &rules, true);
                }
            }
            let mut fresh: Vec<EventRecord> = recent
                .iter()
                .filter(|e| {
                    e.id > self.seen_event_id
                        && e.decision == FG_DECISION_DENY
                        && e.flags & FG_EVENT_FLAG_NEEDS_CONFIRMATION == 0
                })
                .cloned()
                .collect();
            fresh.sort_by_key(|e| e.id);
            let mut new_blocked_card = false;
            for ev in &fresh {
                if self.enqueue_event(ev, &rules, false) {
                    new_blocked_card = true;
                }
            }
            if new_blocked_card {
                // Red "Доступ запрещён" card appeared: play the warning
                // sound once per batch (rate-limited inside sound.rs).
                sound::play_block_alert();
            }
            if let Some(maxid) = recent.iter().map(|e| e.id).max() {
                if maxid > self.seen_event_id {
                    self.seen_event_id = maxid;
                }
            }
        }

        // Drop ask-mode notifications that were resolved elsewhere (or hidden
        // with the close button). Notification cards that are currently
        // sliding out keep their snapshot untouched until the animation ends.
        let pending_ids: HashSet<i64> = pending.iter().map(|e| e.id).collect();
        let mut idx = 0;
        while idx < self.notifs.len() {
            if self.notifs[idx].kind == NotifKind::Ask && self.notifs[idx].leaving.is_none() {
                let n = &mut self.notifs[idx];
                n.event_ids
                    .retain(|id| pending_ids.contains(id) && !self.muted_pending.contains(id));
                for e in n.entries.iter_mut() {
                    e.event_ids
                        .retain(|id| pending_ids.contains(id) && !self.muted_pending.contains(id));
                }
                n.entries.retain(|e| !e.event_ids.is_empty());
                if n.event_ids.is_empty() || n.entries.is_empty() {
                    self.notifs.remove(idx);
                    continue;
                }
            }
            idx += 1;
        }

        // Missed notifications follow the same truth as the notification
        // stack: a rule can be renamed/removed, and an "ask user" prompt that
        // is no longer pending cannot be answered any more. Denied items stay
        // until the user dismisses them or a rule change removes them.
        if s.connected {
            for m in &mut self.missed {
                match rules.iter().find(|r| r.id == m.rule_id) {
                    Some(r) => {
                        m.rule_name = r.name.clone();
                        m.rule_mode = Some(r.mode);
                    }
                    None => m.rule_mode = None,
                }
            }
        }
        prune_missed_ask(&mut self.missed, &pending_ids);

        self.snap = s;
        self.resolve_rule_edit();
    }

    /// In the separate rule-editor window started with `--edit <ID>`, resolves
    /// the rule from the first connected snapshot. Runs at most once.
    fn resolve_rule_edit(&mut self) {
        if self.window_mode != WindowMode::RuleEditor {
            return;
        }
        let Some(id) = self.rule_edit_id else {
            return;
        };
        if self.editor.is_some() || self.rule_edit_error.is_some() || !self.snap.connected {
            return;
        }
        self.rule_edit_id = None;
        if let Some(rule) = self.snap.rules.iter().find(|r| r.id == id).cloned() {
            self.editor = Some(rule_editor_for_existing(rule));
        } else {
            self.rule_edit_error = Some(format!(
                "Правило №{id} не найдено (возможно, оно уже удалено)"
            ));
        }
    }

    /// Adds an event to the notification queue. Repeated events with the same
    /// rule, process and reason are merged in place into the existing card:
    /// requests for an already listed object only bump its counter and keep
    /// the user's checkbox choice, new objects are appended to the card's
    /// list. The card keeps its `uid`, so the window never re-animates or
    /// flickers while events arrive.
    ///
    /// Returns `true` when a brand-new card was created (used to trigger the
    /// blocked-access warning sound once per new red card).
    fn enqueue_event(&mut self, ev: &EventRecord, rules: &[Rule], ask: bool) -> bool {
        if ask {
            self.seen_pending.insert(ev.id);
        }
        let key = (ev.rule_id, ev.process.to_ascii_lowercase(), ev.reason, ask);
        for n in self.notifs.iter_mut() {
            if n.leaving.is_some() {
                continue;
            }
            let same = (
                n.rule_id,
                n.process.to_ascii_lowercase(),
                n.reason,
                n.kind == NotifKind::Ask,
            ) == key;
            if same {
                if !n.event_ids.contains(&ev.id) && n.event_ids.len() < NOTIF_MAX_ENTRIES * 4 {
                    n.event_ids.push(ev.id);
                }
                n.pid = ev.pid;
                n.user = ev.user_name.clone();
                n.user_sid = ev.user_sid.clone();
                n.timestamp_ms = ev.timestamp_ms;
                n.count = n.count.saturating_add(1);
                // A merged event restarts the card's lifetime; the countdown
                // starts again only while the card is visible.
                n.visible_for = Duration::ZERO;
                n.visible_since = None;
                n.remaining_secs = NOTIF_AUTO_CLOSE_SECS as u32;
                if let Some(r) = rules.iter().find(|r| r.id == ev.rule_id) {
                    n.rule_name = r.name.clone();
                    n.rule_mode = Some(r.mode);
                }
                if let Some(e) = n
                    .entries
                    .iter_mut()
                    .find(|e| e.path.eq_ignore_ascii_case(&ev.path))
                {
                    if !e.event_ids.contains(&ev.id) && e.event_ids.len() < 64 {
                        e.event_ids.push(ev.id);
                    }
                    e.latest_event_id = ev.id;
                    e.operation = ev.operation;
                    e.access_mask = ev.access_mask;
                    e.pid = ev.pid;
                    e.timestamp_ms = ev.timestamp_ms;
                    e.count = e.count.saturating_add(1);
                    // Keep e.checked: the user's choice for this object.
                } else if n.entries.len() < NOTIF_MAX_ENTRIES {
                    n.entries.push(NotifEntry {
                        path: ev.path.clone(),
                        operation: ev.operation,
                        access_mask: ev.access_mask,
                        pid: ev.pid,
                        timestamp_ms: ev.timestamp_ms,
                        event_ids: vec![ev.id],
                        latest_event_id: ev.id,
                        count: 1,
                        checked: true,
                    });
                }
                return false;
            }
        }
        // Bound the queue: drop the oldest plain denial when full.
        if self.notifs.len() >= NOTIF_MAX_QUEUE {
            if let Some(pos) = self
                .notifs
                .iter()
                .position(|n| n.kind == NotifKind::Denied && n.leaving.is_none())
            {
                if pos > 0 {
                    let dropped = self.notifs.remove(pos);
                    record_missed(&mut self.missed, dropped, &mut self.notif_uid);
                } else {
                    return false;
                }
            } else {
                return false;
            }
        }
        self.notif_uid += 1;
        let rule = rules.iter().find(|r| r.id == ev.rule_id);
        self.notifs.push(NotifItem {
            uid: self.notif_uid,
            kind: if ask {
                NotifKind::Ask
            } else {
                NotifKind::Denied
            },
            rule_id: ev.rule_id,
            process: ev.process.clone(),
            pid: ev.pid,
            user: ev.user_name.clone(),
            user_sid: ev.user_sid.clone(),
            reason: ev.reason,
            timestamp_ms: ev.timestamp_ms,
            rule_name: rule.map(|r| r.name.clone()).unwrap_or_default(),
            rule_mode: rule.map(|r| r.mode),
            event_ids: vec![ev.id],
            entries: vec![NotifEntry {
                path: ev.path.clone(),
                operation: ev.operation,
                access_mask: ev.access_mask,
                pid: ev.pid,
                timestamp_ms: ev.timestamp_ms,
                event_ids: vec![ev.id],
                latest_event_id: ev.id,
                count: 1,
                checked: true,
            }],
            count: 1,
            visible_for: Duration::ZERO,
            visible_since: None,
            remaining_secs: NOTIF_AUTO_CLOSE_SECS as u32,
            leaving: None,
            resolved: false,
        });
        true
    }

    /// Applies an action chosen in the main window's pending list.
    fn handle_event_action(&mut self, ev: &EventRecord, action: NotifAction, rules: &[Rule]) {
        let mode = rules.iter().find(|r| r.id == ev.rule_id).map(|r| r.mode);
        let (allow_ok, deny_ok, _, _) = notif_button_flags(
            self.can_manage(),
            self.snap.connected,
            &ev.process,
            mode,
            true,
        );
        match action {
            NotifAction::Allow if allow_ok => {
                // A prompt is answered per object: the requested object is
                // allowed and the confirmation is acknowledged. This works
                // for an unprivileged user on "ask user" rules; the service
                // checks that the path really was requested by this prompt.
                // Any other pending row changes a rule and needs the elevated
                // helper (with UAC) when this client lacks management rights.
                let ack_ids = vec![ev.id];
                let success = "Доступ к выбранному объекту разрешён";
                if notif_allow_needs_admin(
                    self.can_manage(),
                    self.snap.connected,
                    &ev.process,
                    mode,
                    true,
                ) {
                    let req = NotifActionRequest::AllowPaths {
                        rule_id: ev.rule_id,
                        process: ev.process.clone(),
                        paths: vec![ev.path.clone()],
                        ack_ids,
                    };
                    let _ = self.start_elevated_notif_action(req, None, success);
                } else {
                    let op = self.begin_op(success);
                    self.send(Command::AllowPaths {
                        op,
                        rule_id: ev.rule_id,
                        process: ev.process.clone(),
                        paths: vec![ev.path.clone()],
                        ack_ids,
                    });
                }
            }
            NotifAction::Blacklist if deny_ok => {
                let op = self.begin_op("Приложение добавлено в чёрный список");
                self.send(Command::BlacklistProcess {
                    op,
                    rule_id: ev.rule_id,
                    process: ev.process.clone(),
                });
            }
            NotifAction::KeepBlocked => {
                let op = self.begin_op("Блокировка оставлена");
                self.send(Command::AckConfirmation { op, id: ev.id });
            }
            _ => {}
        }
    }

    /// Starts the elevated `--apply-notif-action` helper for `req`. Returns
    /// `true` when the helper was launched. If another elevated action is
    /// still in flight or UAC was cancelled/unavailable, a message is put on
    /// the action banner and the card stays on screen for a retry.
    fn start_elevated_notif_action(
        &mut self,
        req: NotifActionRequest,
        card_uid: Option<u64>,
        success_msg: &str,
    ) -> bool {
        if self.notif_elevated.is_some() {
            self.note(
                false,
                "Дождитесь завершения предыдущего действия администратора",
            );
            return false;
        }
        match launch_notif_action_elevated(&req, card_uid, success_msg) {
            Ok(pending) => {
                self.notif_elevated = Some(pending);
                true
            }
            Err(e) => {
                self.note(false, e);
                false
            }
        }
    }

    /// Polls the result file of the elevated `--apply-notif-action` helper
    /// (non-blocking). `ok` marks the originating notification card as
    /// leaving (or removes the originating missed-list item) and shows the
    /// success banner (acknowledged confirmation ids are resolved by the
    /// helper itself); `err:<message>` and a three-minute timeout keep the
    /// card/item on screen and show the error in the banner.
    fn poll_elevated_notif_action(&mut self, ctx: &egui::Context) {
        let Some(pending) = self.notif_elevated.as_ref() else {
            return;
        };
        let result = match std::fs::read_to_string(&pending.result_path) {
            Ok(text) if !text.trim().is_empty() => Some(parse_helper_result(&text)),
            _ if pending.started.elapsed() > Duration::from_secs(180) => Some(Err(
                "действие не выполнено: подтверждение UAC было отменено или служба не ответила"
                    .to_string(),
            )),
            _ => None,
        };
        let Some(result) = result else {
            return;
        };
        let Some(pending) = self.notif_elevated.take() else {
            return;
        };
        let _ = std::fs::remove_file(&pending.request_path);
        let _ = std::fs::remove_file(&pending.result_path);
        match result {
            Ok(()) => {
                let now = Instant::now();
                if let Some(uid) = pending.card_uid {
                    if let Some(n) = self
                        .notifs
                        .iter_mut()
                        .find(|n| n.uid == uid && n.leaving.is_none())
                    {
                        n.leaving = Some(now);
                        n.resolved = true;
                    }
                    // The action may have been started from the missed list
                    // instead of a live card; either way success removes it.
                    self.remove_missed(uid);
                }
                self.note(true, pending.success_msg);
            }
            Err(msg) => self.note(false, format!("Ошибка: {msg}")),
        }
        ctx.request_repaint();
    }

    /// Applies an action chosen in a notification card or in the missed list.
    /// The service IPC (including the elevated helper for plain denials) is
    /// shared by both sources; the returned [`NotifOutcome`] tells the caller
    /// whether the card should leave, whether the missed item must wait for an
    /// op result, or whether nothing happened.
    fn apply_notif_action(&mut self, item: &NotifItem, action: NotifAction) -> NotifOutcome {
        let ask = item.kind == NotifKind::Ask;
        let (allow_ok, deny_ok, _, _) = notif_button_flags(
            self.can_manage(),
            self.snap.connected,
            &item.process,
            item.rule_mode,
            ask,
        );
        match action {
            NotifAction::AllowPaths if allow_ok => {
                let paths = item.checked_paths();
                if paths.is_empty() {
                    return NotifOutcome::Ignored;
                }
                let ack_ids = if item.kind == NotifKind::Ask {
                    item.event_ids.clone()
                } else {
                    Vec::new()
                };
                let unchecked = item.entries.len().saturating_sub(paths.len());
                let msg = if unchecked > 0 {
                    "Отмеченные объекты разрешены, остальные остаются заблокированы"
                } else if ack_ids.is_empty() {
                    "Доступ к выбранным объектам разрешён"
                } else {
                    "Доступ к отмеченным объектам разрешён"
                };
                if notif_allow_needs_admin(
                    self.can_manage(),
                    self.snap.connected,
                    &item.process,
                    item.rule_mode,
                    ask,
                ) {
                    // Plain denials carry no ack ids (the service rejects an
                    // ack for non-ask prompts); the elevated helper applies
                    // the rule change and UAC grants the missing rights.
                    let req = NotifActionRequest::AllowPaths {
                        rule_id: item.rule_id,
                        process: item.process.clone(),
                        paths,
                        ack_ids,
                    };
                    return if self.start_elevated_notif_action(req, Some(item.uid), msg) {
                        NotifOutcome::PendingElevation
                    } else {
                        NotifOutcome::Ignored
                    };
                }
                let op = self.begin_op(msg);
                self.send(Command::AllowPaths {
                    op,
                    rule_id: item.rule_id,
                    process: item.process.clone(),
                    paths,
                    ack_ids,
                });
                NotifOutcome::PendingOp(op)
            }
            NotifAction::Blacklist if deny_ok => {
                let op = self.begin_op("Приложение добавлено в чёрный список");
                self.send(Command::BlacklistProcess {
                    op,
                    rule_id: item.rule_id,
                    process: item.process.clone(),
                });
                NotifOutcome::PendingOp(op)
            }
            NotifAction::KeepBlocked => {
                if item.kind == NotifKind::Ask {
                    for id in &item.event_ids {
                        self.muted_pending.remove(id);
                        let op = self.begin_op("Блокировка оставлена");
                        self.send(Command::AckConfirmation { op, id: *id });
                    }
                }
                NotifOutcome::Resolved
            }
            NotifAction::Close => {
                if item.kind == NotifKind::Ask {
                    for id in &item.event_ids {
                        self.muted_pending.insert(*id);
                    }
                }
                NotifOutcome::Dismissed
            }
            _ => NotifOutcome::Ignored,
        }
    }

    /// Removes one item from the missed list (and forgets any pending op
    /// mapping for it). Used on success, on "Keep blocked" and after an
    /// elevated helper confirms its action.
    fn remove_missed(&mut self, uid: u64) {
        drop_missed(&mut self.missed, uid);
        self.missed_ops.retain(|_, u| *u != uid);
    }

    /// Applies an action chosen in the missed-notification list. The same
    /// [`apply_notif_action`](Self::apply_notif_action) path builds the IPC
    /// request and starts the elevated helper; here a normal Allow/Blacklist
    /// op is remembered so the item is removed only on success, while local
    /// dismissals remove it immediately.
    fn apply_missed_action(&mut self, uid: u64, action: NotifAction) {
        let Some(item) = self.missed.iter().find(|m| m.uid == uid).cloned() else {
            return;
        };
        match self.apply_notif_action(&item, action) {
            NotifOutcome::Resolved => self.remove_missed(uid),
            NotifOutcome::PendingOp(op) => {
                self.missed_ops.insert(op, uid);
            }
            NotifOutcome::PendingElevation
            | NotifOutcome::Dismissed
            | NotifOutcome::Ignored => {}
        }
    }

    fn build_event_filter(&self) -> EventFilter {
        let proc = self.ev_proc.trim();
        let user = self.ev_user.trim();
        let path = self.ev_path.trim();
        EventFilter {
            from_ms: None,
            to_ms: None,
            process: if proc.is_empty() {
                None
            } else {
                Some(proc.to_string())
            },
            path: if path.is_empty() {
                None
            } else {
                Some(path.to_string())
            },
            user: if user.is_empty() {
                None
            } else {
                Some(user.to_string())
            },
            operation: self.ev_op,
            decision: self.ev_decision,
            rule_id: self.ev_rule,
            only_confirmations: self.ev_only_conf,
            unacknowledged: false,
            limit: 300,
            offset: 0,
        }
    }

    fn build_stats_filter(&self) -> StatsFilter {
        StatsFilter {
            from_ms: self.stats_range.from_ms(self.stats_anchor_ms),
            to_ms: None,
            rule_id: self.stats_rule,
            operation: self.stats_op,
            decision: self.stats_decision,
        }
    }

    // ---- editor helpers ----------------------------------------------------

    /// Opens a new rule in the separate elevated rule-editor window (UAC).
    /// `initial` optionally prefills one protected path and its kind.
    /// Opens a new rule in the separate rule-editor window WITHOUT elevation.
    /// The rule is prepared locally; UAC is requested only on «Создать правило».
    fn open_editor_new(&mut self, initial: Option<(String, String)>) {
        let launch = RuleEditorLaunch::New { path: initial };
        if let Err(e) = launch_rule_editor_plain(&launch) {
            self.note(false, e);
        }
    }

    /// Opens an existing rule in the separate rule-editor window WITHOUT
    /// elevation. Returns `true` when the process was started.
    fn open_editor_for_rule(&mut self, id: u32) -> bool {
        match launch_rule_editor_plain(&RuleEditorLaunch::Edit(id)) {
            Ok(()) => true,
            Err(e) => {
                self.note(false, e);
                false
            }
        }
    }

    /// Opens the quick step-by-step rule wizard WITHOUT elevation.
    fn open_rule_wizard(&mut self) {
        if let Err(e) = launch_rule_wizard_plain() {
            self.note(false, e);
        }
    }

    // =======================================================================
    // Top bar / navigation / central area
    // =======================================================================

    fn top_bar(&mut self, root: &mut Ui) {
        let updated = self.snap.updated.clone();
        let shield = shield_texture(&mut self.exe_icons, root.ctx());
        // Slim paper strip under the title bar: the window-level actions and
        // the refresh stamp, right-aligned. Connected/driver state is not
        // repeated here as status chips anymore; it lives on the Overview page
        // and in the notice banners of the central area.
        let panel = egui::Panel::top("fg_top")
            .resizable(false)
            .show_separator_line(false)
            .frame(
                Frame::NONE
                    .fill(col_panel())
                    .inner_margin(Margin { left: 20, right: 20, top: 7, bottom: 7 }),
            )
            .show(root, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing = egui::vec2(8.0, 0.0);
                    ui.set_min_height(26.0);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        if ui
                            .add(accent_button("+ Добавить защиту"))
                            .on_hover_text(
                                "Открыть окно нового правила защиты — без повышения прав; UAC потребуется только при сохранении",
                            )
                            .clicked()
                        {
                            self.open_editor_new(None);
                        }
                        if ui
                            .add(secondary_button("Быстрое правило"))
                            .on_hover_text(
                                "Пошаговый мастер: объект → уровень доступа → приложения → итог. Открывается без повышения прав; UAC — только при создании правила",
                            )
                            .clicked()
                        {
                            self.open_rule_wizard();
                        }
                        if ui
                            .add(shielded_button("Настройки", shield.as_ref(), false))
                            .on_hover_text(
                                "Открыть окно настроек; повышение прав потребуется только при сохранении изменений",
                            )
                            .clicked()
                        {
                            self.open_settings_window();
                        }
                        if let Some(t) = &updated {
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new(format!("Обновлено {t}"))
                                    .font(mono_font(9.5))
                                    .color(col_faint()),
                            );
                        }
                    });
                });
            });
        root.painter().hline(
            panel.response.rect.x_range(),
            panel.response.rect.bottom() - 0.5,
            Stroke::new(1.0, col_border()),
        );
    }

    fn side_bar(&mut self, root: &mut Ui) {
        let snap = self.snap.clone();
        let pending_n = snap.overview.pending.len();
        let panel = egui::Panel::left("fg_nav")
            .resizable(false)
            .exact_size(NAV_RAIL_W)
            .frame(
                Frame::NONE
                    .fill(col_deep())
                    .inner_margin(Margin { left: 8, right: 8, top: 10, bottom: 0 }),
            )
            .show(root, |ui| {
                let full = ui.max_rect();
                // Reserve a fixed strip for the footer so the navigation list
                // never overlaps it on short windows; the list scrolls if needed.
                let nav_h = (ui.available_height() - 86.0).max(120.0);
                egui::ScrollArea::vertical()
                    .id_salt("fg_nav_scroll")
                    .max_height(nav_h)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 1.0;
                        for page in Page::ALL {
                            let selected = self.page == page;
                            let id = egui::Id::unique(("fg_nav_item", page.title()));
                            let (rect, resp) = ui.allocate_exact_size(
                                egui::vec2(ui.available_width(), NAV_ITEM_H),
                                Sense::click(),
                            );
                            let resp = resp.on_hover_cursor(CursorIcon::PointingHand);
                            let hover_t = ui.ctx().animate_bool_with_time(
                                id.with("hover"),
                                resp.hovered() && !selected,
                                0.14,
                            );
                            let sel_t = ui.ctx().animate_bool_with_time(
                                id.with("selected"),
                                selected,
                                0.18,
                            );
                            let painter = ui.painter();
                            if hover_t > 0.001 {
                                painter.rect_filled(
                                    rect,
                                    CornerRadius::same(4),
                                    fade_color(col_card(), hover_t * 0.6),
                                );
                            }
                            if sel_t > 0.001 {
                                // Active entry: a raised paper slip with a gold
                                // index bar on the left edge.
                                painter.rect_filled(
                                    rect,
                                    CornerRadius::same(4),
                                    fade_color(col_card(), sel_t),
                                );
                                painter.rect_stroke(
                                    rect,
                                    CornerRadius::same(4),
                                    Stroke::new(1.0, fade_color(col_border_strong(), sel_t)),
                                    StrokeKind::Inside,
                                );
                                let bar = Rect::from_min_max(
                                    egui::pos2(rect.left(), rect.top() + 8.0),
                                    egui::pos2(rect.left() + 3.0, rect.bottom() - 8.0),
                                );
                                painter.rect_filled(
                                    bar,
                                    CornerRadius { nw: 0, sw: 0, ne: 2, se: 2 },
                                    fade_color(col_gold(), sel_t),
                                );
                            }
                            let no_col = if selected { col_gold_deep() } else { col_faint() };
                            let title_col = if selected { col_ink() } else { col_text() };
                            // Per-page vector icon: gold when the page is
                            // active, muted grey at rest, darkening on hover.
                            let icon_col = if selected {
                                col_gold_deep()
                            } else {
                                mix_color(col_muted(), col_ink(), hover_t)
                            };
                            let icon_rect = Rect::from_min_size(
                                egui::pos2(
                                    rect.left() + NAV_ICON_X,
                                    rect.center().y - NAV_ICON_SIZE / 2.0,
                                ),
                                egui::vec2(NAV_ICON_SIZE, NAV_ICON_SIZE),
                            );
                            page_icon(painter, icon_rect, page, icon_col);
                            painter.text(
                                egui::pos2(rect.left() + NAV_NUM_X, rect.top() + 9.0),
                                Align2::LEFT_TOP,
                                page_number_for_title(page.title()),
                                mono_font(10.0),
                                no_col,
                            );
                            let text_x = rect.left() + NAV_TEXT_X;
                            // Keep an 8 px breathing gap before the rail edge
                            // (and before the list scroll bar when it shows).
                            let text_w = (rect.right() - 8.0 - text_x).max(8.0);
                            paint_nav_line(
                                painter,
                                egui::pos2(text_x, rect.top() + 7.0),
                                text_w,
                                page.title(),
                                FontId::proportional(13.0),
                                title_col,
                            );
                            paint_nav_line(
                                painter,
                                egui::pos2(text_x, rect.top() + 25.0),
                                text_w,
                                page.hint(),
                                FontId::proportional(10.5),
                                col_faint(),
                            );
                            // Gold LED on "Мониторинг" while access requests
                            // are waiting for a decision.
                            if page == Page::Monitoring && pending_n > 0 {
                                painter.circle_filled(
                                    egui::pos2(rect.right() - 12.0, rect.top() + 13.0),
                                    3.0,
                                    col_gold(),
                                );
                            }
                            if resp.clicked() {
                                self.page = page;
                            }
                            ui.add_space(1.0);
                        }
                    });

                let ver = if snap.info.version.is_empty() {
                    env!("CARGO_PKG_VERSION").to_string()
                } else {
                    snap.info.version.clone()
                };
                ui.with_layout(Layout::bottom_up(Align::LEFT), |ui| {
                    ui.add_space(12.0);
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        status_dot(ui, col_patina_bright());
                        ui.label(
                            RichText::new("Хранилище защищено")
                                .size(11.0)
                                .color(col_muted()),
                        );
                        ui.label(
                            RichText::new("(SYSTEM, Администраторы)")
                                .font(mono_font(9.5))
                                .color(col_faint()),
                        );
                    });
                    ui.add_space(3.0);
                    ui.label(
                        RichText::new(format!("FileGuard {ver}"))
                            .font(mono_font(10.5))
                            .color(col_muted()),
                    );
                    ui.add_space(10.0);
                    ui.painter().hline(
                        full.left()..=full.right(),
                        ui.cursor().top().round() - 0.5,
                        Stroke::new(1.0, col_border()),
                    );
                });
            });
        // Right hairline separating the ledger index from the page.
        root.painter().vline(
            panel.response.rect.right() - 0.5,
            panel.response.rect.y_range(),
            Stroke::new(1.0, col_border()),
        );
    }

    fn central(&mut self, root: &mut Ui) {
        let snap = self.snap.clone();
        egui::CentralPanel::default()
            .frame(
                Frame::NONE
                    .fill(col_bg())
                    .inner_margin(Margin { left: 24, right: 24, top: 14, bottom: 14 }),
            )
            .show(root, |ui| {
                if snap.connected && !snap.info.can_manage {
                    self.banner(
                        ui,
                        "Клиент FileGuard работает в режиме просмотра: изменение правил, настроек и защита доступны только администратору. Доступны просмотр журнала и ответы на запросы «Спрашивать пользователя».",
                        col_amber_pale(),
                        col_amber(),
                    );
                }
                if !snap.connected {
                    self.banner(
                        ui,
                        &format!(
                            "Нет связи со службой FileGuard. Проверьте, что служба запущена и драйвер FileGuardFilter загружен. {}",
                            snap.error.clone().unwrap_or_default()
                        ),
                        col_vermilion_pale(),
                        col_vermilion(),
                    );
                } else if let Some(err) = snap.error.as_ref().filter(|e| !e.is_empty()) {
                    self.banner(ui, &format!("Часть данных не обновлена: {err}"), col_amber_pale(), col_amber());
                }
                if let Some((ok, text, at)) = self.action_msg.clone() {
                    if at.elapsed() < Duration::from_secs(6) {
                        self.banner(
                            ui,
                            &text,
                            if ok { col_patina_pale() } else { col_vermilion_pale() },
                            if ok { col_patina() } else { col_vermilion() },
                        );
                    } else {
                        self.action_msg = None;
                    }
                }
                ScrollArea::vertical()
                    .id_salt(("fg_page_scroll", self.page.title()))
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        match self.page {
                            Page::Overview => self.page_overview(ui),
                            Page::Files => self.page_files(ui),
                            Page::Rules => self.page_rules(ui),
                            Page::Monitoring => self.page_monitoring(ui),
                            Page::Stats => self.page_stats(ui),
                            Page::Audit => self.page_audit(ui),
                        }
                        ui.add_space(18.0);
                    });
            });
    }

    fn settings_root(&mut self, root: &mut Ui) {
        egui::CentralPanel::default()
            .frame(
                Frame::NONE
                    .fill(col_bg())
                    .inner_margin(Margin { left: 24, right: 24, top: 14, bottom: 14 }),
            )
            .show(root, |ui| {
                if let Some((ok, text, at)) = self.action_msg.clone() {
                    if at.elapsed() < Duration::from_secs(8) {
                        self.banner(
                            ui,
                            &text,
                            if ok { col_patina_pale() } else { col_vermilion_pale() },
                            if ok { col_patina() } else { col_vermilion() },
                        );
                    } else {
                        self.action_msg = None;
                    }
                }
                ScrollArea::vertical()
                    .id_salt("fg_settings_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        self.page_settings(ui);
                        ui.add_space(18.0);
                    });
            });
    }

    /// Paper notice strip: tinted fill (`bg`), hairline in the accent colour
    /// (`fg`), a 6 px signal dot and ink text. Used for service errors,
    /// read-only mode and confirmations.
    fn banner(&mut self, ui: &mut Ui, text: &str, bg: Color32, fg: Color32) {
        Frame::NONE
            .fill(bg)
            .stroke(Stroke::new(1.0, fade_color(fg, 0.45)))
            .corner_radius(CornerRadius::same(3))
            .inner_margin(Margin::symmetric(10, 7))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 9.0;
                    let (dot_rect, _) =
                        ui.allocate_exact_size(egui::vec2(6.0, 16.0), Sense::hover());
                    ui.painter().circle_filled(dot_rect.center(), 3.0, fg);
                    ui.add(
                        egui::Label::new(RichText::new(text).size(12.0).color(col_ink())).wrap(),
                    );
                });
            });
        ui.add_space(8.0);
    }

    // =======================================================================
    // Page: Обзор
    // =======================================================================

    fn page_overview(&mut self, ui: &mut Ui) {
        let snap = self.snap.clone();
        let ov = &snap.overview;
        page_header(
            ui,
            "Обзор",
            "Состояние защиты, драйвера и последние события журнала",
        );

        if !ov.pending.is_empty() {
            self.pending_card(ui);
            ui.add_space(10.0);
        }
        if self.missed_card(ui) {
            ui.add_space(10.0);
        }

        ui.columns(4, |cols| {
            stat_card(
                &mut cols[0],
                "Правил защиты",
                &format!("{} / {}", ov.enabled_rules, ov.total_rules),
                "включено / всего",
                col_gold(),
            );
            stat_card(
                &mut cols[1],
                "Защищённых объектов",
                &ov.protected_paths.to_string(),
                "файлов, папок и дисков",
                col_patina(),
            );
            stat_card(
                &mut cols[2],
                "Заблокировано",
                &fmt_num(ov.events_blocked),
                "событий в журнале",
                col_vermilion(),
            );
            stat_card(
                &mut cols[3],
                "Разрешено",
                &fmt_num(ov.events_allowed),
                "событий в журнале",
                col_patina(),
            );
        });
        ui.add_space(12.0);

        // ---- driver spec sheet: two columns of key/value rows under a rule
        section_header(ui, "Драйвер FileGuardFilter");
        ui.columns(2, |cols| {
            egui::Grid::new("ov_driver_grid_l")
                .num_columns(2)
                .spacing([18.0, 6.0])
                .show(&mut cols[0], |ui| {
                    kv_row(ui, "ABI протокола", &ov.driver.abi_version.to_string());
                    kv_row(ui, "Правил в драйвере", &ov.driver.rule_count.to_string());
                    kv_row(ui, "Записей процессов", &ov.driver.proc_count.to_string());
                    kv_row(
                        ui,
                        "Событий в кольцевом буфере",
                        &ov.driver.events_pending.to_string(),
                    );
                });
            egui::Grid::new("ov_driver_grid_r")
                .num_columns(2)
                .spacing([18.0, 6.0])
                .show(&mut cols[1], |ui| {
                    kv_row(
                        ui,
                        "Потеряно событий (переполнение)",
                        &ov.driver.dropped_events.to_string(),
                    );
                    kv_row(
                        ui,
                        "Счётчик драйвера: заблокировано",
                        &fmt_num(ov.driver.total_blocked as i64),
                    );
                    kv_row(
                        ui,
                        "Счётчик драйвера: разрешено",
                        &fmt_num(ov.driver.total_allowed as i64),
                    );
                });
        });

        // ---- recent events ledger
        ui.add_space(8.0);
        section_header(ui, "Последние события");
        if ui
            .add(
                egui::Label::new(
                    RichText::new("Весь журнал →")
                        .size(11.5)
                        .color(col_patina_deep()),
                )
                .sense(Sense::click()),
            )
            .on_hover_cursor(CursorIcon::PointingHand)
            .clicked()
        {
            self.page = Page::Monitoring;
        }
        ui.add_space(2.0);
        draw_events_table(ui, &ov.recent);
    }

    // =======================================================================
    // Page: Защищённые файлы
    // =======================================================================

    fn page_files(&mut self, ui: &mut Ui) {
        let snap = self.snap.clone();
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                page_header(
                    ui,
                    "Защищённые файлы",
                    "Все объекты, включённые в правила защиты: файлы, папки и целые диски",
                );
            });
            ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                if ui
                    .add(accent_button("+ Добавить защиту"))
                    .on_hover_text(
                        "Открыть окно нового правила защиты — без повышения прав; UAC потребуется только при сохранении",
                    )
                    .clicked()
                {
                    self.open_editor_new(None);
                }
                if ui
                    .add(secondary_button("Быстрое правило"))
                    .on_hover_text(
                        "Пошаговый мастер: объект → уровень доступа → приложения → итог",
                    )
                    .clicked()
                {
                    self.open_rule_wizard();
                }
            });
        });

        let mut rows: Vec<(String, String, Rule)> = Vec::new();
        for r in &snap.rules {
            for p in &r.paths {
                rows.push((p.kind.clone(), p.path.clone(), r.clone()));
            }
        }
        let files = rows.iter().filter(|(k, _, _)| k == "file").count();
        let folders = rows.iter().filter(|(k, _, _)| k == "folder").count();
        let disks = rows.iter().filter(|(k, _, _)| k == "disk").count();

        ui.horizontal(|ui| {
            badge(
                ui,
                &format!("ФАЙЛЫ: {files}"),
                col_patina_deep(),
                col_patina_pale(),
            );
            badge(ui, &format!("ПАПКИ: {folders}"), col_amber(), col_amber_pale());
            badge(
                ui,
                &format!("ДИСКИ: {disks}"),
                col_ink(),
                col_neutral_bg(),
            );
            badge(
                ui,
                &format!("ПРАВИЛ: {}", snap.rules.len()),
                col_gold_deep(),
                col_gold_pale(),
            );
        });
        ui.add_space(10.0);

        if rows.is_empty() {
            empty_state(
                ui,
                "Под защитой пока ничего нет",
                "Нажмите «+ Добавить защиту», чтобы защитить файл, папку или целый диск.",
            );
            return;
        }

        for (idx, (kind, path, rule)) in rows.iter().enumerate() {
            let (kfg, kbg) = kind_color(kind);
            card(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    badge(ui, kind_name(kind), kfg, kbg);
                    let r = ui.add(
                        egui::Label::new(RichText::new(path).size(15.0).strong().color(col_text()))
                            .truncate(),
                    );
                    let _ = r.on_hover_text(path);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let can_edit = snap.connected && snap.info.can_manage;
                        if ui
                            .add_enabled(can_edit, ghost_button("Изменить правило"))
                            .clicked()
                        {
                            self.open_editor_for_rule(rule.id);
                        }
                        if ui
                            .add_enabled(can_edit, ghost_button("Открыть список"))
                            .clicked()
                        {
                            self.rules_search = rule.name.clone();
                            self.page = Page::Rules;
                        }
                    });
                });
                ui.add_space(4.0);
                let (mfg, mbg) = mode_color(rule.mode);
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(format!("Правило: {}", rule.name))
                            .size(12.5)
                            .color(col_text()),
                    );
                    badge(ui, mode_name(rule.mode), mfg, mbg);
                    if rule.enabled {
                        badge(ui, "ВКЛЮЧЕНО", col_patina_deep(), col_patina_pale());
                    } else {
                        badge(ui, "ОТКЛЮЧЕНО", col_muted(), col_neutral_bg());
                    }
                    if rule.recursive {
                        badge(ui, "РЕКУРСИВНО", col_ink(), col_neutral_bg());
                    } else {
                        badge(ui, "БЕЗ ВЛОЖЕННОСТИ", col_muted(), col_neutral_bg());
                    }
                });
                ui.add_space(3.0);
                ui.label(
                    RichText::new(format!("Операции: {}", access_mask_names(rule.access_mask)))
                        .size(12.0)
                        .color(col_muted()),
                );
                if rule.mode != FG_MODE_DENY_ALL {
                    let procs = if rule.processes.is_empty() {
                        "список процессов не задан".to_string()
                    } else {
                        rule.processes.join("; ")
                    };
                    ui.label(
                        RichText::new(format!("Процессы: {procs}"))
                            .size(12.0)
                            .color(col_muted()),
                    );
                }
                if !rule.processes_deny.is_empty() {
                    ui.label(
                        RichText::new(format!("Чёрный список: {}", rule.processes_deny.join("; ")))
                            .size(12.0)
                            .color(col_vermilion()),
                    );
                }
            });
            ui.add_space(6.0);
            let _ = idx;
        }
    }

    // =======================================================================
    // Page: Правила доступа
    // =======================================================================

    fn page_rules(&mut self, ui: &mut Ui) {
        let snap = self.snap.clone();
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                page_header(
                    ui,
                    "Правила доступа",
                    "Режимы доступа, операции и списки приложений для защищённых объектов",
                );
            });
            ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                if ui
                    .add(accent_button("+ Добавить правило"))
                    .on_hover_text(
                        "Открыть окно нового правила защиты — без повышения прав; UAC потребуется только при сохранении",
                    )
                    .clicked()
                {
                    self.open_editor_new(None);
                }
                if ui
                    .add(secondary_button("Быстрое правило"))
                    .on_hover_text(
                        "Пошаговый мастер: объект → уровень доступа → приложения → итог",
                    )
                    .clicked()
                {
                    self.open_rule_wizard();
                }
            });
        });

        ui.horizontal(|ui| {
            ui.label(RichText::new("Поиск:").size(12.5).color(col_muted()));
            ui.add(
                egui::TextEdit::singleline(&mut self.rules_search)
                    .hint_text("название правила или путь")
                    .desired_width(320.0),
            );
            if !self.rules_search.is_empty() && ui.button("Сбросить").clicked() {
                self.rules_search.clear();
            }
        });
        ui.add_space(10.0);

        if snap.rules.is_empty() {
            empty_state(
                ui,
                "Правил защиты нет",
                "Добавьте правило доступа или нажмите «+ Добавить защиту» вверху окна.",
            );
            return;
        }

        let query = self.rules_search.trim().to_lowercase();
        let mut shown = 0;
        for rule in &snap.rules {
            if !query.is_empty() {
                let hay = format!(
                    "{} {} {} {} {}",
                    rule.name.to_lowercase(),
                    rule.paths
                        .iter()
                        .map(|p| p.path.to_lowercase())
                        .collect::<Vec<_>>()
                        .join(" "),
                    rule.processes.join(" ").to_lowercase(),
                    rule.processes_deny.join(" ").to_lowercase(),
                    rule.exceptions
                        .iter()
                        .map(|e| format!("{} {}", e.process, e.path))
                        .collect::<Vec<_>>()
                        .join(" ")
                        .to_lowercase()
                );
                if !hay.contains(&query) {
                    continue;
                }
            }
            shown += 1;
            let (mfg, mbg) = mode_color(rule.mode);
            card(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    let mut enabled = rule.enabled;
                    if ui
                        .add_enabled(
                            snap.connected && snap.info.can_manage,
                            egui::Checkbox::without_text(&mut enabled),
                        )
                        .on_hover_text("Включить / отключить правило")
                        .changed()
                    {
                        let op = self.begin_op(if enabled {
                            "Правило включено"
                        } else {
                            "Правило отключено"
                        });
                        self.send(Command::SetRuleEnabled {
                            op,
                            id: rule.id,
                            enabled,
                        });
                    }
                    ui.label(RichText::new(&rule.name).size(16.0).strong().color(col_text()));
                    badge(ui, mode_name(rule.mode), mfg, mbg);
                    if !rule.enabled {
                        badge(ui, "ОТКЛЮЧЕНО", col_muted(), col_neutral_bg());
                    }
                    badge(
                        ui,
                        &format!("ID {}", rule.id),
                        col_muted(),
                        col_neutral_bg(),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let can = snap.connected && snap.info.can_manage;
                        if ui.add_enabled(can, danger_button("Удалить")).clicked() {
                            self.delete_confirm = Some(rule.clone());
                        }
                        if ui.add_enabled(can, ghost_button("Изменить")).clicked() {
                            self.open_editor_for_rule(rule.id);
                        }
                    });
                });
                ui.add_space(6.0);

                ui.label(
                    RichText::new(mode_description(rule.mode))
                        .size(12.0)
                        .color(col_muted()),
                );
                ui.add_space(6.0);

                egui::Grid::new(("rule_grid", rule.id))
                    .num_columns(2)
                    .spacing([14.0, 5.0])
                    .show(ui, |ui| {
                        ui.label(RichText::new("Операции").size(12.5).color(col_muted()));
                        ui.horizontal_wrapped(|ui| {
                            for (bit, name) in ACCESS_ITEMS {
                                let on = rule.access_mask & bit != 0;
                                if on {
                                    badge(ui, name, col_gold_deep(), col_gold_pale());
                                }
                            }
                            if rule.access_mask == 0 {
                                ui.label(RichText::new("—").color(col_muted()));
                            }
                        });
                        ui.end_row();

                        ui.label(RichText::new("Объекты").size(12.5).color(col_muted()));
                        ui.horizontal_wrapped(|ui| {
                            for p in &rule.paths {
                                let (kfg, kbg) = kind_color(&p.kind);
                                badge(ui, kind_name(&p.kind), kfg, kbg);
                                ui.label(RichText::new(&p.path).size(12.5).color(col_text()));
                                ui.add_space(6.0);
                            }
                        });
                        ui.end_row();

                        if rule.mode != FG_MODE_DENY_ALL {
                            ui.label(RichText::new("Процессы").size(12.5).color(col_muted()));
                            if rule.processes.is_empty() {
                                ui.label(RichText::new("список не задан").size(12.5).color(col_muted()));
                            } else {
                                let (access, afg, abg) = process_access_right(rule.mode);
                                ui.horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing = egui::vec2(4.0, 4.0);
                                    for p in &rule.processes {
                                        ui.horizontal(|ui| {
                                            draw_exe_icon(
                                                ui,
                                                &mut self.exe_icons,
                                                &resolve_process_icon_path(p),
                                                22.0,
                                            );
                                            ui.label(RichText::new(p).size(12.5).color(col_text()));
                                            badge(ui, access, afg, abg);
                                        });
                                        ui.add_space(6.0);
                                    }
                                });
                            }
                            ui.end_row();
                        }

                        if !rule.processes_deny.is_empty() {
                            ui.label(RichText::new("Чёрный список").size(12.5).color(col_muted()));
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing = egui::vec2(4.0, 4.0);
                                for p in &rule.processes_deny {
                                    ui.horizontal(|ui| {
                                        draw_exe_icon(
                                            ui,
                                            &mut self.exe_icons,
                                            &resolve_process_icon_path(p),
                                            22.0,
                                        );
                                        ui.label(RichText::new(p).size(12.5).color(col_text()));
                                        badge(ui, "Доступ запрещён", col_vermilion(), col_vermilion_pale());
                                    });
                                    ui.add_space(6.0);
                                }
                            });
                            ui.end_row();
                        }

                        if !rule.exceptions.is_empty() {
                            let mut profile_procs: Vec<&str> = Vec::new();
                            for ex in &rule.exceptions {
                                if !profile_procs
                                    .iter()
                                    .any(|p| editor_proc_overlap(p, &ex.process))
                                {
                                    profile_procs.push(&ex.process);
                                }
                            }
                            ui.label(RichText::new("Исключения доступа").size(12.5).color(col_muted()));
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing = egui::vec2(4.0, 4.0);
                                for proc_name in profile_procs {
                                    let paths: Vec<&str> = rule
                                        .exceptions
                                        .iter()
                                        .filter(|ex| editor_proc_overlap(&ex.process, proc_name))
                                        .map(|ex| ex.path.as_str())
                                        .collect();
                                    ui.horizontal(|ui| {
                                        draw_exe_icon(
                                            ui,
                                            &mut self.exe_icons,
                                            &resolve_process_icon_path(proc_name),
                                            22.0,
                                        );
                                        ui.label(RichText::new(proc_name).size(12.5).color(col_text()));
                                        badge(ui, "Доступ разрешён", col_patina(), col_patina_pale());
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(format!("→ {}", paths.join(", ")))
                                                    .size(12.0)
                                                    .color(col_muted()),
                                            )
                                            .truncate(),
                                        );
                                    });
                                    ui.add_space(6.0);
                                }
                            });
                            ui.end_row();
                        }

                        ui.label(RichText::new("Область").size(12.5).color(col_muted()));
                        ui.label(
                            RichText::new(if rule.recursive {
                                "рекурсивно: сама папка и все вложенные объекты"
                            } else {
                                "без вложенности: только указанный объект"
                            })
                            .size(12.5)
                            .color(col_text()),
                        );
                        ui.end_row();
                    });
            });
            ui.add_space(8.0);
        }
        if shown == 0 {
            ui.label(
                RichText::new("Правила по запросу не найдены")
                    .size(13.0)
                    .color(col_muted()),
            );
        }
    }

    // =======================================================================
    // Page: Мониторинг
    // =======================================================================

    fn page_monitoring(&mut self, ui: &mut Ui) {
        let snap = self.snap.clone();
        page_header(
            ui,
            "Мониторинг",
            "Журнал обращений к защищённым объектам: кто, что и когда запрашивал",
        );

        if snap.connected && !snap.overview.pending.is_empty() {
            self.pending_card(ui);
            ui.add_space(10.0);
        }

        card(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Приложение:").size(12.5).color(col_muted()));
                ui.add(
                    egui::TextEdit::singleline(&mut self.ev_proc)
                        .hint_text("cmd.exe или часть пути")
                        .desired_width(160.0),
                );
                ui.add_space(6.0);
                ui.label(RichText::new("Пользователь:").size(12.5).color(col_muted()));
                ui.add(
                    egui::TextEdit::singleline(&mut self.ev_user)
                        .hint_text("user, SYSTEM")
                        .desired_width(130.0),
                );
                ui.add_space(6.0);
                ui.label(RichText::new("Объект:").size(12.5).color(col_muted()));
                ui.add(
                    egui::TextEdit::singleline(&mut self.ev_path)
                        .hint_text("часть пути")
                        .desired_width(180.0),
                );
                ui.add_space(6.0);
                ui.label(RichText::new("Решение:").size(12.5).color(col_muted()));
                egui::ComboBox::from_id_salt("ev_decision")
                    .width(135.0)
                    .selected_text(match self.ev_decision {
                        None => "Все".to_string(),
                        Some(0) => "Разрешено".to_string(),
                        Some(_) => "Заблокировано".to_string(),
                    })
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.ev_decision, None, "Все");
                        ui.selectable_value(
                            &mut self.ev_decision,
                            Some(FG_DECISION_ALLOW),
                            "Разрешено",
                        );
                        ui.selectable_value(
                            &mut self.ev_decision,
                            Some(FG_DECISION_DENY),
                            "Заблокировано",
                        );
                    });
            });
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Операция:").size(12.5).color(col_muted()));
                let op_text = |op: Option<u32>| match op {
                    None => "Все".to_string(),
                    Some(o) => operation_name(o).to_string(),
                };
                egui::ComboBox::from_id_salt("ev_operation")
                    .width(170.0)
                    .selected_text(op_text(self.ev_op))
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.ev_op, None, "Все");
                        for op in [
                            FG_OP_CREATE,
                            FG_OP_READ,
                            FG_OP_WRITE,
                            FG_OP_SET_INFO,
                            FG_OP_DIR_CTRL,
                        ] {
                            ui.selectable_value(&mut self.ev_op, Some(op), operation_name(op));
                        }
                    });
                ui.add_space(6.0);
                ui.label(RichText::new("Правило:").size(12.5).color(col_muted()));
                let rule_text = |id: Option<u32>| match id {
                    None => "Все".to_string(),
                    Some(rid) => snap
                        .rules
                        .iter()
                        .find(|r| r.id == rid)
                        .map(|r| r.name.clone())
                        .unwrap_or_else(|| format!("Правило #{rid}")),
                };
                egui::ComboBox::from_id_salt("ev_rule")
                    .width(200.0)
                    .selected_text(rule_text(self.ev_rule))
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.ev_rule, None, "Все");
                        for r in &snap.rules {
                            ui.selectable_value(
                                &mut self.ev_rule,
                                Some(r.id),
                                format!("#{} {}", r.id, r.name),
                            );
                        }
                    });
                ui.add_space(6.0);
                ui.checkbox(&mut self.ev_only_conf, "Только запросы подтверждения");
                ui.add_space(6.0);
                if ui.button("Сбросить фильтры").clicked() {
                    self.ev_proc.clear();
                    self.ev_user.clear();
                    self.ev_path.clear();
                    self.ev_decision = None;
                    self.ev_op = None;
                    self.ev_rule = None;
                    self.ev_only_conf = false;
                }
            });
        });
        ui.add_space(10.0);

        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!(
                    "Показано {} из {} событий (последние 300 записей по текущему фильтру)",
                    snap.events.len(),
                    fmt_num(snap.events_total)
                ))
                .size(12.5)
                .color(col_muted()),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(
                    RichText::new("Обновляется автоматически")
                        .size(11.5)
                        .color(col_muted()),
                );
            });
        });
        ui.add_space(6.0);

        card(ui, |ui| {
            ui.set_min_width(ui.available_width());
            draw_events_table(ui, &snap.events);
        });
    }

    // =======================================================================
    // Page: Статистика
    // =======================================================================

    fn page_stats(&mut self, ui: &mut Ui) {
        let snap = self.snap.clone();
        page_header(
            ui,
            "Статистика",
            "Сводные показатели по журналу мониторинга за выбранный период",
        );

        card(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Период:").size(12.5).color(col_muted()));
                let mut new_range = self.stats_range;
                egui::ComboBox::from_id_salt("stats_range")
                    .width(160.0)
                    .selected_text(self.stats_range.label())
                    .show_ui(ui, |ui| {
                        for r in StatsRange::ALL {
                            ui.selectable_value(&mut new_range, r, r.label());
                        }
                    });
                if new_range != self.stats_range {
                    self.stats_range = new_range;
                    self.stats_anchor_ms = chrono::Local::now().timestamp_millis();
                }
                ui.add_space(6.0);
                ui.label(RichText::new("Правило:").size(12.5).color(col_muted()));
                let rule_text = match self.stats_rule {
                    None => "Все".to_string(),
                    Some(rid) => snap
                        .rules
                        .iter()
                        .find(|r| r.id == rid)
                        .map(|r| r.name.clone())
                        .unwrap_or_else(|| format!("Правило #{rid}")),
                };
                egui::ComboBox::from_id_salt("stats_rule")
                    .width(200.0)
                    .selected_text(rule_text)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.stats_rule, None, "Все");
                        for r in &snap.rules {
                            ui.selectable_value(
                                &mut self.stats_rule,
                                Some(r.id),
                                format!("#{} {}", r.id, r.name),
                            );
                        }
                    });
                ui.add_space(6.0);
                ui.label(RichText::new("Решение:").size(12.5).color(col_muted()));
                egui::ComboBox::from_id_salt("stats_decision")
                    .width(135.0)
                    .selected_text(match self.stats_decision {
                        None => "Все".to_string(),
                        Some(0) => "Разрешено".to_string(),
                        Some(_) => "Заблокировано".to_string(),
                    })
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.stats_decision, None, "Все");
                        ui.selectable_value(
                            &mut self.stats_decision,
                            Some(FG_DECISION_ALLOW),
                            "Разрешено",
                        );
                        ui.selectable_value(
                            &mut self.stats_decision,
                            Some(FG_DECISION_DENY),
                            "Заблокировано",
                        );
                    });
                ui.add_space(6.0);
                ui.label(RichText::new("Операция:").size(12.5).color(col_muted()));
                let op_text = match self.stats_op {
                    None => "Все".to_string(),
                    Some(o) => operation_name(o).to_string(),
                };
                egui::ComboBox::from_id_salt("stats_operation")
                    .width(165.0)
                    .selected_text(op_text)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.stats_op, None, "Все");
                        for op in [
                            FG_OP_CREATE,
                            FG_OP_READ,
                            FG_OP_WRITE,
                            FG_OP_SET_INFO,
                            FG_OP_DIR_CTRL,
                        ] {
                            ui.selectable_value(&mut self.stats_op, Some(op), operation_name(op));
                        }
                    });
                ui.add_space(6.0);
                if ui.button("Сбросить").clicked() {
                    self.stats_range = StatsRange::All;
                    self.stats_rule = None;
                    self.stats_decision = None;
                    self.stats_op = None;
                    self.stats_anchor_ms = chrono::Local::now().timestamp_millis();
                }
            });
        });
        ui.add_space(10.0);

        let st = &snap.stats;
        let total = st.total.max(0);
        let pct = |v: i64| -> String {
            if total > 0 {
                format!("{:.1}%", v as f64 * 100.0 / total as f64)
            } else {
                "0%".to_string()
            }
        };
        ui.columns(3, |cols| {
            stat_card(
                &mut cols[0],
                "Всего событий",
                &fmt_num(st.total),
                "по выбранному фильтру",
                col_gold(),
            );
            stat_card(
                &mut cols[1],
                "Разрешено",
                &fmt_num(st.allowed),
                &format!("доля: {}", pct(st.allowed)),
                col_patina(),
            );
            stat_card(
                &mut cols[2],
                "Заблокировано",
                &fmt_num(st.blocked),
                &format!("доля: {}", pct(st.blocked)),
                col_vermilion(),
            );
        });
        ui.add_space(12.0);

        // ---- operations + reasons
        ui.columns(2, |cols| {
            card(&mut cols[0], |ui| {
                ui.set_min_width(ui.available_width());
                card_title(ui, "По типам операций");
                let max = st.by_operation.iter().map(|n| n.count).max().unwrap_or(0);
                if st.by_operation.is_empty() {
                    ui.label(RichText::new("Нет данных").size(12.5).color(col_muted()));
                }
                for n in &st.by_operation {
                    let code = n.name.parse::<u32>().unwrap_or(0);
                    bar_row(ui, operation_name(code), n.count, max, col_gold(), "", "");
                }
            });
            card(&mut cols[1], |ui| {
                ui.set_min_width(ui.available_width());
                card_title(ui, "По причинам решения");
                let max = st.by_reason.iter().map(|n| n.count).max().unwrap_or(0);
                if st.by_reason.is_empty() {
                    ui.label(RichText::new("Нет данных").size(12.5).color(col_muted()));
                }
                for n in &st.by_reason {
                    let code = n.name.parse::<u32>().unwrap_or(0);
                    let color = if code == FG_REASON_NONE { col_patina() } else { col_vermilion() };
                    bar_row(ui, reason_name(code), n.count, max, color, "", "");
                }
            });
        });
        ui.add_space(10.0);

        // ---- rules + processes
        ui.columns(2, |cols| {
            card(&mut cols[0], |ui| {
                ui.set_min_width(ui.available_width());
                card_title(ui, "По правилам защиты");
                let max = st.by_rule.iter().map(|n| n.count).max().unwrap_or(0);
                if st.by_rule.is_empty() {
                    ui.label(RichText::new("Нет данных").size(12.5).color(col_muted()));
                }
                for n in &st.by_rule {
                    bar_row(ui, &n.name, n.count, max, col_neutral(), "", &n.name);
                }
            });
            card(&mut cols[1], |ui| {
                ui.set_min_width(ui.available_width());
                card_title(ui, "По приложениям");
                let max = st.by_process.iter().map(|n| n.count).max().unwrap_or(0);
                if st.by_process.is_empty() {
                    ui.label(RichText::new("Нет данных").size(12.5).color(col_muted()));
                }
                for n in &st.by_process {
                    bar_row(ui, &proc_short(&n.name), n.count, max, col_patina(), "", &n.name);
                }
            });
        });
        ui.add_space(10.0);

        // ---- users + paths
        ui.columns(2, |cols| {
            card(&mut cols[0], |ui| {
                ui.set_min_width(ui.available_width());
                card_title(ui, "По пользователям");
                let max = st.by_user.iter().map(|n| n.count).max().unwrap_or(0);
                if st.by_user.is_empty() {
                    ui.label(RichText::new("Нет данных").size(12.5).color(col_muted()));
                }
                for n in &st.by_user {
                    let color = if n.name == "(не определён)" {
                        col_muted()
                    } else {
                        col_patina()
                    };
                    bar_row(ui, &n.name, n.count, max, color, "", &n.name);
                }
            });
            card(&mut cols[1], |ui| {
                ui.set_min_width(ui.available_width());
                card_title(ui, "По защищённым объектам (путям)");
                let max = st.by_path.iter().map(|n| n.count).max().unwrap_or(0);
                if st.by_path.is_empty() {
                    ui.label(RichText::new("Нет данных").size(12.5).color(col_muted()));
                }
                for n in &st.by_path {
                    bar_row(ui, &n.name, n.count, max, col_amber(), "", &n.name);
                }
            });
        });
        ui.add_space(10.0);

        // ---- days
        card(ui, |ui| {
            ui.set_min_width(ui.available_width());
            card_title(ui, "По дням");
            if st.by_day.is_empty() {
                ui.label(RichText::new("Нет данных").size(12.5).color(col_muted()));
                return;
            }
            let max_total = st
                .by_day
                .iter()
                .map(|d| d.allowed + d.blocked)
                .max()
                .unwrap_or(1)
                .max(1);
            let max_side = st
                .by_day
                .iter()
                .map(|d| d.allowed.max(d.blocked))
                .max()
                .unwrap_or(1)
                .max(1);
            ui.horizontal(|ui| {
                ui.label(RichText::new("день").size(11.5).color(col_muted()));
                ui.add_space(74.0);
                badge(ui, "РАЗРЕШЕНО", col_patina(), col_patina_pale());
                ui.add_space(6.0);
                badge(ui, "ЗАБЛОКИРОВАНО", col_vermilion(), col_vermilion_pale());
            });
            for d in &st.by_day {
                ui.horizontal(|ui| {
                    ui.add_sized(
                        [84.0, 18.0],
                        egui::Label::new(RichText::new(&d.day).size(12.5).color(col_text())),
                    );
                    let fa = (d.allowed as f32 / max_side as f32).clamp(0.0, 1.0);
                    let fb = (d.blocked as f32 / max_side as f32).clamp(0.0, 1.0);
                    // Two bars + the "всего" caption share the remaining row.
                    let bar_w = ((ui.available_width() - 108.0) / 2.0).clamp(70.0, 250.0);
                    ui.add(
                        egui::ProgressBar::new(fa)
                            .desired_width(bar_w)
                            .fill(col_patina())
                            .corner_radius(CornerRadius::same(4))
                            .text(RichText::new(format!("{}", fmt_num(d.allowed))).size(12.0)),
                    );
                    ui.add(
                        egui::ProgressBar::new(fb)
                            .desired_width(bar_w)
                            .fill(col_vermilion())
                            .corner_radius(CornerRadius::same(4))
                            .text(RichText::new(format!("{}", fmt_num(d.blocked))).size(12.0)),
                    );
                    ui.label(
                        RichText::new(format!("всего {}", fmt_num(d.allowed + d.blocked)))
                            .size(11.5)
                            .color(col_muted()),
                    )
                    .on_hover_text(format!(
                        "Доля от максимума за день; максимум за период: {}",
                        fmt_num(max_total)
                    ));
                });
            }
        });
    }

    // =======================================================================
    // Page: История событий (аудит изменений)
    // =======================================================================

    fn page_audit(&mut self, ui: &mut Ui) {
        let snap = self.snap.clone();
        page_header(
            ui,
            "История событий",
            "Аудит изменений: правила защиты, настройки службы и действия администраторов",
        );

        ui.horizontal(|ui| {
            ui.label(RichText::new("Поиск:").size(12.5).color(col_muted()));
            ui.add(
                egui::TextEdit::singleline(&mut self.audit_search)
                    .hint_text("действие, пользователь или описание")
                    .desired_width(340.0),
            );
            if !self.audit_search.is_empty() && ui.button("Сбросить").clicked() {
                self.audit_search.clear();
            }
        });
        ui.add_space(10.0);

        let q = self.audit_search.trim().to_lowercase();
        let filtered: Vec<&AuditEntry> = snap
            .audit
            .iter()
            .filter(|a| {
                q.is_empty()
                    || a.action.to_lowercase().contains(&q)
                    || a.details.to_lowercase().contains(&q)
                    || a.user.to_lowercase().contains(&q)
            })
            .collect();

        ui.label(
            RichText::new(format!(
                "Показано {} из {} записей журнала изменений",
                filtered.len(),
                snap.audit.len()
            ))
            .size(12.5)
            .color(col_muted()),
        );
        ui.add_space(6.0);

        if filtered.is_empty() {
            empty_state(
                ui,
                "Записей нет",
                "Изменения правил и настроек будут появляться здесь.",
            );
            return;
        }

        card(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ScrollArea::vertical()
                .id_salt("fg_audit_scroll")
                .auto_shrink([false, true])
                .max_height(1200.0)
                .show(ui, |ui| {
                    for (i, a) in filtered.iter().enumerate() {
                        ui.horizontal(|ui| {
                            ui.add_sized(
                                [150.0, 18.0],
                                egui::Label::new(
                                    RichText::new(time_full(a.timestamp_ms))
                                        .size(12.0)
                                        .color(col_muted()),
                                ),
                            );
                            badge(ui, &a.action, col_gold(), col_gold_pale());
                            ui.label(RichText::new(&a.user).size(12.0).color(col_muted()));
                        });
                        ui.horizontal(|ui| {
                            ui.add_space(4.0);
                            ui.add(
                                egui::Label::new(RichText::new(&a.details).size(12.5).color(col_text()))
                                    .wrap(),
                            );
                        });
                        if i + 1 < filtered.len() {
                            hairline(ui);
                        }
                    }
                });
        });
    }

    // =======================================================================
    // Page: Настройки
    // =======================================================================

    fn page_settings(&mut self, ui: &mut Ui) {
        let snap = self.snap.clone();
        let can = snap.connected && snap.info.can_manage;
        page_header(
            ui,
            "Настройки FileGuard",
            "Глобальные параметры защиты и журнала. Изменения сохраняются в защищённой базе службы",
        );

        // Access notice: opening this window never asks for elevation; the
        // window simply reports whether a save will need a UAC confirmation.
        let shield = shield_texture(&mut self.exe_icons, ui.ctx());
        Frame::NONE
            .fill(if !snap.connected {
                col_vermilion_pale()
            } else if can {
                col_patina_pale()
            } else {
                col_amber_pale()
            })
            .stroke(Stroke::new(
                1.0,
                fade_color(
                    if !snap.connected {
                        col_vermilion()
                    } else if can {
                        col_patina()
                    } else {
                        col_amber()
                    },
                    0.45,
                ),
            ))
            .corner_radius(CornerRadius::same(3))
            .inner_margin(Margin::symmetric(10, 7))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 9.0;
                    let (dot_rect, _) =
                        ui.allocate_exact_size(egui::vec2(6.0, 16.0), Sense::hover());
                    let dot = if !snap.connected {
                        col_vermilion()
                    } else if can {
                        col_patina()
                    } else {
                        col_amber()
                    };
                    ui.painter().circle_filled(dot_rect.center(), 3.0, dot);
                    let (msg, bold) = if !snap.connected {
                        ("Нет связи со службой FileGuard: настройки недоступны", true)
                    } else if can {
                        (
                            "Права администратора подтверждены — изменения сохраняются сразу",
                            true,
                        )
                    } else {
                        (
                            "Окно открыто без прав администратора — просмотр доступен сразу, при сохранении потребуется подтверждение UAC",
                            false,
                        )
                    };
                    ui.label(
                        RichText::new(msg)
                            .size(12.0)
                            .color(col_ink())
                            .strong(),
                    );
                    let _ = bold;
                });
            });
        ui.add_space(10.0);

        let mut tab = self.settings_tab;
        let tabs_rect_top;
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing = egui::vec2(12.0, 0.0);
            for t in SettingsTab::ALL {
                if tab_button(ui, t.title(), tab == t)
                    .on_hover_text(t.hint())
                    .clicked()
                {
                    tab = t;
                }
            }
        });
        tabs_rect_top = ui.cursor().top();
        ui.painter().hline(
            ui.max_rect().left()..=ui.max_rect().right(),
            tabs_rect_top - 0.5,
            Stroke::new(1.0, col_border()),
        );
        self.settings_tab = tab;
        ui.add_space(10.0);
        ui.label(
            RichText::new(self.settings_tab.hint())
                .size(12.0)
                .color(col_muted()),
        );
        ui.add_space(10.0);

        let active_tab = self.settings_tab;
        match active_tab {
            SettingsTab::Protection => {
                card(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    // Big switch row: local pending value, saved by the
                    // footer button (which asks for UAC when needed).
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(
                                RichText::new("Защита файлов включена")
                                    .font(display_font(16.0))
                                    .color(col_ink()),
                            );
                            ui.label(
                                RichText::new("Драйвер FileGuardFilter проверяет файловые операции по включённым правилам. При отключении драйвер остаётся загруженным и пропускает проверки.")
                                    .size(12.0)
                                    .color(col_muted()),
                            );
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.checkbox(&mut self.settings_protection, "");
                        });
                    });
                    ui.add_space(10.0);
                    let (r, _) = ui.allocate_exact_size(
                        egui::vec2(ui.available_width(), 1.0),
                        Sense::hover(),
                    );
                    ui.painter()
                        .rect_filled(r, CornerRadius::ZERO, col_border());
                    ui.add_space(10.0);

                    egui::Grid::new("settings_protection_grid")
                        .num_columns(2)
                        .spacing([18.0, 8.0])
                        .show(ui, |ui| {
                            ui.vertical(|ui| {
                                ui.label(
                                    RichText::new("Состояние")
                                        .size(12.0)
                                        .color(col_ink())
                                        .strong(),
                                );
                                ui.label(
                                    RichText::new("Обновляется службой каждые ~900 мс")
                                        .size(11.0)
                                        .color(col_faint()),
                                );
                            });
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                let (label, dot) = if !snap.connected {
                                    ("Служба недоступна", col_vermilion())
                                } else if snap.settings.protection_enabled {
                                    if snap.overview.driver.connected {
                                        ("Защита включена · драйвер активен", col_patina())
                                    } else {
                                        ("Защита включена · драйвер не подключён", col_amber())
                                    }
                                } else {
                                    ("Защита отключена", col_vermilion())
                                };
                                status_dot(ui, dot);
                                ui.label(RichText::new(label).size(12.0).color(col_ink()));
                            });
                            ui.end_row();

                            ui.label(
                                RichText::new("Правил включено")
                                    .size(12.0)
                                    .color(col_ink())
                                    .strong(),
                            );
                            ui.label(
                                RichText::new(format!(
                                    "{} из {}",
                                    snap.overview.enabled_rules, snap.overview.total_rules
                                ))
                                .font(display_font(15.0))
                                .color(col_ink()),
                            );
                            ui.end_row();

                            ui.vertical(|ui| {
                                ui.label(
                                    RichText::new("Что меняется")
                                        .size(12.0)
                                        .color(col_ink())
                                        .strong(),
                                );
                                ui.label(
                                    RichText::new("Только глобальный переключатель")
                                        .size(11.0)
                                        .color(col_faint()),
                                );
                            });
                            ui.label(
                                RichText::new("Отдельные правила, приложения и профили доступа настраиваются в основном окне → «Правила доступа».")
                                    .size(11.5)
                                    .color(col_muted()),
                            );
                            ui.end_row();
                        });
                });
            }
            SettingsTab::Journal => {
                card(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(
                        RichText::new("Срок хранения журнала")
                            .font(display_font(15.5))
                            .color(col_ink()),
                    );
                    ui.label(
                        RichText::new("События старше указанного срока удаляются службой раз в 5 минут")
                            .size(11.5)
                            .color(col_muted()),
                    );
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        ui.add(
                            egui::DragValue::new(&mut self.settings_retention)
                                .range(1..=3650)
                                .speed(1),
                        );
                        ui.label(RichText::new("дней").size(12.0).color(col_muted()));
                        ui.add_space(8.0);
                        for d in [7i64, 30, 90, 365] {
                            let selected = self.settings_retention == d;
                            let btn = egui::Button::new(
                                RichText::new(d.to_string())
                                    .size(11.5)
                                    .color(if selected { col_on_gold() } else { col_ink() })
                                    .strong(),
                            )
                            .fill(if selected { col_gold() } else { col_deep() })
                            .stroke(Stroke::new(
                                1.0,
                                if selected { col_gold_deep() } else { col_border_strong() },
                            ))
                            .corner_radius(CornerRadius::same(3));
                            if ui.add(btn).clicked() {
                                self.settings_retention = d;
                            }
                        }
                    });
                    ui.add_space(10.0);
                    egui::Grid::new("settings_journal_grid")
                        .num_columns(2)
                        .spacing([18.0, 8.0])
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new("В журнале сейчас")
                                    .size(12.0)
                                    .color(col_ink())
                                    .strong(),
                            );
                            ui.label(
                                RichText::new(format!(
                                    "{} событий · {} заблокировано · {} разрешено",
                                    fmt_num(snap.overview.events_total.max(0)),
                                    fmt_num(snap.overview.events_blocked),
                                    fmt_num(snap.overview.events_allowed),
                                ))
                                .font(mono_font(11.5))
                                .color(col_ink()),
                            );
                            ui.end_row();
                            ui.label(
                                RichText::new("База данных")
                                    .size(12.0)
                                    .color(col_ink())
                                    .strong(),
                            );
                            ui.label(
                                RichText::new(format!(
                                    "{} · WAL · только SYSTEM и Администраторы",
                                    if snap.info.db_path.is_empty() {
                                        "—"
                                    } else {
                                        &snap.info.db_path
                                    }
                                ))
                                .font(mono_font(11.5))
                                .color(col_ink()),
                            );
                            ui.end_row();
                        });
                });
            }
            SettingsTab::Service => {
                card(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal(|ui| {
                        card_title(ui, "Служба и драйвер");
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.add(ghost_button("Обновить сейчас")).clicked() {
                                self.send(Command::Refresh);
                            }
                        });
                    });
                    egui::Grid::new("settings_service_grid")
                        .num_columns(2)
                        .spacing([18.0, 6.0])
                        .show(ui, |ui| {
                            kv_row(
                                ui,
                                "Версия службы",
                                if snap.info.version.is_empty() {
                                    "—"
                                } else {
                                    &snap.info.version
                                },
                            );
                            kv_row(
                                ui,
                                "База данных",
                                if snap.info.db_path.is_empty() {
                                    "—"
                                } else {
                                    &snap.info.db_path
                                },
                            );
                            kv_row(
                                ui,
                                "Каталог данных",
                                if snap.info.data_dir.is_empty() {
                                    "—"
                                } else {
                                    &snap.info.data_dir
                                },
                            );
                            kv_row(
                                ui,
                                "Драйвер",
                                if snap.info.driver_path.is_empty() {
                                    "—"
                                } else {
                                    &snap.info.driver_path
                                },
                            );
                            kv_row(
                                ui,
                                "Каталог установки",
                                if snap.info.install_dir.is_empty() {
                                    "—"
                                } else {
                                    &snap.info.install_dir
                                },
                            );
                            kv_row(
                                ui,
                                "Драйвер подключён",
                                if snap.overview.driver.connected {
                                    "да"
                                } else {
                                    "нет"
                                },
                            );
                            kv_row(
                                ui,
                                "ABI протокола",
                                &snap.overview.driver.abi_version.to_string(),
                            );
                            kv_row(
                                ui,
                                "Потеряно событий",
                                &snap.overview.driver.dropped_events.to_string(),
                            );
                            kv_row(
                                ui,
                                "Счётчик заблокировано",
                                &fmt_num(snap.overview.driver.total_blocked as i64),
                            );
                            kv_row(
                                ui,
                                "Счётчик разрешено",
                                &fmt_num(snap.overview.driver.total_allowed as i64),
                            );
                            kv_row(
                                ui,
                                "Автозагрузка",
                                if !snap.connected {
                                    "—"
                                } else if snap.info.autostart {
                                    "включена (при входе в систему)"
                                } else {
                                    "не зарегистрирована"
                                },
                            );
                            kv_row(
                                ui,
                                "Самозащита службы",
                                if !snap.connected {
                                    "—"
                                } else if snap.info.self_protected {
                                    "активна"
                                } else {
                                    "не активна"
                                },
                            );
                            kv_row(
                                ui,
                                "Права клиента",
                                if !snap.connected {
                                    "—"
                                } else if snap.info.can_manage {
                                    "управление разрешено"
                                } else {
                                    "только просмотр и ответы на запросы"
                                },
                            );
                        });
                    if snap.connected && !snap.info.autostart_command.is_empty() {
                        ui.label(
                            RichText::new(format!(
                                "Команда автозагрузки: {}",
                                snap.info.autostart_command
                            ))
                            .size(11.0)
                            .color(col_muted()),
                        );
                    }
                    ui.add_space(8.0);
                    if snap.connected {
                        if !snap.info.autostart {
                            ui.horizontal(|ui| {
                                status_dot(ui, col_amber());
                                ui.label(
                                    RichText::new("Автозагрузка клиента не зарегистрирована: при входе в систему FileGuard не запустится автоматически")
                                        .size(12.0)
                                        .color(col_amber()),
                                );
                            });
                        } else if snap.info.self_protected && snap.info.can_manage {
                            ui.horizontal(|ui| {
                                status_dot(ui, col_patina());
                                ui.label(
                                    RichText::new("Служба защищена от остановки и отключения, автозагрузка активна")
                                        .size(12.0)
                                        .color(col_patina_deep()),
                                );
                            });
                        }
                    }
                    ui.horizontal(|ui| {
                        status_dot(ui, col_patina());
                        ui.label(
                            RichText::new("Хранилище защищено (SYSTEM, Администраторы)")
                                .size(12.0)
                                .color(col_patina_deep()),
                        );
                    });
                    ui.label(
                        RichText::new("Каталог C:\\ProgramData\\FileGuard и файлы базы данных и журнала службы доступны только SYSTEM и группе Администраторы (защищённый DACL без наследования).")
                            .size(11.5)
                            .color(col_muted()),
                    );
                });
            }
        }

        // ---- footer: hint on the left, Отмена / Сохранить on the right.
        // Saving is the only action that may ask for elevation: with
        // management rights the command goes straight to the service, without
        // them the window starts an elevated `--apply-settings` helper.
        ui.add_space(12.0);
        let (r, _) =
            ui.allocate_exact_size(egui::vec2(ui.available_width(), 1.0), Sense::hover());
        ui.painter().rect_filled(r, CornerRadius::ZERO, col_border());
        ui.add_space(10.0);
        let dirty = self.settings_dirty();
        let mut do_cancel = false;
        let mut do_save = false;
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(if !snap.connected {
                    "Служба недоступна — сохранение невозможно"
                } else if !can {
                    "При сохранении потребуется подтверждение UAC"
                } else if dirty {
                    "Есть несохранённые изменения"
                } else {
                    "Изменения сохраняются в защищённой базе службы"
                })
                .font(mono_font(9.5))
                .color(col_faint()),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                let save_btn = if can {
                    accent_button("Сохранить")
                } else {
                    shielded_button("Сохранить", shield.as_ref(), true)
                };
                if ui
                    .add_enabled(dirty && snap.connected, save_btn)
                    .on_hover_text(if can {
                        "Сохранить настройки в службе"
                    } else {
                        "Сохранить настройки (потребуется подтверждение UAC)"
                    })
                    .clicked()
                {
                    do_save = true;
                }
                if ui.add(ghost_button("Отмена")).clicked() {
                    do_cancel = true;
                }
            });
        });
        if do_cancel {
            if let Some((prot, days)) = self.last_settings {
                self.settings_protection = prot;
                self.settings_retention = days;
            }
            if self.window_mode == WindowMode::Settings {
                self.close_window = true;
            }
        }
        if do_save {
            self.save_settings(self.window_mode == WindowMode::Settings);
        }
        ui.add_space(6.0);
    }

    /// True when the local settings form differs from the last values
    /// confirmed by the service (or is not initialised yet).
    fn settings_dirty(&self) -> bool {
        if !self.snap.connected {
            return false;
        }
        match self.last_settings {
            Some(last) => {
                last.0 != self.settings_protection
                    || last.1 != self.settings_retention.clamp(1, 3650)
            }
            None => true,
        }
    }

    /// Applies the local settings form. With management rights the command is
    /// sent straight to the service; otherwise the current executable is
    /// started elevated with `--apply-settings <0|1> <days>` (one UAC prompt),
    /// and that helper sends the update and exits.
    fn save_settings(&mut self, _from_settings_window: bool) {
        let snap = self.snap.clone();
        let enabled = self.settings_protection;
        let days = self.settings_retention.clamp(1, 3650);
        if snap.connected && snap.info.can_manage {
            let op = self.begin_op("Настройки сохранены");
            self.send(Command::UpdateSettings {
                op,
                settings: Settings {
                    protection_enabled: enabled,
                    retention_days: days,
                },
            });
        } else {
            let params = format!(
                "--apply-settings {} {}",
                if enabled { 1 } else { 0 },
                days
            );
            match launch_elevated_with_params(&params, "Подтверждение прав") {
                Ok(()) => self.note(
                    true,
                    "Подтвердите повышение прав в окне UAC — новые настройки будут сохранены службой.",
                ),
                Err(e) => self.note(false, e),
            }
        }
    }

    // =======================================================================
    // Modals (pending confirmations, rule editor, delete confirm)
    // =======================================================================

    /// Card with the list of pending "ask user" confirmations for the main
    /// window (shown on the Overview and Monitoring pages). Each row offers
    /// the same three actions as the separate notification window.
    fn pending_card(&mut self, ui: &mut Ui) {
        let snap = self.snap.clone();
        if !snap.connected || snap.overview.pending.is_empty() {
            return;
        }
        let pending = snap.overview.pending.clone();
        let rules = snap.rules.clone();
        let mut open_rules = false;
        Frame::NONE
            .fill(col_card())
            .stroke(Stroke::new(1.0, col_border()))
            .corner_radius(CornerRadius::same(4))
            .inner_margin(Margin::same(14))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    badge(ui, "Требуется решение", col_on_gold(), col_gold());
                    ui.label(
                        RichText::new(format!("Запросы доступа: {}", pending.len()))
                            .font(display_font(15.5))
                            .color(col_ink()),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .add(
                                egui::Label::new(
                                    RichText::new("Открыть правила →")
                                        .size(11.5)
                                        .color(col_patina_deep()),
                                )
                                .sense(Sense::click()),
                            )
                            .on_hover_cursor(CursorIcon::PointingHand)
                            .clicked()
                        {
                            open_rules = true;
                        }
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new("Доступ заблокирован до вашего решения")
                                .size(11.0)
                                .color(col_muted()),
                        );
                    });
                });
                ui.add_space(8.0);
                let mut chosen: Option<(EventRecord, NotifAction)> = None;
                egui::ScrollArea::vertical()
                    .id_salt("fg_pending_list")
                    .max_height(310.0)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        for ev in pending.iter().take(16) {
                            if let Some(act) = self.pending_row(ui, ev, &rules) {
                                chosen = Some((ev.clone(), act));
                            }
                            ui.add_space(6.0);
                        }
                    });
                if pending.len() > 16 {
                    ui.label(
                        RichText::new(format!("… и ещё {} запрос(ов)", pending.len() - 16))
                            .size(11.0)
                            .color(col_muted()),
                    );
                }
                if let Some((ev, act)) = chosen {
                    self.handle_event_action(&ev, act, &rules);
                }
            });
        if open_rules {
            self.page = Page::Rules;
        }
    }

    fn pending_row(
        &mut self,
        ui: &mut Ui,
        ev: &EventRecord,
        rules: &[Rule],
    ) -> Option<NotifAction> {
        let rule = rules.iter().find(|r| r.id == ev.rule_id);
        let mode = rule.map(|r| r.mode);
        let (allow_ok, deny_ok, allow_tip, deny_tip) = notif_button_flags(
            self.can_manage(),
            self.snap.connected,
            &ev.process,
            mode,
            true,
        );
        let allow_shield = if allow_ok
            && notif_allow_needs_admin(
                self.can_manage(),
                self.snap.connected,
                &ev.process,
                mode,
                true,
            ) {
            shield_texture(&mut self.exe_icons, ui.ctx())
        } else {
            None
        };
        let mut action: Option<NotifAction> = None;
        Frame::NONE
            .fill(col_panel())
            .stroke(Stroke::new(1.0, col_border()))
            .corner_radius(CornerRadius::same(3))
            .inner_margin(Margin::symmetric(12, 10))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.spacing_mut().item_spacing.y = 3.0;
                let stack_buttons = ui.available_width() < 760.0;
                ui.horizontal(|ui| {
                    let app_name = if ev.process.trim().is_empty() {
                        "Системный запрос".to_string()
                    } else {
                        proc_short(&ev.process)
                    };
                    ui.label(
                        RichText::new(app_name)
                            .font(display_font(14.0))
                            .color(col_ink()),
                    );
                    badge(ui, "Спрашивать пользователя", col_on_gold(), col_gold());
                    ui.label(
                        RichText::new(format!("PID {}", ev.pid))
                            .font(mono_font(10.5))
                            .color(col_muted()),
                    );
                    if !stack_buttons {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            action = pending_buttons(
                                ui,
                                allow_ok,
                                deny_ok,
                                allow_tip,
                                deny_tip,
                                allow_shield.as_ref(),
                            );
                        });
                    }
                });
                if stack_buttons {
                    // Narrow window: the decision buttons get their own row
                    // instead of overlapping the application name and badge.
                    ui.horizontal(|ui| {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            action = pending_buttons(
                                ui,
                                allow_ok,
                                deny_ok,
                                allow_tip,
                                deny_tip,
                                allow_shield.as_ref(),
                            );
                        });
                    });
                }
                ui.add_space(2.0);
                ui.horizontal(|ui| {
                    draw_exe_icon(ui, &mut self.exe_icons, &ev.process, 38.0);
                    ui.add_space(2.0);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 2.0;
                        let w = ui.available_width().max(120.0);
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("Объект:").size(11.0).color(col_muted()));
                            let r = ui.add_sized(
                                [(w - 58.0).max(100.0), 18.0],
                                egui::Label::new(
                                    RichText::new(&ev.path).size(12.5).strong().color(col_text()),
                                )
                                .truncate(),
                            );
                            let _ = r.on_hover_text(&ev.path);
                        });
                        let app_line = if ev.process.trim().is_empty() {
                            "Приложение: процесс не определён (системный или сетевой запрос)"
                                .to_string()
                        } else {
                            format!("Приложение: {}", ev.process)
                        };
                        let r = ui.add_sized(
                            [w, 15.0],
                            egui::Label::new(RichText::new(&app_line).size(11.0).color(col_muted()))
                                .truncate(),
                        );
                        let _ = r.on_hover_text(&app_line);
                        let rl = match rule {
                            Some(r) => rule_ref(r.id, &r.name),
                            None => format!("Правило защиты № {} (удалено)", ev.rule_id),
                        };
                        let user = if ev.user_name.is_empty() {
                            "не определён".to_string()
                        } else {
                            ev.user_name.clone()
                        };
                        let meta = format!(
                            "Пользователь: {user}  ·  {} ({})  ·  {rl}  ·  {}",
                            operation_name(ev.operation),
                            access_mask_names(ev.access_mask),
                            time_full(ev.timestamp_ms)
                        );
                        let r = ui.add_sized(
                            [w, 15.0],
                            egui::Label::new(RichText::new(&meta).size(11.0).color(col_muted()))
                                .truncate(),
                        );
                        let tip = if ev.user_sid.is_empty() {
                            meta.clone()
                        } else {
                            format!("{meta}\nSID: {}", ev.user_sid)
                        };
                        let _ = r.on_hover_text(tip);
                    });
                });
            });
        action
    }

    /// Compact «Пропущенные уведомления» card on the Overview. Shows at most
    /// [`MISSED_COMPACT_ROWS`] latest items that left the notification window
    /// without a user decision (auto-closed denials, dismissed cards) with the
    /// same Allow / Keep blocked / Blacklist actions. When there are more, a
    /// button opens the full scrollable list modal; «Подробнее» opens it too.
    fn missed_card(&mut self, ui: &mut Ui) -> bool {
        let pending_ids: HashSet<i64> = self.snap.overview.pending.iter().map(|e| e.id).collect();
        let visible: Vec<NotifItem> = visible_missed(&self.missed, &pending_ids)
            .into_iter()
            .cloned()
            .collect();
        if visible.is_empty() {
            return false;
        }
        let total = visible.len();
        let can_manage = self.can_manage();
        let connected = self.snap.connected;
        let elevated_busy = self.notif_elevated.is_some();
        let pending_ops = self.missed_ops.clone();
        let shield = shield_texture(&mut self.exe_icons, ui.ctx());
        let icons = &mut self.exe_icons;
        let mut actions: Vec<(u64, NotifAction)> = Vec::new();
        let mut open_list = false;
        let mut focus: Option<u64> = None;
        Frame::NONE
            .fill(col_card())
            .stroke(Stroke::new(1.0, col_border()))
            .corner_radius(CornerRadius::same(4))
            .inner_margin(Margin::same(14))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    badge(
                        ui,
                        "Без решения",
                        col_vermilion_deep(),
                        col_vermilion_pale(),
                    );
                    ui.label(
                        RichText::new("Пропущенные уведомления")
                            .font(display_font(15.5))
                            .color(col_ink()),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if total > MISSED_COMPACT_ROWS
                            && ui
                                .add(ghost_button(&format!("Все пропущенные ({total})")))
                                .clicked()
                        {
                            open_list = true;
                        }
                        if elevated_busy {
                            ui.label(
                                RichText::new("Ожидание подтверждения администратора…")
                                    .size(10.5)
                                    .color(col_amber()),
                            );
                        } else {
                            ui.label(
                                RichText::new("Не успели решить — можно сделать это сейчас")
                                    .size(11.0)
                                    .color(col_muted()),
                            );
                        }
                    });
                });
                ui.add_space(8.0);
                for item in visible.iter().take(MISSED_COMPACT_ROWS) {
                    let ask = item.kind == NotifKind::Ask;
                    let (allow_ok, deny_ok, allow_tip, deny_tip) = notif_button_flags(
                        can_manage,
                        connected,
                        &item.process,
                        item.rule_mode,
                        ask,
                    );
                    let needs_admin = allow_ok
                        && notif_allow_needs_admin(
                            can_manage,
                            connected,
                            &item.process,
                            item.rule_mode,
                            ask,
                        );
                    let item_shield = if needs_admin { shield.clone() } else { None };
                    let busy = elevated_busy || pending_ops.values().any(|u| *u == item.uid);
                    let keep_ok = !ask || connected;
                    let mut more_clicked = false;
                    Frame::NONE
                        .fill(col_panel())
                        .stroke(Stroke::new(1.0, col_border()))
                        .corner_radius(CornerRadius::same(3))
                        .inner_margin(Margin::symmetric(12, 9))
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            let stack = ui.available_width() < 820.0;
                            if stack {
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 10.0;
                                    draw_exe_icon(ui, icons, &item.process, 38.0);
                                    ui.vertical(|ui| {
                                        ui.set_width(ui.available_width().max(160.0));
                                        more_clicked |= missed_item_text(ui, item, true);
                                    });
                                });
                                ui.add_space(4.0);
                                ui.horizontal(|ui| {
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        if let Some(a) = missed_action_buttons(
                                            ui,
                                            item,
                                            allow_ok,
                                            deny_ok,
                                            keep_ok,
                                            allow_tip,
                                            deny_tip,
                                            item_shield.as_ref(),
                                            busy,
                                        ) {
                                            actions.push((item.uid, a));
                                        }
                                    });
                                });
                            } else {
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 10.0;
                                    draw_exe_icon(ui, icons, &item.process, 38.0);
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        if let Some(a) = missed_action_buttons(
                                            ui,
                                            item,
                                            allow_ok,
                                            deny_ok,
                                            keep_ok,
                                            allow_tip,
                                            deny_tip,
                                            item_shield.as_ref(),
                                            busy,
                                        ) {
                                            actions.push((item.uid, a));
                                        }
                                        ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                                            ui.vertical(|ui| {
                                                ui.set_width(ui.available_width().max(160.0));
                                                more_clicked |= missed_item_text(ui, item, true);
                                            });
                                        });
                                    });
                                });
                            }
                        });
                    if more_clicked {
                        focus = Some(item.uid);
                    }
                    ui.add_space(6.0);
                }
            });
        if open_list {
            self.missed_open = true;
        }
        if let Some(uid) = focus {
            self.missed_open = true;
            self.missed_focus = Some(uid);
        }
        for (uid, action) in actions {
            self.apply_missed_action(uid, action);
        }
        true
    }

    /// Full scrollable list of missed notifications («Все пропущенные» /
    /// «Подробнее» on the Overview). Each item repeats the notification card's
    /// decision buttons and, unlike the compact row, its object checkboxes so
    /// Allow can be limited to selected paths. Actions are disabled while the
    /// elevated helper or an async service command for the item is in flight.
    fn show_missed_list(&mut self, ctx: &egui::Context) {
        if !self.missed_open {
            return;
        }
        let pending_ids: HashSet<i64> = self.snap.overview.pending.iter().map(|e| e.id).collect();
        let total = visible_missed(&self.missed, &pending_ids).len();
        let can_manage = self.can_manage();
        let connected = self.snap.connected;
        let elevated_busy = self.notif_elevated.is_some();
        let pending_ops = self.missed_ops.clone();
        let shield = shield_texture(&mut self.exe_icons, ctx);
        let mut focus = self.missed_focus.take();
        let mut actions: Vec<(u64, NotifAction)> = Vec::new();
        let mut close = false;
        let modal = {
            let missed = &mut self.missed;
            let icons = &mut self.exe_icons;
            egui::Modal::new(egui::Id::unique("fg_missed_list"))
                .frame(
                    Frame::NONE
                        .fill(col_card())
                        .stroke(Stroke::new(1.0, col_edge()))
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(Margin::same(18)),
                )
                .show(ctx, |ui| {
                    ui.set_width(700.0);
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        badge(ui, "Без решения", col_vermilion_deep(), col_vermilion_pale());
                        ui.label(
                            RichText::new("Пропущенные уведомления")
                                .font(display_font(17.5))
                                .color(col_ink()),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let x = egui::Button::new(RichText::new("✕").size(12.0).color(col_muted()))
                                .frame(false)
                                .corner_radius(CornerRadius::same(3))
                                .min_size(egui::vec2(22.0, 22.0));
                            if ui.add(x).clicked() {
                                close = true;
                            }
                            if total > 0 {
                                badge(ui, &format!("{total}"), col_muted(), col_neutral_bg());
                            }
                        });
                    });
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(
                            "Уведомления, которые закрылись или были пропущены без решения. Разрешение и чёрный список применяются к отмеченным объектам.",
                        )
                        .size(11.5)
                        .color(col_muted()),
                    );
                    hairline(ui);
                    ui.add_space(6.0);
                    if total == 0 {
                        ui.label(
                            RichText::new("Пропущенных уведомлений нет")
                                .size(12.5)
                                .color(col_text()),
                        );
                        ui.add_space(8.0);
                    } else {
                        ScrollArea::vertical()
                            .id_salt("fg_missed_list_scroll")
                            .max_height(440.0)
                            .auto_shrink([false, true])
                            .show(ui, |ui| {
                                ui.set_min_width(ui.available_width());
                                for item in missed
                                    .iter_mut()
                                    .filter(|m| !missed_hidden_by_pending(m, &pending_ids))
                                {
                                    let ask = item.kind == NotifKind::Ask;
                                    let busy = elevated_busy
                                        || pending_ops.values().any(|u| *u == item.uid);
                                    let (allow_ok, deny_ok, allow_tip, deny_tip) =
                                        notif_button_flags(
                                            can_manage,
                                            connected,
                                            &item.process,
                                            item.rule_mode,
                                            ask,
                                        );
                                    let needs_admin = allow_ok
                                        && notif_allow_needs_admin(
                                            can_manage,
                                            connected,
                                            &item.process,
                                            item.rule_mode,
                                            ask,
                                        );
                                    let item_shield =
                                        if needs_admin { shield.clone() } else { None };
                                    let keep_ok = !ask || connected;
                                    let inner = Frame::NONE
                                        .fill(col_panel())
                                        .stroke(Stroke::new(1.0, col_border()))
                                        .corner_radius(CornerRadius::same(3))
                                        .inner_margin(Margin::symmetric(12, 10))
                                        .show(ui, |ui| {
                                            ui.set_min_width(ui.available_width());
                                            ui.horizontal(|ui| {
                                                ui.spacing_mut().item_spacing.x = 10.0;
                                                draw_exe_icon(ui, icons, &item.process, 38.0);
                                                ui.vertical(|ui| {
                                                    ui.set_width(ui.available_width().max(160.0));
                                                    missed_item_text(ui, item, false);
                                                });
                                            });
                                            ui.add_space(5.0);
                                            ui.horizontal(|ui| {
                                                ui.label(
                                                    RichText::new(format!(
                                                        "ОБЪЕКТЫ ({})",
                                                        item.entries.len()
                                                    ))
                                                    .font(mono_font(9.0))
                                                    .color(col_faint()),
                                                );
                                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                                    let clear = ui
                                                        .add_enabled(
                                                            !busy,
                                                            egui::Label::new(
                                                                RichText::new("Снять")
                                                                    .size(10.5)
                                                                    .color(col_patina_deep()),
                                                            )
                                                            .sense(Sense::click()),
                                                        )
                                                        .on_hover_cursor(CursorIcon::PointingHand);
                                                    if clear.clicked() {
                                                        for e in item.entries.iter_mut() {
                                                            e.checked = false;
                                                        }
                                                    }
                                                    let all = ui
                                                        .add_enabled(
                                                            !busy,
                                                            egui::Label::new(
                                                                RichText::new("Все")
                                                                    .size(10.5)
                                                                    .color(col_patina_deep()),
                                                            )
                                                            .sense(Sense::click()),
                                                        )
                                                        .on_hover_cursor(CursorIcon::PointingHand);
                                                    if all.clicked() {
                                                        for e in item.entries.iter_mut() {
                                                            e.checked = true;
                                                        }
                                                    }
                                                });
                                            });
                                            ScrollArea::vertical()
                                                .id_salt(("fg_missed_entries", item.uid))
                                                .max_height(MISSED_ENTRIES_MAX_H)
                                                .min_scrolled_height(0.0)
                                                .auto_shrink([false, true])
                                                .show(ui, |ui| {
                                                    ui.spacing_mut().item_spacing.y = 2.0;
                                                    let w = ui.available_width();
                                                    for e in item.entries.iter_mut() {
                                                        ui.horizontal(|ui| {
                                                            ui.add_enabled(
                                                                !busy,
                                                                egui::Checkbox::new(
                                                                    &mut e.checked,
                                                                    "",
                                                                ),
                                                            );
                                                            let path_w = (w - 150.0).max(80.0);
                                                            let r = ui.add_sized(
                                                                [path_w, 16.0],
                                                                egui::Label::new(
                                                                    RichText::new(&e.path)
                                                                        .font(mono_font(11.0))
                                                                        .color(if e.checked {
                                                                            col_ink()
                                                                        } else {
                                                                            col_muted()
                                                                        }),
                                                                )
                                                                .truncate(),
                                                            );
                                                            let _ = r.on_hover_text(&e.path);
                                                            ui.label(
                                                                RichText::new(short_op_name(e.operation))
                                                                    .size(10.0)
                                                                    .color(col_faint()),
                                                            );
                                                            if e.count > 1 {
                                                                ui.label(
                                                                    RichText::new(format!("×{}", e.count))
                                                                        .font(mono_font(10.0))
                                                                        .color(col_muted()),
                                                                );
                                                            }
                                                        });
                                                    }
                                                });
                                            ui.add_space(6.0);
                                            ui.horizontal(|ui| {
                                                if busy {
                                                    ui.label(
                                                        RichText::new("Ожидание подтверждения…")
                                                            .size(10.5)
                                                            .color(col_muted()),
                                                    );
                                                }
                                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                                    if let Some(a) = missed_action_buttons(
                                                        ui,
                                                        item,
                                                        allow_ok,
                                                        deny_ok,
                                                        keep_ok,
                                                        allow_tip,
                                                        deny_tip,
                                                        item_shield.as_ref(),
                                                        busy,
                                                    ) {
                                                        actions.push((item.uid, a));
                                                    }
                                                });
                                            });
                                        });
                                    if focus == Some(item.uid) {
                                        ui.scroll_to_rect(inner.response.rect, Some(Align::Center));
                                        focus = None;
                                    }
                                    ui.add_space(6.0);
                                }
                            });
                    }
                    hairline(ui);
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        if ui.add(ghost_button("Закрыть")).clicked() {
                            close = true;
                        }
                    });
                })
        };
        if modal.should_close() || close {
            self.missed_open = false;
        }
        // Focus is a one-shot scroll request for the frame that opened the
        // modal; do not keep it for later frames.
        self.missed_focus = None;
        for (uid, action) in actions {
            self.apply_missed_action(uid, action);
        }
    }

    /// Frameless, always-on-top notification window at the bottom-right of
    /// the work area. It shows a stack (bottom-to-top) of cards: each card is
    /// one application/rule decision with a checkbox list of the protected
    /// objects it requested. Only cards that fit completely into the free
    /// work area are visible (2-3 depending on the screen height, never more
    /// than `NOTIF_MAX_VISIBLE`); the rest wait hidden in the queue and their
    /// auto-close countdown does not run until they are shown. Repeated
    /// events and new objects are merged into the existing card in place, so
    /// the window never flickers or re-animates while a program opens several
    /// files.
    ///
    /// The window is a deferred egui viewport: it is painted on its own
    /// render pass, so the main window's font atlas and textures are never
    /// touched re-entrantly (an immediate viewport corrupted them).
    fn show_notification_window(&mut self, ctx: &egui::Context) {
        self.poll_elevated_notif_action(ctx);
        let now = Instant::now();
        let vp_id = egui::ViewportId::from_hash_of("fg_notification");

        // 1. Drain checkbox toggles and button actions posted by the window.
        let (toggles, queued): (Vec<(u64, Option<String>, bool)>, Vec<(u64, NotifAction)>) = {
            let mut v = self.notif_view.lock().unwrap_or_else(|e| e.into_inner());
            (
                std::mem::take(&mut v.toggles),
                std::mem::take(&mut v.actions),
            )
        };
        for (uid, path, checked) in toggles {
            if let Some(n) = self
                .notifs
                .iter_mut()
                .find(|n| n.uid == uid && n.leaving.is_none())
            {
                match path {
                    Some(p) => {
                        if let Some(e) = n
                            .entries
                            .iter_mut()
                            .find(|e| e.path.eq_ignore_ascii_case(&p))
                        {
                            e.checked = checked;
                        }
                    }
                    None => {
                        for e in n.entries.iter_mut() {
                            e.checked = checked;
                        }
                    }
                }
            }
        }
        for (uid, act) in queued {
            if let Some(pos) = self
                .notifs
                .iter()
                .position(|n| n.uid == uid && n.leaving.is_none())
            {
                let item = self.notifs[pos].clone();
                match self.apply_notif_action(&item, act) {
                    NotifOutcome::Resolved | NotifOutcome::PendingOp(_) => {
                        self.notifs[pos].leaving = Some(now);
                        self.notifs[pos].resolved = true;
                    }
                    NotifOutcome::Dismissed => {
                        // Closed without a decision: slides out and then lands
                        // in the missed list.
                        self.notifs[pos].leaving = Some(now);
                    }
                    NotifOutcome::PendingElevation | NotifOutcome::Ignored => {}
                }
                ctx.request_repaint();
            }
        }

        // 2. Finish card slide-out animations. A card that leaves without a
        //    successful user decision (auto-closed denial or «Закрыть») is
        //    recorded in the missed-notification list; resolved cards are not.
        let mut idx = 0;
        while idx < self.notifs.len() {
            let expired = matches!(
                self.notifs[idx].leaving,
                Some(t) if now.saturating_duration_since(t) >= Duration::from_secs_f32(LEAVE_SECS)
            );
            if expired {
                let item = self.notifs.remove(idx);
                record_missed(&mut self.missed, item, &mut self.notif_uid);
            } else {
                idx += 1;
            }
        }

        // 3. Work area and visible stack. Cards are bottom-anchored: the first
        //    queue item sits in the bottom-right corner, additional cards are
        //    added upward while the whole stack (including the margins) fits
        //    into the work area, with at most `NOTIF_MAX_VISIBLE` cards at
        //    once. Cards that do not fit stay in the queue and are not drawn.
        let scale = ctx
            .input(|i| i.viewport().native_pixels_per_point)
            .unwrap_or_else(|| ctx.pixels_per_point())
            .max(0.5);
        let (wl, wt, wr, wb) = match winicons::work_area_physical() {
            Some(rc) => (
                rc.left as f32 / scale,
                rc.top as f32 / scale,
                rc.right as f32 / scale,
                rc.bottom as f32 / scale,
            ),
            None => {
                let m = ctx
                    .input(|i| i.viewport().monitor_size)
                    .unwrap_or(egui::vec2(1280.0, 720.0));
                (0.0, 0.0, m.x, m.y)
            }
        };
        let available_h = (wb - wt - NOTIF_MARGIN * 2.0).max(120.0);
        let heights: Vec<f32> = self.notifs.iter().map(notif_card_height).collect();
        let visible_count = notif_fit_count(&heights, available_h);
        let total_h = notif_stack_height(&heights, visible_count);

        // 4. Plain denials are informational and close automatically after
        //    `NOTIF_AUTO_CLOSE_SECS` of *visible* time: once their lifetime is
        //    over they start the same short slide-out as a clicked card and
        //    are removed after `LEAVE_SECS`. Queued cards and cards pushed
        //    out of the visible stack are paused, so hidden notifications
        //    never expire unseen. The countdown also pauses while the pointer
        //    is over the notification window/card (reported by the deferred
        //    viewport) or while the user is idle at the PC (Win32 last-input
        //    time), and resumes from the exact remainder when they return.
        //    Ask cards never expire on their own: they stay until the user
        //    decides or the prompt is resolved elsewhere.
        let hovered = {
            let v = self.notif_view.lock().unwrap_or_else(|e| e.into_inner());
            v.hovered
        };
        let paused = notif_countdown_paused(hovered, current_input_idle_ms());
        advance_notif_visibility(&mut self.notifs, visible_count, now, paused);

        let visible_cards: Vec<NotifItem> = self.notifs[..visible_count].to_vec();
        let waiting = self.notifs.len().saturating_sub(visible_count);
        if visible_cards.is_empty() {
            // Not calling show_viewport_deferred this pass marks the child
            // viewport unused, so egui closes its native window.
            let mut v = self.notif_view.lock().unwrap_or_else(|e| e.into_inner());
            v.shared.cards.clear();
            v.shared.waiting = 0;
            v.shared.total_h = 0.0;
            v.actions.clear();
            v.toggles.clear();
            v.hovered = false;
            self.notif_enter = None;
            self.notif_last_x = None;
            self.notif_last_h = None;
            return;
        }

        // 5. Window geometry: bottom-right anchored, slide-in from the edge.
        if self.notif_enter.is_none() {
            self.notif_enter = Some(now);
            self.notif_last_x = None;
        }
        let enter_start = self.notif_enter.unwrap_or(now);
        let t =
            (now.saturating_duration_since(enter_start).as_secs_f32() / ENTER_SECS).clamp(0.0, 1.0);
        let animating = t < 1.0;
        let final_x = (wr - NOTIF_W - NOTIF_MARGIN).max(wl + 4.0);
        let final_top = (wb - total_h - NOTIF_MARGIN).max(wt + 4.0);
        let hidden_x = wr + 16.0;
        let ease_out = 1.0 - (1.0 - t).powi(3);
        let x = hidden_x + (final_x - hidden_x) * ease_out;
        let has_leaving = self.notifs.iter().any(|n| n.leaving.is_some());

        // 6. Publish the stack to the deferred viewport only when it changed.
        let (can_manage, connected) = (self.can_manage(), self.snap.connected);
        let published_changed = {
            let mut v = self.notif_view.lock().unwrap_or_else(|e| e.into_inner());
            let sh = &mut v.shared;
            let changed = sh.cards != visible_cards
                || sh.waiting != waiting
                || (sh.total_h - total_h).abs() > 0.01
                || sh.can_manage != can_manage
                || sh.connected != connected;
            if changed {
                sh.cards = visible_cards;
                sh.waiting = waiting;
                sh.total_h = total_h;
                sh.can_manage = can_manage;
                sh.connected = connected;
            }
            changed
        };

        // 7. Position / resize the native window when needed.
        let size_changed = self
            .notif_last_h
            .map(|h| (h - total_h).abs() > 0.5)
            .unwrap_or(true);
        let pos_changed = self
            .notif_last_x
            .map(|lx| (lx - x).abs() > 0.2)
            .unwrap_or(true)
            || size_changed;
        let builder = egui::ViewportBuilder::default()
            .with_title("FileGuard — уведомление")
            .with_decorations(false)
            .with_resizable(false)
            .with_transparent(true)
            .with_always_on_top()
            .with_taskbar(false)
            .with_active(false)
            .with_inner_size([NOTIF_W, total_h])
            .with_position([x, final_top]);
        if size_changed {
            ctx.send_viewport_cmd_to(
                vp_id,
                ViewportCommand::InnerSize(egui::vec2(NOTIF_W, total_h)),
            );
        }
        if pos_changed {
            ctx.send_viewport_cmd_to(
                vp_id,
                ViewportCommand::OuterPosition(egui::pos2(x, final_top)),
            );
        }
        self.notif_last_x = Some(x);
        self.notif_last_h = Some(total_h);

        // 8. Register the deferred viewport. It renders the published stack,
        //    keeps checkbox state in `shared.cards`, and posts toggles/actions
        //    back to the main viewport.
        let state = Arc::clone(&self.notif_view);
        ctx.show_viewport_deferred(vp_id, builder, move |ui, _class| {
            let mut view = state.lock().unwrap_or_else(|e| e.into_inner());
            if view.shared.cards.is_empty() {
                view.hovered = false;
                drop(view);
                return;
            }
            // Pointer hover pauses the auto-close countdown in the root
            // viewport; hover changes repaint the root immediately. The root
            // stays in charge of click and checkbox feedback.
            let mut root_dirty = false;
            let NotifView {
                shared,
                icons,
                actions,
                toggles,
                hovered,
            } = &mut *view;
            let total_h = shared.total_h;
            let waiting = shared.waiting;
            let can_manage = shared.can_manage;
            let connected = shared.connected;
            let cards = &mut shared.cards;
            let now_cb = Instant::now();
            let clip = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(NOTIF_W, total_h));
            // Hovering anywhere over the card stack (viewport bounds) pauses
            // the countdown until the pointer leaves or the user comes back.
            let hovered_now = ui
                .ctx()
                .input(|i| i.pointer.hover_pos().map_or(false, |p| clip.contains(p)));
            if *hovered != hovered_now {
                *hovered = hovered_now;
                root_dirty = true;
            }
            egui::CentralPanel::default()
                .frame(
                    Frame::NONE
                        .fill(Color32::TRANSPARENT)
                        .inner_margin(Margin::same(0)),
                )
                .show(ui, |ui| {
                    ui.set_clip_rect(clip);
                    // Card rectangles, bottom-to-top (index 0 is the bottom card).
                    let mut rects: Vec<egui::Rect> = Vec::with_capacity(cards.len());
                    let mut y_bottom = total_h;
                    for card in cards.iter() {
                        let h = notif_card_height(card);
                        let y_top = y_bottom - h;
                        rects.push(egui::Rect::from_min_max(
                            egui::pos2(0.0, y_top),
                            egui::pos2(NOTIF_W, y_bottom),
                        ));
                        y_bottom = y_top - NOTIF_GAP;
                    }
                    // Non-leaving cards first, leaving cards on top.
                    for pass in 0..2 {
                        for i in 0..cards.len() {
                            let leaving_p = cards[i].leaving.map(|s| {
                                (now_cb.saturating_duration_since(s).as_secs_f32() / LEAVE_SECS)
                                    .clamp(0.0, 1.0)
                            });
                            if (pass == 0 && leaving_p.is_some())
                                || (pass == 1 && leaving_p.is_none())
                            {
                                continue;
                            }
                            let rect = rects[i];
                            let card = &mut cards[i];
                            let mut card_toggles: Vec<(Option<String>, bool)> = Vec::new();
                            let mut card_action: Option<NotifAction> = None;
                            if let Some(p) = leaving_p {
                                // Slide out to the right and fade.
                                let shifted = rect.translate(egui::vec2(24.0 + p * 48.0, 0.0));
                                ui.scope_builder(egui::UiBuilder::new().max_rect(shifted), |ui| {
                                    ui.set_clip_rect(clip);
                                    ui.multiply_opacity((1.0 - p).clamp(0.0, 1.0));
                                    let mut dummy = Vec::new();
                                    let _ = draw_notification_card(
                                        ui, card, 0, false, false, can_manage, connected, icons,
                                        &mut dummy,
                                    );
                                });
                            } else {
                                ui.scope_builder(egui::UiBuilder::new().max_rect(rect), |ui| {
                                    ui.set_clip_rect(clip);
                                    card_action = draw_notification_card(
                                        ui,
                                        card,
                                        waiting,
                                        i == 0,
                                        true,
                                        can_manage,
                                        connected,
                                        icons,
                                        &mut card_toggles,
                                    );
                                });
                            }
                            if let Some(a) = card_action {
                                actions.push((card.uid, a));
                            }
                            for (path, checked) in card_toggles {
                                toggles.push((card.uid, path, checked));
                            }
                        }
                    }
                });
            if !toggles.is_empty() || !actions.is_empty() {
                root_dirty = true;
            }
            drop(view);
            if root_dirty {
                ui.ctx().request_repaint_of(egui::ViewportId::ROOT);
            }
        });

        // 9. Keep both viewports painting while the slide-in/out or geometry
        //    is animating; publish fresh data to the child when it changed.
        //    Plain denials also need a periodic repaint so their visible
        //    countdown ticks and the card closes on time (without spinning at
        //    the full frame rate while a card just sits there). While paused
        //    (hover or idle) the same tick re-checks the hover state and the
        //    system idle time, and the child keeps repainting so it can report
        //    the mouse leaving the card promptly.
        let countdown_running = self
            .notifs
            .iter()
            .take(visible_count)
            .any(|n| n.kind == NotifKind::Denied && n.leaving.is_none());
        if published_changed
            || animating
            || has_leaving
            || size_changed
            || pos_changed
            || (countdown_running && paused)
        {
            ctx.request_repaint_of(vp_id);
        }
        if animating || has_leaving {
            ctx.request_repaint();
        } else if countdown_running {
            ctx.request_repaint_after(Duration::from_millis(200));
        }
    }

    /// Renders the add/edit rule form: header, tab strip, scrollable tab
    /// body, error banner, summary and footer. Used by the separate elevated
    /// rule-editor window. Returns `(save_requested, cancel_requested)`.
    fn editor_body(
        &mut self,
        ui: &mut Ui,
        ed: &mut RuleEditor,
        max_scroll_height: f32,
    ) -> (bool, bool) {
        let shield = shield_texture(&mut self.exe_icons, ui.ctx());
        let elevated_now = is_process_elevated();
        let can_save = self.snap.connected && ed.pending_op.is_none();
        let is_new = matches!(ed.kind, EditorKind::New);
        let mut save = false;
        let mut cancel = false;
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 10.0;
            draw_logo(ui, 34.0);
            ui.label(
                RichText::new(if is_new {
                    "Новое правило защиты"
                } else {
                    "Редактирование правила защиты"
                })
                .font(display_font(20.0))
                .color(col_ink()),
            );
            if !is_new {
                if let EditorKind::Edit(id) = ed.kind {
                    badge(ui, &format!("ID {id}"), col_muted(), col_neutral_bg());
                }
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(
                    RichText::new(format!(
                        "Объектов: {} · Приложений: {} · Исключений: {}",
                        ed.rule.paths.len(),
                        ed.rule.processes.len(),
                        ed.rule.exceptions.len()
                    ))
                    .size(11.5)
                    .color(col_muted()),
                );
            });
        });
        ui.add_space(8.0);

        // Tab strip stays outside the scroll area: every section of
        // the editor is visible at once and nothing is hidden below
        // the fold.
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = egui::vec2(7.0, 6.0);
            for t in EditorTab::ALL {
                let label = match t {
                    EditorTab::General => t.title().to_string(),
                    EditorTab::Objects => format!("{} ({})", t.title(), ed.rule.paths.len()),
                    EditorTab::Apps => format!(
                        "{} ({})",
                        t.title(),
                        ed.rule.processes.len() + ed.rule.processes_deny.len() + ed.rule.exceptions.len()
                    ),
                };
                if tab_button(ui, &label, ed.tab == t).clicked() {
                    ed.tab = t;
                    ed.error = None;
                }
            }
        });
        hairline(ui);

        ScrollArea::vertical()
            .id_salt("fg_editor_scroll")
            .max_height(max_scroll_height)
            .auto_shrink([false, true])
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width() - 12.0);

                match ed.tab {
                    EditorTab::General => {
                        // ---- name
                        ui.label(RichText::new("Название правила").size(12.5).color(col_muted()));
                        ui.add(egui::TextEdit::singleline(&mut ed.rule.name).hint_text("например, «Секретные документы»").desired_width(f32::INFINITY));
                        ui.add_space(10.0);

                        // ---- mode: one card per mode answering in plain
                        // words "who is allowed and who is blocked".
                        ui.label(RichText::new("Режим доступа — кому разрешён доступ к объектам правила").size(12.5).color(col_muted()));
                        ui.add_space(3.0);
                        editor_mode_cards(ui, ed, "editor_mode_card");
                        ui.add_space(6.0);

                        // ---- operations
                        ui.label(RichText::new("Операции, на которые действует правило").size(12.5).color(col_muted()));
                        ui.add_space(2.0);
                        ui.horizontal_wrapped(|ui| {
                            for (bit, name) in ACCESS_ITEMS {
                                let mut on = ed.rule.access_mask & bit != 0;
                                if ui.checkbox(&mut on, name).changed() {
                                    if on {
                                        ed.rule.access_mask |= bit;
                                        if bit == FG_ACCESS_READ {
                                            ed.rule.access_mask |= FG_ACCESS_LIST_DIR;
                                        }
                                    } else {
                                        ed.rule.access_mask &= !bit;
                                        if bit == FG_ACCESS_READ {
                                            ed.rule.access_mask &= !FG_ACCESS_LIST_DIR;
                                        }
                                    }
                                }
                            }
                        });
                        ui.horizontal(|ui| {
                            if ui.small_button("Все операции").clicked() {
                                ed.rule.access_mask = FG_ACCESS_ALL;
                            }
                            if ui.small_button("Снять все").clicked() {
                                ed.rule.access_mask = 0;
                            }
                            ui.label(
                                RichText::new(format!(
                                    "Действует на: {}",
                                    access_mask_names(ed.rule.access_mask)
                                ))
                                .size(11.5)
                                .color(col_muted()),
                            );
                        });
                        ui.label(
                            RichText::new("«Чтение и просмотр папок» также запрещает просматривать список файлов в папке (листинг каталога).")
                                .size(11.0)
                                .color(col_faint()),
                        );
                        ui.add_space(8.0);

                        // ---- scope flags
                        ui.horizontal(|ui| {
                            if ui
                                .checkbox(&mut ed.rule.recursive, "Рекурсивно (папка и всё вложенное)")
                                .changed()
                                && !ed.rule.recursive
                            {
                                editor_prune_exceptions(ed);
                            }
                            ui.add_space(14.0);
                            ui.checkbox(&mut ed.rule.enabled, "Правило включено");
                        });
                        ui.add_space(10.0);
                        Frame::NONE
                            .fill(col_panel())
                            .stroke(Stroke::new(1.0, col_border()))
                            .corner_radius(CornerRadius::same(3))
                            .inner_margin(Margin::symmetric(10, 8))
                            .show(ui, |ui| {
                                ui.set_min_width(ui.available_width());
                                ui.label(
                                    RichText::new(format!(
                                        "Итог: режим «{}» · объектов — {}, приложений — {}, исключений — {}.",
                                        mode_name(ed.rule.mode),
                                        ed.rule.paths.len(),
                                        ed.rule.processes.len(),
                                        ed.rule.exceptions.len()
                                    ))
                                    .size(12.0)
                                    .color(col_text()),
                                );
                                ui.label(
                                    RichText::new("Объекты, приложения и исключения настраиваются на вкладках выше.")
                                        .size(11.5)
                                        .color(col_muted()),
                                );
                            });
                    }
                    EditorTab::Objects => {
                        // ---- paths
                        ui.label(RichText::new("Защищаемые объекты").size(13.5).strong().color(col_text()));
                        ui.label(RichText::new("Файлы, папки и диски, к которым применяется правило. Приложения и исключения настраиваются на вкладке «Приложения и исключения».").size(11.5).color(col_muted()));
                        ui.add_space(6.0);
                        if ed.rule.paths.is_empty() {
                            Frame::NONE
                                .fill(col_amber_pale())
                                .stroke(Stroke::new(1.0, fade_color(col_amber(), 0.45)))
                                .corner_radius(CornerRadius::same(3))
                                .inner_margin(Margin::symmetric(10, 7))
                                .show(ui, |ui| {
                                    ui.set_min_width(ui.available_width());
                                    ui.label(RichText::new("Пути пока не добавлены — добавьте хотя бы один файл, папку или диск.").size(12.0).color(col_amber()));
                                });
                            ui.add_space(4.0);
                        }
                        let editor_paths = ed.rule.paths.clone();
                        let mut remove_path: Option<usize> = None;
                        for (i, p) in editor_paths.iter().enumerate() {
                            let (kfg, kbg) = kind_color(&p.kind);
                            Frame::NONE
                                .fill(col_panel())
                                .stroke(Stroke::new(1.0, col_border()))
                                .corner_radius(CornerRadius::same(4))
                                .inner_margin(Margin::symmetric(10, 7))
                                .show(ui, |ui| {
                                    ui.set_min_width(ui.available_width());
                                    ui.horizontal(|ui| {
                                        badge(ui, kind_name(&p.kind), kfg, kbg);
                                        let w = (ui.available_width() - 78.0).max(80.0);
                                        let r = ui.add_sized(
                                            [w, 18.0],
                                            egui::Label::new(RichText::new(&p.path).size(12.5).color(col_text()))
                                                .truncate(),
                                        );
                                        let _ = r.on_hover_text(&p.path);
                                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                            if ui.small_button("Удалить").clicked() {
                                                remove_path = Some(i);
                                            }
                                        });
                                    });
                                });
                            ui.add_space(4.0);
                        }
                        if let Some(i) = remove_path {
                            ed.rule.paths.remove(i);
                            editor_prune_exceptions(ed);
                            ed.error = None;
                        }
                        ui.add_space(6.0);
                        ui.horizontal_wrapped(|ui| {
                            if ui.add(ghost_button("Выбрать файлы...")).clicked() {
                                if let Some(paths) = rfd::FileDialog::new()
                                    .set_title("Выберите один или несколько файлов для защиты")
                                    .pick_files()
                                {
                                    let mut errs = Vec::new();
                                    for p in paths {
                                        if !editor_add_path(ed, &p.to_string_lossy(), "file") {
                                            if let Some(e) = ed.error.take() {
                                                errs.push(e);
                                            }
                                        }
                                    }
                                    if !errs.is_empty() {
                                        ed.error = Some(errs.join("; "));
                                    }
                                }
                            }
                            if ui.add(ghost_button("Выбрать папки...")).clicked() {
                                if let Some(paths) = rfd::FileDialog::new()
                                    .set_title("Выберите одну или несколько папок для защиты")
                                    .pick_folders()
                                {
                                    let mut errs = Vec::new();
                                    for p in paths {
                                        if !editor_add_path(ed, &p.to_string_lossy(), "folder") {
                                            if let Some(e) = ed.error.take() {
                                                errs.push(e);
                                            }
                                        }
                                    }
                                    if !errs.is_empty() {
                                        ed.error = Some(errs.join("; "));
                                    }
                                }
                            }
                        });
                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            egui::ComboBox::from_id_salt("editor_manual_kind")
                                .width(92.0)
                                .selected_text(kind_name(&ed.manual_kind))
                                .show_ui(ui, |ui| {
                                    ui.selectable_value(&mut ed.manual_kind, "file".to_string(), "Файл");
                                    ui.selectable_value(&mut ed.manual_kind, "folder".to_string(), "Папка");
                                    ui.selectable_value(&mut ed.manual_kind, "disk".to_string(), "Диск");
                                });
                            ui.add(
                                egui::TextEdit::singleline(&mut ed.manual_path)
                                    .hint_text("C:\\Папка, C:\\file.txt или E:\\")
                                    .desired_width(340.0),
                            );
                            if ui.button("Добавить путь").clicked() {
                                let raw = ed.manual_path.clone();
                                let kind = ed.manual_kind.clone();
                                if editor_add_path(ed, &raw, &kind) {
                                    ed.manual_path.clear();
                                }
                            }
                        });
                        ui.add_space(10.0);
                        Frame::NONE
                            .fill(col_panel())
                            .stroke(Stroke::new(1.0, col_border()))
                            .corner_radius(CornerRadius::same(3))
                            .inner_margin(Margin::symmetric(10, 7))
                            .show(ui, |ui| {
                                ui.set_min_width(ui.available_width());
                                ui.label(
                                    RichText::new(if ed.rule.recursive {
                                        "Рекурсивно: правило действует на саму папку и все вложенные файлы и папки."
                                    } else {
                                        "Без вложенности: правило действует только на указанные объекты, вложенные файлы не защищены."
                                    })
                                    .size(11.5)
                                    .color(col_muted()),
                                );
                            });
                    }
                    EditorTab::Apps => {
                        // ---- what the lists mean in the current mode
                        let banner = match ed.rule.mode {
                            FG_MODE_DENY_ALL => "Режим «Запретить всем»: доступ запрещён всем приложениям. Открыть доступ конкретному приложению к конкретному объекту можно только исключением — добавьте его в разделе «Исключения» ниже.",
                            FG_MODE_ALLOW_LISTED | FG_MODE_TRUSTED_ONLY => "Режим «Разрешить только приложениям из списка»: приложения из основного списка получают доступ ко всему правилу, всем остальным доступ запрещён. Исключения ниже точечно разрешают отдельным приложениям отдельные объекты.",
                            FG_MODE_DENY_LISTED => "Режим «Запретить приложениям из списка»: приложения из основного списка не имеют доступа, всем остальным доступ разрешён. Исключения ниже возвращают доступ отдельным приложениям к отдельным объектам.",
                            FG_MODE_ASK => "Режим «Спрашивать при каждом доступе»: приложения из основного списка получают доступ сразу, у остальных доступ блокируется с уведомлением и кнопкой «Разрешить».",
                            _ => "",
                        };
                        Frame::NONE
                            .fill(col_gold_pale())
                            .stroke(Stroke::new(1.0, fade_color(col_gold_deep(), 0.35)))
                            .corner_radius(CornerRadius::same(3))
                            .inner_margin(Margin::symmetric(10, 7))
                            .show(ui, |ui| {
                                ui.set_min_width(ui.available_width());
                                ui.label(RichText::new(banner).size(12.0).color(col_ink()));
                            });
                        ui.add_space(8.0);

                        // ---- main process list (modes other than deny-all)
                        if ed.rule.mode != FG_MODE_DENY_ALL {
                            let (list_title, hint) = match ed.rule.mode {
                                FG_MODE_ALLOW_LISTED | FG_MODE_TRUSTED_ONLY => (
                                    "Основной список: приложениям разрешён доступ ко всему правилу",
                                    "Добавьте приложения, которым можно работать с объектами правила. Остальным приложениям доступ запрещён.",
                                ),
                                FG_MODE_DENY_LISTED => (
                                    "Основной список: приложениям доступ запрещён",
                                    "Добавьте приложения, которым нельзя работать с объектами правила. Всем остальным приложениям доступ разрешён.",
                                ),
                                _ => (
                                    "Основной список: приложения с доступом без запроса",
                                    "Приложения из списка работают без вопросов; для остальных показывается уведомление с кнопкой «Разрешить».",
                                ),
                            };
                            ui.label(RichText::new(list_title).size(13.5).strong().color(col_text()));
                            ui.label(RichText::new(hint).size(11.5).color(col_muted()));
                            ui.add_space(5.0);
                            let (access, afg, abg) = process_access_right(ed.rule.mode);
                            let procs = ed.rule.processes.clone();
                            if procs.is_empty() {
                                Frame::NONE
                                    .fill(col_panel())
                                    .stroke(Stroke::new(1.0, col_border()))
                                    .corner_radius(CornerRadius::same(4))
                                    .inner_margin(Margin::symmetric(10, 7))
                                    .show(ui, |ui| {
                                        ui.set_min_width(ui.available_width());
                                        ui.label(RichText::new("Список пуст").size(12.0).color(col_muted()));
                                    });
                            }
                            let mut remove_proc: Option<usize> = None;
                            for (i, p) in procs.iter().enumerate() {
                                Frame::NONE
                                    .fill(col_panel())
                                    .stroke(Stroke::new(1.0, col_border()))
                                    .corner_radius(CornerRadius::same(4))
                                    .inner_margin(Margin::symmetric(10, 6))
                                    .show(ui, |ui| {
                                        ui.set_min_width(ui.available_width());
                                        ui.horizontal(|ui| {
                                            draw_exe_icon(
                                                ui,
                                                &mut self.exe_icons,
                                                &resolve_process_icon_path(p),
                                                24.0,
                                            );
                                            let w = (ui.available_width() - 160.0).max(80.0);
                                            let r = ui.add_sized(
                                                [w, 18.0],
                                                egui::Label::new(RichText::new(p).size(12.5).color(col_text()))
                                                    .truncate(),
                                            );
                                            let _ = r.on_hover_text(p);
                                            badge(ui, access, afg, abg);
                                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                                if ui.small_button("Убрать").clicked() {
                                                    remove_proc = Some(i);
                                                }
                                            });
                                        });
                                    });
                                ui.add_space(4.0);
                            }
                            if let Some(i) = remove_proc {
                                ed.rule.processes.remove(i);
                                ed.error = None;
                            }
                            ui.add_space(5.0);
                            ui.horizontal_wrapped(|ui| {
                                ui.add(
                                    egui::TextEdit::singleline(&mut ed.new_process)
                                        .hint_text("cmd.exe или C:\\Program Files\\App\\app.exe")
                                        .desired_width(340.0),
                                );
                                if ui.button("Добавить приложение").clicked() {
                                    let raw = ed.new_process.clone();
                                    if editor_add_process(ed, &raw) {
                                        ed.new_process.clear();
                                    }
                                }
                                if ui.add(ghost_button("Выбрать программы...")).clicked() {
                                    if let Some(paths) = rfd::FileDialog::new()
                                        .set_title("Выберите одно или несколько приложений (.exe)")
                                        .add_filter("Приложения", &["exe"])
                                        .pick_files()
                                    {
                                        let mut errs = Vec::new();
                                        for p in paths {
                                            if !editor_add_process(ed, &p.to_string_lossy()) {
                                                if let Some(e) = ed.error.take() {
                                                    errs.push(e);
                                                }
                                            }
                                        }
                                        if errs.is_empty() {
                                            ed.error = None;
                                        } else {
                                            ed.error = Some(errs.join("; "));
                                        }
                                    }
                                }
                            });
                            ui.add_space(10.0);
                        }

                        // ---- explicit deny list
                        if !ed.rule.processes_deny.is_empty() {
                            ui.label(RichText::new("Чёрный список: доступ запрещён всегда").size(13.5).strong().color(col_text()));
                            ui.label(RichText::new("Эти приложения не получают доступ ни при каком режиме и ни по каким исключениям.").size(11.5).color(col_muted()));
                            ui.add_space(5.0);
                            let deny = ed.rule.processes_deny.clone();
                            let mut remove_deny: Option<usize> = None;
                            for (i, p) in deny.iter().enumerate() {
                                Frame::NONE
                                    .fill(col_panel())
                                    .stroke(Stroke::new(1.0, col_border()))
                                    .corner_radius(CornerRadius::same(4))
                                    .inner_margin(Margin::symmetric(10, 6))
                                    .show(ui, |ui| {
                                        ui.set_min_width(ui.available_width());
                                        ui.horizontal(|ui| {
                                            draw_exe_icon(
                                                ui,
                                                &mut self.exe_icons,
                                                &resolve_process_icon_path(p),
                                                24.0,
                                            );
                                            let w = (ui.available_width() - 240.0).max(80.0);
                                            let r = ui.add_sized(
                                                [w, 18.0],
                                                egui::Label::new(RichText::new(p).size(12.5).color(col_text()))
                                                    .truncate(),
                                            );
                                            let _ = r.on_hover_text(p);
                                            badge(ui, "Доступ запрещён", col_vermilion_deep(), col_vermilion_pale());
                                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                                if ui.small_button("Убрать").clicked() {
                                                    remove_deny = Some(i);
                                                }
                                            });
                                        });
                                    });
                                ui.add_space(4.0);
                            }
                            if let Some(i) = remove_deny {
                                ed.rule.processes_deny.remove(i);
                                ed.error = None;
                            }
                            ui.add_space(10.0);
                        }

                        // ---- exceptions: application + object
                        ui.label(RichText::new("Исключения: приложение + объект").size(13.5).strong().color(col_text()));
                        ui.label(
                            RichText::new("Исключение разрешает указанному приложению доступ к выбранному объекту, даже если режим или списки правила его запрещают. Работает во всех режимах, включая «Запретить всем». Чёрный список сильнее исключений.")
                                .size(11.5)
                                .color(col_muted()),
                        );
                        ui.add_space(6.0);

                        let excs = ed.rule.exceptions.clone();
                        let mut groups: Vec<(String, Vec<(usize, String)>)> = Vec::new();
                        for (idx, ex) in excs.iter().enumerate() {
                            if let Some(g) = groups.iter_mut().find(|(p, _)| editor_proc_overlap(p, &ex.process)) {
                                g.1.push((idx, ex.path.clone()));
                            } else {
                                groups.push((ex.process.clone(), vec![(idx, ex.path.clone())]));
                            }
                        }
                        if groups.is_empty() {
                            Frame::NONE
                                .fill(col_panel())
                                .stroke(Stroke::new(1.0, col_border()))
                                .corner_radius(CornerRadius::same(4))
                                .inner_margin(Margin::symmetric(10, 7))
                                .show(ui, |ui| {
                                    ui.set_min_width(ui.available_width());
                                    ui.label(RichText::new("Исключений пока нет.").size(12.0).color(col_muted()));
                                });
                            ui.add_space(4.0);
                        }
                        let mut remove_exc: Option<usize> = None;
                        let mut remove_group: Option<String> = None;
                        for (proc_name, items) in &groups {
                            Frame::NONE
                                .fill(col_panel())
                                .stroke(Stroke::new(1.0, col_border()))
                                .corner_radius(CornerRadius::same(4))
                                .inner_margin(Margin::symmetric(10, 7))
                                .show(ui, |ui| {
                                    ui.set_min_width(ui.available_width());
                                    ui.horizontal(|ui| {
                                        draw_exe_icon(
                                            ui,
                                            &mut self.exe_icons,
                                            &resolve_process_icon_path(proc_name),
                                            24.0,
                                        );
                                        let w = (ui.available_width() - 300.0).max(80.0);
                                        let r = ui.add_sized(
                                            [w, 18.0],
                                            egui::Label::new(
                                                RichText::new(proc_name).size(12.5).strong().color(col_text()),
                                            )
                                            .truncate(),
                                        );
                                        let _ = r.on_hover_text(proc_name);
                                        badge(ui, "Доступ разрешён", col_patina_deep(), col_patina_pale());
                                        ui.label(
                                            RichText::new(format!("объектов: {}", items.len()))
                                                .size(11.5)
                                                .color(col_muted()),
                                        );
                                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                            if ui.small_button("Убрать приложение").clicked() {
                                                remove_group = Some(proc_name.clone());
                                            }
                                        });
                                    });
                                    ui.add_space(3.0);
                                    for (idx, path) in items {
                                        ui.horizontal(|ui| {
                                            ui.add_space(22.0);
                                            let w = (ui.available_width() - 90.0).max(80.0);
                                            let r = ui.add_sized(
                                                [w, 18.0],
                                                egui::Label::new(
                                                    RichText::new(path).size(12.0).color(col_text()).monospace(),
                                                )
                                                .truncate(),
                                            );
                                            let _ = r.on_hover_text(path);
                                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                                if ui
                                                    .small_button("Убрать")
                                                    .on_hover_text("Убрать объект из исключения")
                                                    .clicked()
                                                {
                                                    remove_exc = Some(*idx);
                                                }
                                            });
                                        });
                                    }
                                });
                            ui.add_space(4.0);
                        }
                        if let Some(idx) = remove_exc {
                            if idx < ed.rule.exceptions.len() {
                                ed.rule.exceptions.remove(idx);
                            }
                            ed.error = None;
                        } else if let Some(proc_name) = remove_group {
                            ed.rule.exceptions.retain(|ex| !editor_proc_overlap(&ex.process, &proc_name));
                            ed.error = None;
                        }

                        ui.add_space(8.0);
                        Frame::NONE
                            .fill(col_panel())
                            .stroke(Stroke::new(1.0, col_border()))
                            .corner_radius(CornerRadius::same(4))
                            .inner_margin(Margin::symmetric(12, 10))
                            .show(ui, |ui| {
                                ui.set_min_width(ui.available_width());
                                ui.label(RichText::new("Добавить исключение").size(13.0).strong().color(col_text()));
                                ui.add_space(4.0);
                                let all_paths = ed.rule.paths.clone();
                                ui.label(RichText::new(format!("1. Объекты — отмечено: {}", ed.grant_paths.len())).size(12.5).color(col_muted()));
                                if all_paths.is_empty() {
                                    ui.label(RichText::new("Сначала добавьте защищаемые объекты на вкладке «Объекты».").size(12.0).color(col_amber()));
                                } else {
                                    for p in &all_paths {
                                        let mut on = ed.grant_paths.iter().any(|g| g.eq_ignore_ascii_case(&p.path));
                                        let label = format!("{}  ({})", p.path, kind_name(&p.kind));
                                        if ui.checkbox(&mut on, RichText::new(label).size(12.0)).changed() {
                                            if on {
                                                ed.grant_paths.push(p.path.clone());
                                            } else {
                                                ed.grant_paths.retain(|g| !g.eq_ignore_ascii_case(&p.path));
                                            }
                                        }
                                    }
                                    ui.horizontal(|ui| {
                                        if ui.small_button("Отметить все объекты").clicked() {
                                            ed.grant_paths = all_paths.iter().map(|p| p.path.clone()).collect();
                                        }
                                        if ui.small_button("Снять отметку").clicked() {
                                            ed.grant_paths.clear();
                                        }
                                    });
                                }
                                ui.add_space(6.0);
                                ui.label(RichText::new(format!("2. Приложения — выбрано: {}", ed.grant_processes.len())).size(12.5).color(col_muted()));
                                let selected_procs = ed.grant_processes.clone();
                                if selected_procs.is_empty() {
                                    ui.label(RichText::new("Приложения пока не выбраны").size(12.0).color(col_muted()));
                                }
                                let mut remove_grant: Option<usize> = None;
                                for (i, p) in selected_procs.iter().enumerate() {
                                    ui.horizontal(|ui| {
                                        draw_exe_icon(
                                            ui,
                                            &mut self.exe_icons,
                                            &resolve_process_icon_path(p),
                                            22.0,
                                        );
                                        ui.label(RichText::new(p).size(12.0).color(col_text()));
                                        if ui.small_button("Убрать").clicked() {
                                            remove_grant = Some(i);
                                        }
                                    });
                                }
                                if let Some(i) = remove_grant {
                                    if i < ed.grant_processes.len() {
                                        ed.grant_processes.remove(i);
                                    }
                                }
                                ui.horizontal_wrapped(|ui| {
                                    if ui.add(ghost_button("Выбрать .exe...")).clicked() {
                                        if let Some(paths) = rfd::FileDialog::new()
                                            .set_title("Выберите одно или несколько приложений (.exe)")
                                            .add_filter("Приложения", &["exe"])
                                            .pick_files()
                                        {
                                            let mut errs = Vec::new();
                                            for p in paths {
                                                if !editor_add_grant_process(ed, &p.to_string_lossy()) {
                                                    if let Some(e) = ed.error.take() {
                                                        errs.push(e);
                                                    }
                                                }
                                            }
                                            if !errs.is_empty() {
                                                ed.error = Some(errs.join("; "));
                                            }
                                        }
                                    }
                                    if !ed.rule.processes.is_empty() && ui.add(ghost_button("Взять из списка правила")).clicked() {
                                        let procs = ed.rule.processes.clone();
                                        for p in procs {
                                            if ed.grant_processes.len() >= 16 {
                                                ed.error = Some("В исключении допустимо не более 16 приложений за раз".into());
                                                break;
                                            }
                                            if !ed.grant_processes.iter().any(|g| editor_proc_overlap(g, &p)) {
                                                ed.grant_processes.push(p);
                                            }
                                        }
                                    }
                                });
                                ui.horizontal(|ui| {
                                    ui.add(
                                        egui::TextEdit::singleline(&mut ed.new_grant_process)
                                            .hint_text("chrome.exe или C:\\Program Files\\...\\app.exe")
                                            .desired_width(340.0),
                                    );
                                    if ui.button("Добавить приложение").clicked() {
                                        let raw = ed.new_grant_process.clone();
                                        if editor_add_grant_process(ed, &raw) {
                                            ed.new_grant_process.clear();
                                        }
                                    }
                                });
                                ui.add_space(6.0);
                                let can_grant = !ed.grant_paths.is_empty() && !ed.grant_processes.is_empty();
                                let label = format!(
                                    "3. Разрешить доступ выбранным ({} прил. × {} об.)",
                                    ed.grant_processes.len(),
                                    ed.grant_paths.len()
                                );
                                if ui.add_enabled(can_grant, accent_button(&label)).clicked() {
                                    editor_add_profile(ed);
                                }
                            });
                    }
                }
            });

        if let Some(err) = ed.error.clone() {
            ui.add_space(8.0);
            Frame::NONE
                .fill(col_vermilion_pale())
                .stroke(Stroke::new(1.0, fade_color(col_vermilion(), 0.45)))
                .corner_radius(CornerRadius::same(3))
                .inner_margin(Margin::symmetric(10, 7))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(RichText::new(err).size(12.0).color(col_vermilion_deep()));
                });
        }
        ui.add_space(8.0);
        ui.label(
            RichText::new(format!(
                "Объектов: {} · Приложений: {} · Исключений: {} · Действует на: {}",
                ed.rule.paths.len(),
                ed.rule.processes.len(),
                ed.rule.exceptions.len(),
                access_mask_names(ed.rule.access_mask)
            ))
            .size(11.5)
            .color(col_muted()),
        );
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            let title_new = if is_new { "Создать правило" } else { "Сохранить изменения" };
            let save_btn = if elevated_now {
                accent_button(title_new)
            } else {
                shielded_button(title_new, shield.as_ref(), true)
            };
            if ui
                .add_enabled(can_save, save_btn)
                .on_hover_text(if elevated_now {
                    "Сохранить правило в службе FileGuard"
                } else {
                    "Сохранить правило в службе — потребуется подтверждение UAC"
                })
                .clicked()
            {
                save = true;
            }
            if ui.add(ghost_button("Отмена")).clicked() {
                cancel = true;
            }
            if !self.snap.connected {
                ui.label(
                    RichText::new("Служба недоступна — сохранение невозможно")
                        .size(12.0)
                        .color(col_vermilion_deep()),
                );
            } else if ed.pending_op.is_some() {
                ui.label(RichText::new("Сохранение...").size(12.0).color(col_muted()));
            } else if !elevated_now {
                ui.label(
                    RichText::new("При сохранении потребуется подтверждение UAC")
                        .size(12.0)
                        .color(col_amber()),
                );
            }
        });
        (save, cancel)
    }

    /// Validates the edited rule and saves it. An elevated process sends
    /// `AddRule`/`UpdateRule` straight to the worker; the ordinary
    /// (non-elevated) editor/wizard instead starts the elevated `--apply-rule`
    /// helper through UAC. The editor stays open with `pending_op` set until
    /// the worker result (direct path) or the helper's result file arrives.
    fn editor_save(&mut self, ed: &mut RuleEditor) {
        let is_new = matches!(ed.kind, EditorKind::New);
        editor_prune_exceptions(ed);
        // «Чтение и просмотр папок» always implies directory listing; keep
        // the stored mask consistent even for rules built without the UI.
        if ed.rule.access_mask & FG_ACCESS_READ != 0 {
            ed.rule.access_mask |= FG_ACCESS_LIST_DIR;
        }
        if ed.rule.access_mask == 0 {
            ed.tab = EditorTab::General;
            ed.error = Some("Выберите хотя бы одну операцию, на которую действует правило".into());
        } else if ed.rule.paths.is_empty() {
            ed.tab = EditorTab::Objects;
            ed.error = Some("Добавьте хотя бы один защищаемый путь".into());
        } else if ed.pending_op.is_some() {
            // A save is already in flight.
        } else if is_process_elevated() {
            let success = if is_new {
                "Правило защиты создано"
            } else {
                "Правило защиты сохранено"
            };
            let op = self.begin_op(success);
            ed.pending_op = Some(op);
            ed.error = None;
            let mut rule = ed.rule.clone();
            match ed.kind {
                EditorKind::New => {
                    rule.id = 0;
                    self.send(Command::AddRule { op, rule });
                }
                EditorKind::Edit(id) => {
                    rule.id = id;
                    self.send(Command::UpdateRule { op, rule });
                }
            }
        } else {
            match launch_rule_apply_elevated(&ed.rule, ed.kind) {
                Ok(pending) => {
                    ed.elevated = Some(pending);
                    // Sentinel for the UI ("Сохранение..."); the real result
                    // comes from the helper's result file.
                    ed.pending_op = Some(0);
                    ed.error = None;
                }
                Err(e) => ed.error = Some(e),
            }
        }
    }

    /// Picks up the result file of the elevated `--apply-rule` helper: `ok`
    /// closes the rule window, `err:<text>` is shown in the form. Cleans up
    /// the temp files and gives up after three minutes (for example when the
    /// UAC prompt was cancelled in a way that still returned success).
    fn poll_elevated_rule_save(&mut self) {
        enum Outcome {
            Pending,
            Done(Result<(), String>),
        }
        let outcome = {
            let Some(ed) = self.editor.as_mut() else {
                return;
            };
            let Some(pending) = ed.elevated.as_ref() else {
                return;
            };
            match std::fs::read_to_string(&pending.result_path) {
                Ok(text) if !text.trim().is_empty() => {
                    let text = text.trim().to_string();
                    let req = pending.request_path.clone();
                    let res = pending.result_path.clone();
                    let _ = std::fs::remove_file(&req);
                    let _ = std::fs::remove_file(&res);
                    ed.elevated = None;
                    ed.pending_op = None;
                    if text == "ok" {
                        Outcome::Done(Ok(()))
                    } else {
                        let msg = text.strip_prefix("err:").unwrap_or(&text).to_string();
                        Outcome::Done(Err(if msg.is_empty() {
                            "Не удалось сохранить правило".to_string()
                        } else {
                            msg
                        }))
                    }
                }
                _ if pending.started.elapsed() > Duration::from_secs(180) => {
                    let req = pending.request_path.clone();
                    let res = pending.result_path.clone();
                    let _ = std::fs::remove_file(&req);
                    let _ = std::fs::remove_file(&res);
                    ed.elevated = None;
                    ed.pending_op = None;
                    Outcome::Done(Err(
                        "Сохранение правила не завершено: подтверждение UAC было отменено или служба не ответила"
                            .to_string(),
                    ))
                }
                _ => Outcome::Pending,
            }
        };
        match outcome {
            Outcome::Pending => {}
            Outcome::Done(Ok(())) => self.close_window = true,
            Outcome::Done(Err(msg)) => {
                if let Some(ed) = self.editor.as_mut() {
                    ed.error = Some(msg);
                }
            }
        }
    }

    /// Root of the separate rule-editor and quick-wizard windows (native
    /// decorations). Both open WITHOUT elevation: the rule is composed
    /// locally, and UAC is requested only when the user saves. `--edit` waits
    /// for the first connected snapshot to resolve the rule, or shows an
    /// error with «Закрыть» when it is not found.
    fn rule_editor_root(&mut self, root: &mut Ui) {
        let ctx = root.ctx().clone();
        if self.close_window {
            ctx.send_viewport_cmd(ViewportCommand::Close);
            return;
        }
        self.poll_elevated_rule_save();
        if self.close_window {
            self.editor = None;
            self.rule_edit_error = None;
            self.rule_edit_id = None;
            ctx.send_viewport_cmd(ViewportCommand::Close);
            return;
        }
        let is_wizard = self.window_mode == WindowMode::RuleWizard;
        egui::CentralPanel::default()
            .frame(Frame::NONE.fill(col_bg()).inner_margin(Margin::same(18)))
            .show(root, |ui| {
                Frame::NONE
                    .fill(col_card())
                    .stroke(Stroke::new(1.0, col_border()))
                    .corner_radius(CornerRadius::same(4))
                    .inner_margin(Margin::same(18))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.set_min_height(ui.available_height());
                        if is_wizard {
                            if let Some(mut ed) = self.editor.take() {
                                self.wizard_body(ui, &mut ed);
                                if !self.close_window {
                                    self.editor = Some(ed);
                                }
                            }
                        } else if let Some(mut ed) = self.editor.take() {
                            let scroll_h = (ui.available_height() - 175.0).max(180.0);
                            let (save, cancel) = self.editor_body(ui, &mut ed, scroll_h);
                            if cancel {
                                self.close_window = true;
                            } else if save {
                                self.editor_save(&mut ed);
                            }
                            if !self.close_window {
                                self.editor = Some(ed);
                            }
                        } else if let Some(err) = self.rule_edit_error.clone() {
                            ui.add_space(8.0);
                            ui.label(
                                RichText::new("Не удалось открыть правило защиты")
                                    .font(display_font(20.0))
                                    .color(col_ink()),
                            );
                            ui.add_space(10.0);
                            Frame::NONE
                                .fill(col_vermilion_pale())
                                .stroke(Stroke::new(1.0, fade_color(col_vermilion(), 0.45)))
                                .corner_radius(CornerRadius::same(3))
                                .inner_margin(Margin::symmetric(10, 7))
                                .show(ui, |ui| {
                                    ui.set_min_width(ui.available_width());
                                    ui.label(RichText::new(err).size(12.0).color(col_vermilion_deep()));
                                });
                            ui.add_space(12.0);
                            if ui.add(ghost_button("Закрыть")).clicked() {
                                self.close_window = true;
                            }
                        } else if self.rule_edit_id.is_some() {
                            ui.add_space(8.0);
                            ui.label(
                                RichText::new("Редактирование правила защиты")
                                    .font(display_font(20.0))
                                    .color(col_ink()),
                            );
                            ui.add_space(14.0);
                            ui.horizontal(|ui| {
                                ui.spinner();
                                ui.label(
                                    RichText::new("Ожидание службы FileGuard…")
                                        .size(13.0)
                                        .color(col_muted()),
                                );
                            });
                            ui.add_space(14.0);
                            if ui.add(ghost_button("Закрыть")).clicked() {
                                self.close_window = true;
                            }
                        } else {
                            ui.label(RichText::new("Окно закрывается…").size(13.0).color(col_muted()));
                        }
                    });
            });
        if self.close_window {
            self.editor = None;
            self.rule_edit_error = None;
            self.rule_edit_id = None;
            ctx.send_viewport_cmd(ViewportCommand::Close);
            return;
        }
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            let busy = self.editor.as_ref().is_some_and(|e| e.pending_op.is_some());
            if !busy {
                self.editor = None;
                self.rule_edit_error = None;
                self.rule_edit_id = None;
                self.close_window = true;
                ctx.send_viewport_cmd(ViewportCommand::Close);
                return;
            }
        }
        if ctx.input(|i| i.viewport().visible()).unwrap_or(true) {
            ctx.request_repaint_after(Duration::from_millis(350));
        }
    }

    /// Integrated quick rule wizard: object → access level → applications →
    /// summary, all in one window. «Запретить всем» skips the applications
    /// step. The rule is saved only from the summary («Создать правило»),
    /// which asks for UAC unless the window is already elevated.
    fn wizard_body(&mut self, ui: &mut Ui, ed: &mut RuleEditor) {
        let shield = shield_texture(&mut self.exe_icons, ui.ctx());
        let elevated_now = is_process_elevated();
        let is_deny_all = ed.rule.mode == FG_MODE_DENY_ALL;

        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 10.0;
            draw_logo(ui, 34.0);
            ui.vertical(|ui| {
                ui.label(
                    RichText::new("Быстрое создание правила")
                        .font(display_font(20.0))
                        .color(col_ink()),
                );
                ui.label(
                    RichText::new("Несколько коротких шагов — правило собирается целиком.")
                        .size(11.5)
                        .color(col_muted()),
                );
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(
                    RichText::new(format!(
                        "Объектов: {} · Приложений: {}",
                        ed.rule.paths.len(),
                        ed.rule.processes.len()
                    ))
                    .size(11.5)
                    .color(col_muted()),
                );
            });
        });
        ui.add_space(8.0);

        // Step chips (no "Шаг N из M" caption): active, completed and upcoming.
        let mut goto: Option<WizardStep> = None;
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = egui::vec2(6.0, 6.0);
            for s in WizardStep::ALL {
                if s == WizardStep::Apps && is_deny_all {
                    continue;
                }
                let active = s == ed.wizard_step;
                let done = wizard_step_done(s, ed.wizard_step, ed.rule.mode);
                let r = wizard_chip(ui, s, active, done);
                if done && r.on_hover_text("Вернуться к этому шагу").clicked() {
                    goto = Some(s);
                }
            }
        });
        if let Some(s) = goto {
            ed.wizard_step = s;
            ed.error = None;
        }
        hairline(ui);
        ui.add_space(4.0);

        let footer_reserved = 104.0;
        let scroll_h = (ui.available_height() - footer_reserved).max(120.0);
        let mut next = false;
        let mut back = false;
        let mut save = false;
        let mut cancel = false;

        ScrollArea::vertical()
            .id_salt("fg_wizard_scroll")
            .max_height(scroll_h)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width() - 12.0);
                ui.set_min_height((scroll_h - 8.0).max(40.0));
                match ed.wizard_step {
                    WizardStep::Target => self.wizard_step_target(ui, ed),
                    WizardStep::Mode => wizard_step_mode(ui, ed),
                    WizardStep::Apps => self.wizard_step_apps(ui, ed),
                    WizardStep::Summary => wizard_step_summary(ui, ed),
                }
            });

        if let Some(err) = ed.error.clone() {
            ui.add_space(4.0);
            Frame::NONE
                .fill(col_vermilion_pale())
                .stroke(Stroke::new(1.0, fade_color(col_vermilion(), 0.45)))
                .corner_radius(CornerRadius::same(3))
                .inner_margin(Margin::symmetric(10, 7))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(RichText::new(err).size(12.0).color(col_vermilion_deep()));
                });
        }
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            if ui.add(ghost_button("Отмена")).clicked() {
                cancel = true;
            }
            if ui
                .add_enabled(
                    ed.wizard_step != WizardStep::Target,
                    ghost_button("← Назад"),
                )
                .clicked()
            {
                back = true;
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ed.wizard_step == WizardStep::Summary {
                    let can_save = self.snap.connected && ed.pending_op.is_none();
                    let save_btn = if elevated_now {
                        accent_button("Создать правило")
                    } else {
                        shielded_button("Создать правило", shield.as_ref(), true)
                    };
                    if ui
                        .add_enabled(can_save, save_btn)
                        .on_hover_text(if elevated_now {
                            "Сохранить правило в службе FileGuard"
                        } else {
                            "Сохранить правило в службе — потребуется подтверждение UAC"
                        })
                        .clicked()
                    {
                        save = true;
                    }
                    if !self.snap.connected {
                        ui.label(
                            RichText::new("Служба недоступна — сохранение невозможно")
                                .size(12.0)
                                .color(col_vermilion_deep()),
                        );
                    } else if ed.pending_op.is_some() {
                        ui.label(RichText::new("Сохранение...").size(12.0).color(col_muted()));
                    } else if !elevated_now {
                        ui.label(
                            RichText::new("Потребуется подтверждение UAC")
                                .size(12.0)
                                .color(col_amber()),
                        );
                    }
                } else {
                    let to_summary =
                        wizard_next_step(ed.wizard_step, ed.rule.mode) == WizardStep::Summary;
                    let label = if to_summary { "К итогу →" } else { "Далее →" };
                    if ui.add(accent_button(label)).clicked() {
                        next = true;
                    }
                }
            });
        });

        if cancel {
            self.close_window = true;
            return;
        }
        if back {
            let prev = wizard_prev_step(ed.wizard_step, ed.rule.mode);
            if prev != ed.wizard_step {
                ed.wizard_step = prev;
            }
            ed.error = None;
        }
        if next {
            if ed.wizard_step == WizardStep::Target && ed.rule.paths.is_empty() {
                ed.error =
                    Some("Добавьте хотя бы один защищаемый путь — файл, папку или диск".into());
            } else {
                ed.wizard_step = wizard_next_step(ed.wizard_step, ed.rule.mode);
                ed.error = None;
            }
        }
        if save {
            if ed.rule.name.trim().is_empty() {
                if let Some(p) = ed.rule.paths.first() {
                    ed.rule.name = default_rule_name_for(&p.path);
                }
                if ed.rule.name.trim().is_empty() {
                    ed.rule.name = "Правило защиты".to_string();
                }
            }
            self.editor_save(ed);
        }
    }

    /// Wizard step 1: what to protect — files, folders, a whole disk or a
    /// manually typed path.
    fn wizard_step_target(&mut self, ui: &mut Ui, ed: &mut RuleEditor) {
        ui.label(RichText::new("Что защитить?").size(14.0).strong().color(col_text()));
        ui.label(
            RichText::new("Выберите файл, папку или целый диск. Можно защитить сразу несколько объектов.")
                .size(11.5)
                .color(col_muted()),
        );
        ui.add_space(8.0);
        if ed.rule.paths.is_empty() {
            Frame::NONE
                .fill(col_amber_pale())
                .stroke(Stroke::new(1.0, fade_color(col_amber(), 0.45)))
                .corner_radius(CornerRadius::same(3))
                .inner_margin(Margin::symmetric(10, 7))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(
                        RichText::new("Пока ничего не выбрано — добавьте хотя бы один файл, папку или диск.")
                            .size(12.0)
                            .color(col_amber()),
                    );
                });
            ui.add_space(6.0);
        }
        let editor_paths = ed.rule.paths.clone();
        let mut remove_path: Option<usize> = None;
        for (i, p) in editor_paths.iter().enumerate() {
            let (kfg, kbg) = kind_color(&p.kind);
            Frame::NONE
                .fill(col_panel())
                .stroke(Stroke::new(1.0, col_border()))
                .corner_radius(CornerRadius::same(4))
                .inner_margin(Margin::symmetric(10, 7))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal(|ui| {
                        badge(ui, kind_name(&p.kind), kfg, kbg);
                        let w = (ui.available_width() - 78.0).max(80.0);
                        let r = ui.add_sized(
                            [w, 18.0],
                            egui::Label::new(RichText::new(&p.path).size(12.5).color(col_text()))
                                .truncate(),
                        );
                        let _ = r.on_hover_text(&p.path);
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.small_button("Удалить").clicked() {
                                remove_path = Some(i);
                            }
                        });
                    });
                });
            ui.add_space(4.0);
        }
        if let Some(i) = remove_path {
            ed.rule.paths.remove(i);
            editor_prune_exceptions(ed);
            ed.error = None;
        }
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            if ui.add(ghost_button("Выбрать файлы...")).clicked() {
                if let Some(paths) = rfd::FileDialog::new()
                    .set_title("Выберите один или несколько файлов для защиты")
                    .pick_files()
                {
                    let mut errs = Vec::new();
                    for p in paths {
                        if !editor_add_path(ed, &p.to_string_lossy(), "file") {
                            if let Some(e) = ed.error.take() {
                                errs.push(e);
                            }
                        }
                    }
                    if !errs.is_empty() {
                        ed.error = Some(errs.join("; "));
                    }
                }
            }
            if ui.add(ghost_button("Выбрать папку...")).clicked() {
                if let Some(p) = rfd::FileDialog::new()
                    .set_title("Выберите папку для защиты")
                    .pick_folder()
                {
                    editor_add_path(ed, &p.to_string_lossy(), "folder");
                }
            }
        });
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Целый диск:").size(12.5).color(col_muted()));
            for d in drives() {
                if ui.add(ghost_button(&d)).clicked() {
                    editor_add_path(ed, &d, "disk");
                }
            }
        });
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            egui::ComboBox::from_id_salt("wizard_manual_kind")
                .width(92.0)
                .selected_text(kind_name(&ed.manual_kind))
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut ed.manual_kind, "file".to_string(), "Файл");
                    ui.selectable_value(&mut ed.manual_kind, "folder".to_string(), "Папка");
                    ui.selectable_value(&mut ed.manual_kind, "disk".to_string(), "Диск");
                });
            ui.add(
                egui::TextEdit::singleline(&mut ed.manual_path)
                    .hint_text("C:\\Папка, C:\\file.txt или E:\\")
                    .desired_width(300.0),
            );
            if ui.button("Добавить путь").clicked() {
                let raw = ed.manual_path.clone();
                let kind = ed.manual_kind.clone();
                if editor_add_path(ed, &raw, &kind) {
                    ed.manual_path.clear();
                }
            }
        });
        ui.add_space(8.0);
        ui.checkbox(
            &mut ed.rule.recursive,
            "Рекурсивно (папка и всё вложенное)",
        );
    }

    /// Wizard step 3: applications for the chosen access level. Not shown for
    /// «Запретить всем» (that step is skipped straight to the summary).
    fn wizard_step_apps(&mut self, ui: &mut Ui, ed: &mut RuleEditor) {
        let (title, hint) = match ed.rule.mode {
            FG_MODE_ALLOW_LISTED | FG_MODE_TRUSTED_ONLY => (
                "Каким приложениям разрешить доступ?",
                "Добавьте приложения, которым можно работать с объектами правила. Остальным доступ будет запрещён.",
            ),
            FG_MODE_DENY_LISTED => (
                "Каким приложениям запретить доступ?",
                "Добавьте приложения, которым нельзя работать с объектами правила. Всем остальным доступ будет разрешён.",
            ),
            _ => (
                "Приложения без запроса",
                "Приложения из списка работают без вопросов; для остальных появится запрос с кнопкой «Разрешить».",
            ),
        };
        ui.label(RichText::new(title).size(14.0).strong().color(col_text()));
        ui.label(RichText::new(hint).size(11.5).color(col_muted()));
        ui.add_space(8.0);
        let (access, afg, abg) = process_access_right(ed.rule.mode);
        let procs = ed.rule.processes.clone();
        if procs.is_empty() {
            Frame::NONE
                .fill(col_panel())
                .stroke(Stroke::new(1.0, col_border()))
                .corner_radius(CornerRadius::same(4))
                .inner_margin(Margin::symmetric(10, 7))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(
                        RichText::new("Список пуст — можно добавить приложения ниже или сразу перейти к итогу.")
                            .size(12.0)
                            .color(col_muted()),
                    );
                });
            ui.add_space(4.0);
        }
        let mut remove_proc: Option<usize> = None;
        for (i, p) in procs.iter().enumerate() {
            Frame::NONE
                .fill(col_panel())
                .stroke(Stroke::new(1.0, col_border()))
                .corner_radius(CornerRadius::same(4))
                .inner_margin(Margin::symmetric(10, 6))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal(|ui| {
                        draw_exe_icon(
                            ui,
                            &mut self.exe_icons,
                            &resolve_process_icon_path(p),
                            24.0,
                        );
                        let w = (ui.available_width() - 160.0).max(80.0);
                        let r = ui.add_sized(
                            [w, 18.0],
                            egui::Label::new(RichText::new(p).size(12.5).color(col_text()))
                                .truncate(),
                        );
                        let _ = r.on_hover_text(p);
                        badge(ui, access, afg, abg);
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.small_button("Убрать").clicked() {
                                remove_proc = Some(i);
                            }
                        });
                    });
                });
            ui.add_space(4.0);
        }
        if let Some(i) = remove_proc {
            ed.rule.processes.remove(i);
            ed.error = None;
        }
        ui.add_space(5.0);
        ui.horizontal_wrapped(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut ed.new_process)
                    .hint_text("cmd.exe или C:\\Program Files\\App\\app.exe")
                    .desired_width(300.0),
            );
            if ui.button("Добавить приложение").clicked() {
                let raw = ed.new_process.clone();
                if editor_add_process(ed, &raw) {
                    ed.new_process.clear();
                }
            }
            if ui.add(ghost_button("Выбрать программы...")).clicked() {
                if let Some(paths) = rfd::FileDialog::new()
                    .set_title("Выберите одно или несколько приложений (.exe)")
                    .add_filter("Приложения", &["exe"])
                    .pick_files()
                {
                    let mut errs = Vec::new();
                    for p in paths {
                        if !editor_add_process(ed, &p.to_string_lossy()) {
                            if let Some(e) = ed.error.take() {
                                errs.push(e);
                            }
                        }
                    }
                    if errs.is_empty() {
                        ed.error = None;
                    } else {
                        ed.error = Some(errs.join("; "));
                    }
                }
            }
        });
    }

    fn show_delete_confirm(&mut self, ctx: &egui::Context) {
        let Some(rule) = self.delete_confirm.clone() else {
            return;
        };
        let can_delete = self.can_manage();
        let mut confirm = false;
        let mut cancel = false;
        let modal = egui::Modal::new(egui::Id::unique("fg_delete_confirm"))
            .frame(
                Frame::NONE
                    .fill(col_card())
                    .stroke(Stroke::new(1.0, col_edge()))
                    .corner_radius(CornerRadius::same(6))
                    .inner_margin(Margin::same(18)),
            )
            .show(ctx, |ui| {
                ui.set_width(480.0);
                ui.label(
                    RichText::new("Удалить правило защиты?")
                        .font(display_font(17.5))
                        .color(col_ink()),
                );
                ui.add_space(6.0);
                ui.label(
                    RichText::new(format!(
                        "Правило #{} «{}» будет удалено. Объекты перестанут быть защищёнными, если на них не действуют другие правила.",
                        rule.id, rule.name
                    ))
                    .size(12.5)
                    .color(col_text()),
                );
                ui.add_space(4.0);
                ui.label(
                    RichText::new(format!("Объекты: {}", rule.paths.iter().map(|p| p.path.clone()).collect::<Vec<_>>().join("; ")))
                        .font(mono_font(10.5))
                        .color(col_muted()),
                );
                hairline(ui);
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    if ui.add_enabled(can_delete, danger_button("Удалить правило")).clicked() {
                        confirm = true;
                    }
                    if ui.add(ghost_button("Отмена")).clicked() {
                        cancel = true;
                    }
                });
            });
        if modal.should_close() {
            cancel = true;
        }
        if confirm && can_delete {
            let op = self.begin_op("Правило защиты удалено");
            self.send(Command::DeleteRule { op, id: rule.id });
            self.delete_confirm = None;
        } else if cancel {
            self.delete_confirm = None;
        }
    }
}

/// Builds a rule editor with the default new-rule settings. `initial`
/// optionally prefills one protected path `(raw_path, kind)`; the kind is
/// forced to `disk` for a drive root. `EditorKind::Edit` callers overwrite
/// `rule` afterwards (see `rule_editor_for_existing`).
fn new_rule_editor(kind: EditorKind, initial: Option<(String, String)>) -> RuleEditor {
    let mut rule = Rule::default();
    rule.mode = FG_MODE_DENY_ALL;
    rule.access_mask = FG_ACCESS_ALL;
    rule.recursive = true;
    rule.enabled = true;
    if let (EditorKind::New, Some((raw, kind))) = (kind, initial) {
        if let Ok(norm) = normalize_dos_path(&raw) {
            let kind = if is_drive_root(&norm) {
                "disk".to_string()
            } else {
                kind
            };
            rule.name = default_rule_name_for(&norm);
            rule.paths.push(PathEntry::new(norm, kind));
        }
    }
    RuleEditor {
        kind,
        rule,
        tab: EditorTab::General,
        wizard_step: WizardStep::Target,
        new_process: String::new(),
        manual_path: String::new(),
        manual_kind: "folder".to_string(),
        grant_paths: Vec::new(),
        grant_processes: Vec::new(),
        new_grant_process: String::new(),
        error: None,
        pending_op: None,
        elevated: None,
    }
}

/// Mode chooser shared by the «Основное» tab and the quick wizard: one card
/// per mode answering in plain words who is allowed and who is blocked.
/// `salt` keeps widget ids distinct where the same cards appear twice.
fn editor_mode_cards(ui: &mut Ui, ed: &mut RuleEditor, salt: &str) {
    for m in EDITOR_MODES {
        let selected = ed.rule.mode == m;
        let (mfg, mbg) = mode_color(m);
        let inner = Frame::NONE
            .fill(if selected { col_panel() } else { col_card() })
            .stroke(Stroke::new(
                if selected { 1.5 } else { 1.0 },
                if selected { mfg } else { col_border() },
            ))
            .corner_radius(CornerRadius::same(4))
            .inner_margin(Margin::symmetric(10, 8))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    let _ = ui.radio(selected, "");
                    ui.vertical(|ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new(mode_name(m))
                                    .size(13.0)
                                    .strong()
                                    .color(col_ink()),
                            );
                            badge(ui, mode_tag(m), mfg, mbg);
                        });
                        ui.label(
                            RichText::new(mode_description(m))
                                .size(11.5)
                                .color(col_muted()),
                        );
                    });
                });
            });
        let resp = ui.interact(
            inner.response.rect,
            ui.scope_id().with((salt, m)),
            egui::Sense::click(),
        );
        if resp.clicked() {
            ed.rule.mode = m;
            ed.error = None;
        }
        if resp.hovered() {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        ui.add_space(4.0);
    }
}

/// True when `step` lies before `current` on the wizard path for `mode`.
fn wizard_step_done(step: WizardStep, current: WizardStep, mode: u32) -> bool {
    let mut s = WizardStep::Target;
    loop {
        if s == current || s == WizardStep::Summary {
            return false;
        }
        if s == step {
            return true;
        }
        s = wizard_next_step(s, mode);
    }
}

/// Compact step chip of the wizard strip (number + title, no "Шаг N из M").
fn wizard_chip(ui: &mut Ui, step: WizardStep, active: bool, done: bool) -> egui::Response {
    let (fg, bg, stroke) = if active {
        (col_on_gold(), col_gold(), col_gold_deep())
    } else if done {
        (col_patina_deep(), col_patina_pale(), col_border())
    } else {
        (col_muted(), col_panel(), col_border())
    };
    ui.add(
        egui::Button::new(
            RichText::new(format!("{}  {}", step.number(), step.title()))
                .size(12.0)
                .color(fg),
        )
        .fill(bg)
        .stroke(Stroke::new(1.0, stroke))
        .corner_radius(CornerRadius::same(3)),
    )
}

/// Wizard step 2: access level — the same plain-language cards as the
/// «Основное» tab of the full editor.
fn wizard_step_mode(ui: &mut Ui, ed: &mut RuleEditor) {
    ui.label(RichText::new("Кому разрешить доступ?").size(14.0).strong().color(col_text()));
    ui.label(
        RichText::new("Выберите уровень доступа к выбранным объектам — остальное FileGuard настроит сам.")
            .size(11.5)
            .color(col_muted()),
    );
    ui.add_space(6.0);
    editor_mode_cards(ui, ed, "wizard_mode_card");
    ui.add_space(4.0);
    if ed.rule.mode == FG_MODE_DENY_ALL {
        Frame::NONE
            .fill(col_gold_pale())
            .stroke(Stroke::new(1.0, fade_color(col_gold_deep(), 0.35)))
            .corner_radius(CornerRadius::same(3))
            .inner_margin(Margin::symmetric(10, 7))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.label(
                    RichText::new("«Запретить всем»: доступ закрыт для всех приложений, поэтому шаг с приложениями не нужен — сразу перейдём к итогу.")
                        .size(12.0)
                        .color(col_ink()),
                );
            });
    }
}

/// Wizard step 4: short summary of everything that will be saved plus the
/// rule name and the UAC note. The actual save is triggered by the footer
/// button «Создать правило».
fn wizard_step_summary(ui: &mut Ui, ed: &mut RuleEditor) {
    ui.label(RichText::new("Итог").size(14.0).strong().color(col_text()));
    ui.label(
        RichText::new("Проверьте правило перед сохранением — название можно изменить.")
            .size(11.5)
            .color(col_muted()),
    );
    ui.add_space(8.0);

    ui.label(RichText::new("Название правила").size(12.5).color(col_muted()));
    ui.add(
        egui::TextEdit::singleline(&mut ed.rule.name)
            .hint_text("например, «Секретные документы»")
            .desired_width(f32::INFINITY),
    );
    ui.add_space(8.0);

    Frame::NONE
        .fill(col_panel())
        .stroke(Stroke::new(1.0, col_border()))
        .corner_radius(CornerRadius::same(4))
        .inner_margin(Margin::symmetric(12, 10))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());

            ui.label(RichText::new("Объекты").size(12.0).strong().color(col_muted()));
            for p in &ed.rule.paths {
                let (kfg, kbg) = kind_color(&p.kind);
                ui.horizontal(|ui| {
                    badge(ui, kind_name(&p.kind), kfg, kbg);
                    let r = ui.add(
                        egui::Label::new(RichText::new(&p.path).size(12.5).color(col_text()))
                            .truncate(),
                    );
                    let _ = r.on_hover_text(&p.path);
                });
            }
            ui.add_space(8.0);

            let (mfg, mbg) = mode_color(ed.rule.mode);
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Уровень доступа:").size(12.0).strong().color(col_muted()));
                ui.label(RichText::new(mode_name(ed.rule.mode)).size(12.5).strong().color(col_text()));
                badge(ui, mode_tag(ed.rule.mode), mfg, mbg);
            });
            ui.label(
                RichText::new(mode_description(ed.rule.mode))
                    .size(11.5)
                    .color(col_muted()),
            );
            ui.add_space(8.0);

            ui.label(RichText::new("Приложения").size(12.0).strong().color(col_muted()));
            if ed.rule.mode == FG_MODE_DENY_ALL {
                ui.label(
                    RichText::new("Не требуются — доступ запрещён всем приложениям.")
                        .size(12.0)
                        .color(col_text()),
                );
            } else if ed.rule.processes.is_empty() {
                let empty_note = match ed.rule.mode {
                    FG_MODE_ALLOW_LISTED | FG_MODE_TRUSTED_ONLY => {
                        "Список пуст — доступ запрещён всем приложениям."
                    }
                    FG_MODE_DENY_LISTED => "Список пуст — доступ разрешён всем приложениям.",
                    _ => "Список пуст — доступ только по запросу.",
                };
                ui.label(RichText::new(empty_note).size(12.0).color(col_text()));
            } else {
                let (access, afg, abg) = process_access_right(ed.rule.mode);
                ui.horizontal_wrapped(|ui| {
                    for p in &ed.rule.processes {
                        badge(ui, p, afg, abg);
                    }
                });
                ui.label(
                    RichText::new(format!("Примечание: {}", access.to_lowercase()))
                        .size(11.0)
                        .color(col_faint()),
                );
            }
            ui.add_space(8.0);

            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Операции:").size(12.0).strong().color(col_muted()));
                ui.label(
                    RichText::new(access_mask_names(ed.rule.access_mask))
                        .size(12.0)
                        .color(col_text()),
                );
            });
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Вложенность:").size(12.0).strong().color(col_muted()));
                ui.label(
                    RichText::new(if ed.rule.recursive {
                        "рекурсивно — папка и всё вложенное"
                    } else {
                        "без вложенности — только указанные объекты"
                    })
                    .size(12.0)
                    .color(col_text()),
                );
            });
        });
}

/// Builds a rule editor for an existing rule loaded from a snapshot.
/// Legacy «Только доверенные» (mode 5) is shown as the equivalent
/// «Разрешить только приложениям из списка», and a legacy READ-only mask
/// gains directory listing (READ now covers listing in the driver).
fn rule_editor_for_existing(mut rule: Rule) -> RuleEditor {
    let mut ed = new_rule_editor(EditorKind::Edit(rule.id), None);
    if rule.mode == FG_MODE_TRUSTED_ONLY {
        rule.mode = FG_MODE_ALLOW_LISTED;
    }
    if rule.access_mask & FG_ACCESS_READ != 0 {
        rule.access_mask |= FG_ACCESS_LIST_DIR;
    }
    ed.rule = rule;
    ed
}

/// Adds a path to the rule being edited; returns true on success.
fn editor_add_path(ed: &mut RuleEditor, raw: &str, kind: &str) -> bool {
    let raw = raw.trim();
    if raw.is_empty() {
        ed.error = Some("Укажите путь".into());
        return false;
    }
    match normalize_dos_path(raw) {
        Ok(norm) => {
            let kind = if is_drive_root(&norm) { "disk" } else { kind };
            if ed
                .rule
                .paths
                .iter()
                .any(|p| p.path.eq_ignore_ascii_case(&norm))
            {
                ed.error = Some("Такой путь уже добавлен в правило".into());
                return false;
            }
            if ed.rule.paths.len() >= FG_MAX_RULE_PATHS as usize {
                ed.error = Some(format!(
                    "В одном правиле допустимо не более {FG_MAX_RULE_PATHS} путей"
                ));
                return false;
            }
            ed.rule.paths.push(PathEntry::new(norm.clone(), kind));
            if ed.rule.name.trim().is_empty() {
                ed.rule.name = default_rule_name_for(&norm);
            }
            ed.error = None;
            true
        }
        Err(e) => {
            ed.error = Some(e);
            false
        }
    }
}

/// GUI-side equivalent of the service's path-coverage check: true when the
/// rule path covers `target` (exact object, its ADS or, when recursive, a
/// descendant).
fn editor_rule_path_covers(rule_path: &str, recursive: bool, target: &str) -> bool {
    let r = rule_path.trim_end_matches('\\');
    if r.is_empty() {
        return false;
    }
    let prefix = target
        .get(..r.len())
        .map(|p| p.eq_ignore_ascii_case(r))
        .unwrap_or(false);
    if !prefix {
        return false;
    }
    if target.len() == r.len() {
        return true;
    }
    match target.as_bytes().get(r.len()) {
        Some(b':') => true,
        Some(b'\\') => recursive,
        _ => false,
    }
}

/// Drops profile selections and exceptions that no longer belong to the
/// edited rule's protected paths (after removing a path or disabling
/// recursion).
fn editor_prune_exceptions(ed: &mut RuleEditor) {
    let recursive = ed.rule.recursive;
    let paths: Vec<String> = ed.rule.paths.iter().map(|p| p.path.clone()).collect();
    let covered = |target: &str| {
        paths
            .iter()
            .any(|p| editor_rule_path_covers(p, recursive, target))
    };
    ed.rule.exceptions.retain(|ex| covered(&ex.path));
    ed.grant_paths
        .retain(|g| paths.iter().any(|p| p.eq_ignore_ascii_case(g)));
}

/// Mirrors the service's process-entry overlap rule so the editor can group
/// profiles and prevent duplicate applications (full path or bare exe name).
fn editor_proc_overlap(a: &str, b: &str) -> bool {
    fn matches(entry: &str, process: &str) -> bool {
        let e = entry.trim();
        let p = process.trim();
        if e.is_empty() || p.is_empty() {
            return false;
        }
        if e.eq_ignore_ascii_case(p) {
            return true;
        }
        if e.contains('\\') || e.contains('/') || e.contains(':') {
            return false;
        }
        p.rsplit(['\\', '/'])
            .next()
            .map(|n| n.eq_ignore_ascii_case(e))
            .unwrap_or(false)
    }
    matches(a, b) || matches(b, a)
}

fn editor_normalize_process(raw: &str) -> Result<String, String> {
    let t = raw.trim().trim_matches('"').trim();
    if t.is_empty() {
        return Err("Укажите имя или полный путь приложения".into());
    }
    if t.contains('\\') || t.contains('/') || t.contains(':') {
        normalize_dos_path(t)
    } else {
        Ok(t.to_string())
    }
}

/// Adds an application to the profile being composed in the editor.
fn editor_add_grant_process(ed: &mut RuleEditor, raw: &str) -> bool {
    let proc = match editor_normalize_process(raw) {
        Ok(p) => p,
        Err(e) => {
            ed.error = Some(e);
            return false;
        }
    };
    if ed
        .grant_processes
        .iter()
        .any(|p| editor_proc_overlap(p, &proc))
    {
        ed.error = Some(format!("Приложение «{proc}» уже выбрано для исключения"));
        return false;
    }
    if ed.grant_processes.len() >= 16 {
        ed.error = Some("В исключении допустимо не более 16 приложений за раз".into());
        return false;
    }
    ed.grant_processes.push(proc);
    ed.error = None;
    true
}

/// Adds an application to the edited rule's main process list. The mode is
/// never switched implicitly: in «Запретить всем» the main list is not shown
/// and per-application access is granted through exceptions instead.
fn editor_add_process(ed: &mut RuleEditor, raw: &str) -> bool {
    let p = raw.trim().trim_matches('"').to_string();
    if p.is_empty() {
        ed.error = Some("Укажите имя или полный путь приложения".into());
        return false;
    }
    if ed.rule.processes.len() >= 16 {
        ed.error = Some("В основном списке может быть не больше 16 приложений".into());
        return false;
    }
    if ed.rule
        .processes
        .iter()
        .any(|x| editor_proc_overlap(x, &p))
    {
        ed.error = Some("Такое приложение уже есть в списке".into());
        return false;
    }
    ed.rule.processes.push(p);
    ed.error = None;
    true
}

/// Adds the cross product of the selected protected objects and selected
/// applications as per-object rule exceptions.
fn editor_add_profile(ed: &mut RuleEditor) -> bool {
    editor_prune_exceptions(ed);
    if ed.grant_paths.is_empty() {
        ed.error = Some("Отметьте хотя бы один защищаемый объект для исключения".into());
        return false;
    }
    if ed.grant_processes.is_empty() {
        ed.error = Some("Добавьте хотя бы одно приложение для исключения".into());
        return false;
    }
    let mut additions: Vec<RuleException> = Vec::new();
    for proc_name in &ed.grant_processes {
        if ed
            .rule
            .processes_deny
            .iter()
            .any(|d| editor_proc_overlap(d, proc_name))
        {
            ed.error = Some(format!(
                "Приложение «{proc_name}» внесено в чёрный список правила — сначала уберите его из чёрного списка"
            ));
            return false;
        }
        for path in &ed.grant_paths {
            let dup = ed.rule.exceptions.iter().chain(additions.iter()).any(|ex| {
                ex.path.eq_ignore_ascii_case(path) && editor_proc_overlap(&ex.process, proc_name)
            });
            if !dup {
                additions.push(RuleException {
                    process: proc_name.clone(),
                    path: path.clone(),
                });
            }
        }
    }
    if ed.rule.exceptions.len() + additions.len() > FG_MAX_EXCEPTIONS as usize {
        ed.error = Some(format!(
            "В правиле допустимо не более {FG_MAX_EXCEPTIONS} исключений доступа"
        ));
        return false;
    }
    if additions.is_empty() {
        ed.error = Some("Такие исключения уже добавлены".into());
        return false;
    }
    ed.rule.exceptions.extend(additions);
    ed.grant_paths.clear();
    ed.grant_processes.clear();
    ed.error = None;
    true
}

// ---------------------------------------------------------------------------
// Fonts and style
// ---------------------------------------------------------------------------

fn setup_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let mut inserted = false;
    for (name, candidates) in [
        (
            "segoeui",
            [
                "C:\\Windows\\Fonts\\segoeui.ttf",
                "C:\\Windows\\Fonts\\arial.ttf",
            ],
        ),
        (
            "segoeuib",
            [
                "C:\\Windows\\Fonts\\segoeuib.ttf",
                "C:\\Windows\\Fonts\\arialbd.ttf",
            ],
        ),
        (
            "consola",
            [
                "C:\\Windows\\Fonts\\consola.ttf",
                "C:\\Windows\\Fonts\\cour.ttf",
            ],
        ),
        (
            "bahnschrift",
            [
                "C:\\Windows\\Fonts\\bahnschrift.ttf",
                "C:\\Windows\\Fonts\\segoeuib.ttf",
            ],
        ),
        (
            "seguisym",
            [
                "C:\\Windows\\Fonts\\seguisym.ttf",
                "C:\\Windows\\Fonts\\seguisym.ttf",
            ],
        ),
    ] {
        for path in candidates {
            if let Ok(bytes) = std::fs::read(path) {
                fonts.font_data.insert(
                    name.to_string(),
                    std::sync::Arc::new(FontData::from_owned(bytes)),
                );
                inserted = true;
                break;
            }
        }
    }
    if !inserted {
        // No Windows fonts available (non-standard environment): keep built-in fonts.
        return;
    }
    let prop = fonts.families.entry(FontFamily::Proportional).or_default();
    if fonts.font_data.contains_key("segoeui") {
        prop.insert(0, "segoeui".to_string());
    }
    if fonts.font_data.contains_key("seguisym") {
        prop.push("seguisym".to_string());
    }
    let mono = fonts.families.entry(FontFamily::Monospace).or_default();
    if fonts.font_data.contains_key("consola") {
        mono.insert(0, "consola".to_string());
    }
    if fonts.font_data.contains_key("seguisym") {
        mono.push("seguisym".to_string());
    }
    // Display face (Bahnschrift, the DIN-like "instrument" voice of the Paper
    // Ledger design) for page titles, KPI numbers and card headings. Falls
    // back to the proportional stack when Bahnschrift is not installed, so
    // `display_font()` never resolves to an empty family.
    let prop_list = fonts
        .families
        .get(&FontFamily::Proportional)
        .cloned()
        .unwrap_or_default();
    let mut display: Vec<String> = Vec::new();
    if fonts.font_data.contains_key("bahnschrift") {
        display.push("bahnschrift".to_string());
    }
    for f in prop_list {
        if !display.contains(&f) {
            display.push(f);
        }
    }
    fonts
        .families
        .insert(FontFamily::Name("display".into()), display);
    ctx.set_fonts(fonts);
}

fn setup_style(ctx: &egui::Context) {
    ctx.all_styles_mut(|style| {
        style.animation_time = 0.12;
        style.spacing.item_spacing = egui::vec2(8.0, 6.0);
        style.spacing.button_padding = egui::vec2(10.0, 5.0);
        style.spacing.window_margin = Margin::same(0);
        style.spacing.scroll.bar_width = 8.0;
        style.spacing.scroll.bar_inner_margin = 3.0;
        style.spacing.scroll.bar_outer_margin = 2.0;
        style.spacing.scroll.handle_min_length = 28.0;
        style.spacing.scroll.floating = false;
        // Solid bars take their handle colour from the widget backgrounds
        // (instead of the near-white foreground used by floating bars).
        style.spacing.scroll.foreground_color = false;
        // Paper Ledger: light paper on Windows light mode, mirrored dark paper
        // on Windows dark mode. Base the derived visuals (shadows, disabled
        // alpha, text colours) on the matching egui preset, then override the
        // palette from `theme`.
        style.visuals = if theme::is_dark() {
            egui::Visuals::dark()
        } else {
            egui::Visuals::light()
        };
        let v = &mut style.visuals;
        v.panel_fill = col_bg();
        v.window_fill = col_card();
        v.window_stroke = Stroke::new(1.0, col_edge());
        v.window_corner_radius = CornerRadius::same(8);
        v.menu_corner_radius = CornerRadius::same(4);
        v.extreme_bg_color = col_input();
        v.faint_bg_color = col_deep();
        v.override_text_color = Some(col_text());
        v.selection.bg_fill = col_selection_bg();
        v.selection.stroke = Stroke::new(1.0, col_selection_stroke());
        v.hyperlink_color = col_patina_deep();
        v.widgets.noninteractive.bg_fill = col_card();
        v.widgets.noninteractive.weak_bg_fill = col_card();
        v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, col_border());
        v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, col_text());
        v.widgets.noninteractive.corner_radius = CornerRadius::same(4);
        v.widgets.inactive.bg_fill = col_deep();
        v.widgets.inactive.weak_bg_fill = col_deep();
        v.widgets.inactive.bg_stroke = Stroke::new(1.0, col_border_strong());
        v.widgets.inactive.fg_stroke = Stroke::new(1.0, col_ink());
        v.widgets.inactive.corner_radius = CornerRadius::same(3);
        v.widgets.inactive.expansion = 0.0;
        v.widgets.hovered.bg_fill = col_hover();
        v.widgets.hovered.weak_bg_fill = col_hover();
        v.widgets.hovered.bg_stroke = Stroke::new(1.0, col_edge());
        v.widgets.hovered.fg_stroke = Stroke::new(1.0, col_ink());
        v.widgets.hovered.corner_radius = CornerRadius::same(3);
        v.widgets.hovered.expansion = 0.0;
        v.widgets.active.bg_fill = col_active();
        v.widgets.active.weak_bg_fill = col_active();
        v.widgets.active.bg_stroke = Stroke::new(1.0, col_gold_deep());
        v.widgets.active.fg_stroke = Stroke::new(1.0, col_ink());
        v.widgets.active.corner_radius = CornerRadius::same(3);
        v.widgets.active.expansion = 0.0;
        v.widgets.open.bg_fill = col_hover();
        v.widgets.open.weak_bg_fill = col_hover();
        v.widgets.open.bg_stroke = Stroke::new(1.0, col_border_strong());
        v.widgets.open.fg_stroke = Stroke::new(1.0, col_ink());
        v.widgets.open.corner_radius = CornerRadius::same(3);
        v.widgets.open.expansion = 0.0;

        style.text_styles.insert(
            TextStyle::Heading,
            FontId::new(22.0, FontFamily::Name("display".into())),
        );
        style
            .text_styles
            .insert(TextStyle::Body, FontId::new(13.0, FontFamily::Proportional));
        style.text_styles.insert(
            TextStyle::Button,
            FontId::new(12.5, FontFamily::Proportional),
        );
        style.text_styles.insert(
            TextStyle::Small,
            FontId::new(11.0, FontFamily::Proportional),
        );
        style.text_styles.insert(
            TextStyle::Monospace,
            FontId::new(11.5, FontFamily::Monospace),
        );
    });
}

// ---------------------------------------------------------------------------
// eframe entry point
// ---------------------------------------------------------------------------

impl eframe::App for FileGuardApp {
    /// Runs on every pass, including logic-only passes where a minimized or
    /// occluded main window makes eframe skip `ui`. This keeps the state
    /// fresh in the background and, while notification cards are pending,
    /// asks for a single painted pass so the notification viewport is
    /// created, advanced and closed on time even with the main window
    /// minimized. (A window hidden to the tray is still treated as visible by
    /// winit/eframe, so its `ui` runs normally on wake-ups.)
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        while let Ok(mut s) = self.rx.try_recv() {
            if self.window_mode != WindowMode::Main {
                // The settings and rule-editor windows have no tray icon and
                // no notification cards: do not enqueue events or play alert
                // sounds twice.
                s.overview.pending.clear();
                s.overview.recent.clear();
            }
            self.apply_snapshot(s);
        }

        // Tray requests (restore the main window / open Settings), the live
        // status, counters and journal lines published to the tray icon, and
        // the result of any elevated notification-action helper in flight.
        if self.window_mode == WindowMode::Main {
            self.handle_tray(ctx);
            self.poll_elevated_notif_action(ctx);
        }

        let visible = ctx.input(|i| i.viewport().visible()).unwrap_or(true);
        let pending_notif_work = !self.notifs.is_empty() || self.notif_elevated.is_some();
        let minimized_with_cards = !visible && pending_notif_work;
        // A painted pass (`ui`) already schedules its own 200 ms countdown
        // tick or animation frame, so the forced paint is only requested
        // after a pass that did not reach `ui`.
        if self.hidden_paint.on_logic(minimized_with_cards) {
            ctx.send_viewport_cmd(ViewportCommand::RequestPaintWhileHidden);
            ctx.request_repaint();
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.hidden_paint.on_ui();
        let ctx = ui.ctx().clone();
        // Follow the Windows light/dark app setting live, in every window mode.
        self.sync_theme(&ctx);

        // The separate rule-editor and quick-wizard windows render only their
        // own form (or the waiting/error state) inside a native title bar; they
        // have no tray icon, no notifications and close with their X button.
        if matches!(
            self.window_mode,
            WindowMode::RuleEditor | WindowMode::RuleWizard
        ) {
            self.rule_editor_root(ui);
            return;
        }

        // The separate `--settings` window renders only the tabbed settings
        // UI with the native title bar; it has no tray icon, no notification
        // window and closes normally via its title-bar X button.
        if self.window_mode == WindowMode::Settings {
            self.settings_root(ui);
            if self.close_window {
                // "Отмена" (or a successful save) closes the separate window.
                ctx.send_viewport_cmd(ViewportCommand::Close);
                return;
            }
            if ctx.input(|i| i.viewport().visible()).unwrap_or(true) {
                ctx.request_repaint_after(Duration::from_millis(350));
            }
            return;
        }

        // Keep Windows 11 DWM corners in sync with the maximized state:
        // rounded while restored, square while maximized (so the window fills
        // the work area edge to edge).
        let maximized = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
        if self.dwm_maximized != Some(maximized) {
            self.dwm_maximized = Some(maximized);
            apply_dwm_corners(self.hwnd, maximized);
        }

        // The main window only hides to the notification area (tray) when
        // closed: there is no "exit" command in the GUI; the program keeps
        // running in the background. (If the tray could not be created at all,
        // closing the window is the only way to quit.)
        if ctx.input(|i| i.viewport().close_requested()) && self.tray.is_some() {
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            if let Some(t) = &self.tray {
                t.hide_main_window();
            }
        }

        // Push changed filters to the worker (it coalesces bursts of commands).
        let ef = self.build_event_filter();
        if self.last_event_filter.as_ref() != Some(&ef) {
            self.last_event_filter = Some(ef.clone());
            self.send(Command::SetEventFilter(ef));
        }
        let sf = self.build_stats_filter();
        if self.last_stats_filter.as_ref() != Some(&sf) {
            self.last_stats_filter = Some(sf.clone());
            self.send(Command::SetStatsFilter(sf));
        }

        // Invisible edge/corner resize handles first, so every widget added
        // afterwards (caption buttons, scrollbars, content) takes priority.
        self.resize_zones(ui);
        self.title_bar(ui);
        self.top_bar(ui);
        self.side_bar(ui);
        self.central(ui);
        let ctx = ui.ctx().clone();
        self.show_notification_window(&ctx);
        self.show_delete_confirm(&ctx);
        self.show_missed_list(&ctx);
        if self.notif_elevated.is_some() {
            // An elevated notification action is in flight: poll its result
            // file regularly (the poll itself never blocks the UI thread).
            ctx.request_repaint_after(Duration::from_millis(200));
        }

        // Background worker sends new snapshots; repaint periodically even
        // without user input so the data stays fresh. A minimized window is
        // refreshed by the worker's own wake-ups (and by the notification
        // countdown while it runs), so it does not need a 350 ms timer that
        // would keep repainting it in the background.
        let visible = ctx.input(|i| i.viewport().visible()).unwrap_or(true);
        if visible {
            ctx.request_repaint_after(Duration::from_millis(350));
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        // Removes the notification-area icon (NIM_DELETE) before the process ends.
        self.tray = None;
    }
}

/// Application icon for the taskbar / Alt+Tab / window class: the 256x256
/// RGBA frame generated from the emblem PNG by tools\make_icon.py (the in-app
/// emblem keeps using the 64 px [`ICON_64`] texture).
fn app_icon() -> std::sync::Arc<egui::IconData> {
    std::sync::Arc::new(egui::IconData {
        rgba: ICON_256.to_vec(),
        width: 256,
        height: 256,
    })
}

/// Native error box for helper processes that never create a window.
fn show_message_box(title: &str, text: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};
    let title_w: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
    let text_w: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: both strings are NUL-terminated UTF-16 buffers that outlive the
    // call; a null owner window is allowed for a modal message box.
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            text_w.as_ptr(),
            title_w.as_ptr(),
            MB_OK | MB_ICONERROR,
        );
    }
}

fn main() -> eframe::Result {
    let args: Vec<String> = std::env::args().skip(1).collect();

    // Elevated helper of the settings window: `--apply-settings <0|1> <days>`.
    // The non-elevated settings window starts this copy through UAC when the
    // user clicks "Сохранить"; it sends the new settings to the service and
    // exits without creating a window.
    if let Some((enabled, days)) = parse_apply_settings(&args) {
        let cmd = Command::UpdateSettings {
            op: 1,
            settings: Settings {
                protection_enabled: enabled,
                retention_days: days.clamp(1, 3650),
            },
        };
        if let Err(e) = ipc::execute_sync(cmd) {
            show_message_box(
                "FileGuard — Настройки",
                &format!("Не удалось сохранить настройки: {e}"),
            );
            std::process::exit(1);
        }
        return Ok(());
    }

    // Elevated helper of the rule editor / quick wizard: `--apply-rule
    // <request.json> <result-file>`. The non-elevated window starts this copy
    // through UAC when the user clicks «Создать правило» / «Сохранить
    // изменения»; the helper applies the rule, writes `ok` or `err:<message>`
    // to the result file and exits without creating a window (the window shows
    // the error inline, so no extra message box on the normal failure path).
    if let Some((request, result)) = parse_apply_rule(&args) {
        let outcome = apply_rule_from_file(&request);
        let _ = std::fs::remove_file(&request);
        let text = match &outcome {
            Ok(()) => "ok".to_string(),
            Err(e) => format!("err:{e}"),
        };
        let wrote = std::fs::write(&result, &text).is_ok();
        if let Err(e) = outcome {
            if !wrote {
                show_message_box(
                    "FileGuard — Правило защиты",
                    &format!("Не удалось сохранить правило: {e}"),
                );
            }
            std::process::exit(1);
        }
        return Ok(());
    }

    // Elevated helper of a notification-card action: `--apply-notif-action
    // <request.json> <result-file>`. Started through UAC by «Разрешить» when
    // allowing changes a protection rule and this client has no management
    // rights; executes the IPC command synchronously, writes `ok` or
    // `err:<message>` to the result file and exits without opening a window.
    if let Some((request, result)) = parse_apply_notif_action(&args) {
        let outcome = apply_notif_action_from_file(&request);
        let _ = std::fs::remove_file(&request);
        let text = helper_result_text(&outcome);
        let wrote = std::fs::write(&result, &text).is_ok();
        if let Err(e) = outcome {
            if !wrote {
                show_message_box(
                    "FileGuard — Уведомление",
                    &format!("Не удалось выполнить действие: {e}"),
                );
            }
            std::process::exit(1);
        }
        return Ok(());
    }

    let rule_wizard_mode = is_rule_wizard_launch(&args);
    let rule_editor_mode = !rule_wizard_mode && is_rule_editor_launch(&args);
    let rule_launch = if rule_wizard_mode {
        parse_rule_wizard_launch(&args)
    } else if rule_editor_mode {
        parse_rule_editor_launch(&args)
    } else {
        None
    };
    let window_mode = if rule_wizard_mode {
        WindowMode::RuleWizard
    } else if rule_editor_mode {
        WindowMode::RuleEditor
    } else if is_settings_launch(&args) {
        WindowMode::Settings
    } else {
        WindowMode::Main
    };
    let autostart = window_mode == WindowMode::Main && is_autostart_launch(&args);

    // Single instance: acquire the session-local mutex before eframe creates
    // any window. The settings and rule-editor windows use their own mutexes
    // so they can run next to the main window. The handle is intentionally
    // kept alive until the process exits; the OS releases it on exit or crash.
    let instance = match window_mode {
        WindowMode::Settings => acquire_settings_instance(),
        WindowMode::RuleEditor => acquire_rule_editor_instance(),
        WindowMode::RuleWizard => acquire_rule_wizard_instance(),
        WindowMode::Main => acquire_single_instance(),
    };
    let Some(_instance_mutex) = instance else {
        if window_mode == WindowMode::Main && !autostart {
            // A normal second launch asks the running instance to show its
            // main window instead of starting another process.
            let _ = tray::activate_existing();
        }
        // An autostart launch must stay silent when the GUI already runs: no
        // window, no focus stealing at logon.
        return Ok(());
    };

    let options = match window_mode {
        WindowMode::Settings => eframe::NativeOptions {
            viewport: egui::ViewportBuilder::default()
                .with_title("FileGuard — Настройки")
                .with_app_id("FileGuardSettings")
                .with_icon(app_icon())
                .with_inner_size([840.0, 680.0])
                .with_min_inner_size([720.0, 560.0])
                .with_visible(true)
                // Native title bar: the settings window is a normal separate
                // administrator window, closed with its X button.
                .with_decorations(true)
                .with_resizable(true),
            ..Default::default()
        },
        WindowMode::RuleEditor => eframe::NativeOptions {
            viewport: egui::ViewportBuilder::default()
                .with_title("FileGuard — Правило защиты")
                .with_app_id("FileGuardRuleEditor")
                .with_icon(app_icon())
                .with_inner_size([860.0, 720.0])
                .with_min_inner_size([740.0, 600.0])
                .with_visible(true)
                // Native title bar: the rule editor is a normal separate
                // window (opened without elevation, UAC only on save), closed
                // with its X button or after a successful save.
                .with_decorations(true)
                .with_resizable(true),
            ..Default::default()
        },
        WindowMode::RuleWizard => eframe::NativeOptions {
            viewport: egui::ViewportBuilder::default()
                .with_title("FileGuard — Быстрое создание правила")
                .with_app_id("FileGuardRuleWizard")
                .with_icon(app_icon())
                .with_inner_size([780.0, 600.0])
                .with_min_inner_size([660.0, 520.0])
                .with_visible(true)
                // Native title bar: the quick wizard is a normal separate
                // window (opened without elevation, UAC only on «Создать
                // правило»), closed with its X button or after saving.
                .with_decorations(true)
                .with_resizable(true),
            ..Default::default()
        },
        WindowMode::Main => eframe::NativeOptions {
            viewport: egui::ViewportBuilder::default()
                .with_title("FileGuard — защита файлов")
                .with_app_id("FileGuard")
                .with_icon(app_icon())
                .with_inner_size([1180.0, 600.0])
                .with_min_inner_size([960.0, 540.0])
                // The HKLM Run autostart entry passes `--autostart`: the GUI
                // starts hidden in the notification area and is restored from
                // the tray icon (or by a later normal launch).
                // `with_visible(false)` is honoured by the vendored eframe
                // patch (`vendor/eframe`), which keeps the window hidden after
                // the first painted frame.
                .with_visible(!autostart)
                // Own client-side title bar and window buttons (see `title_bar`).
                .with_decorations(false)
                .with_resizable(true),
            ..Default::default()
        },
    };
    let app_name = match window_mode {
        WindowMode::Settings => "FileGuardSettings",
        WindowMode::RuleEditor => "FileGuardRuleEditor",
        WindowMode::RuleWizard => "FileGuardRuleWizard",
        WindowMode::Main => "FileGuard",
    };
    eframe::run_native(
        app_name,
        options,
        Box::new(move |cc| Ok(Box::new(FileGuardApp::new(cc, window_mode, rule_launch)))),
    )
}

#[cfg(test)]
mod tray_tests {
    use super::*;

    fn ev(process: &str, path: &str, decision: u32) -> EventRecord {
        EventRecord {
            process: process.to_string(),
            path: path.to_string(),
            decision,
            ..Default::default()
        }
    }

    #[test]
    fn tray_status_reports_protection_and_pending_requests() {
        let mut s = Snapshot::default();
        let info = tray_content(&s, "0 мин".to_string());
        assert_eq!(info.status, "Служба недоступна");
        assert!(info.recent.is_empty());
        assert_eq!(info.uptime, "0 мин");
        assert_eq!(info.blocked, 0);
        assert_eq!(info.allowed, 0);

        s.connected = true;
        s.overview.protection_enabled = false;
        s.overview.events_blocked = 12;
        s.overview.events_allowed = 34;
        s.overview.pending = vec![EventRecord::default()];
        let info = tray_content(&s, "5 мин".to_string());
        assert_eq!(info.status, "Защита отключена · запросов: 1");
        assert_eq!(info.blocked, 12);
        assert_eq!(info.allowed, 34);
        s.overview.pending.clear();
        let info = tray_content(&s, "5 мин".to_string());
        assert_eq!(info.status, "Защита отключена");

        s.overview.protection_enabled = true;
        s.overview.pending = vec![EventRecord::default(), EventRecord::default()];
        let info = tray_content(&s, "5 мин".to_string());
        assert_eq!(info.status, "Файлы защищены · запросов: 2");

        s.overview.pending.clear();
        let info = tray_content(&s, "5 мин".to_string());
        assert_eq!(info.status, "Файлы защищены");
    }

    #[test]
    fn tray_events_describe_decisions_and_queries() {
        let mut s = Snapshot::default();
        s.connected = true;
        s.overview.protection_enabled = true;
        let deny = ev(
            "C:\\Program Files\\nodejs\\node.exe",
            "C:\\Users\\user\\Cookies",
            FG_DECISION_DENY,
        );
        let allow = ev("python.exe", "C:\\FGTest\\Secret.txt", FG_DECISION_ALLOW);
        let mut ask = ev("powershell.exe", "C:\\FGTest\\dump.log", FG_DECISION_DENY);
        ask.flags = FG_EVENT_FLAG_NEEDS_CONFIRMATION;
        let mut answered = ask.clone();
        answered.acknowledged = 1;
        s.overview.recent = vec![deny, allow, ask, answered];

        let info = tray_content(&s, "1 мин".to_string());
        let events = &info.recent;
        assert_eq!(events.len(), 4);
        assert!(events[0].contains("Доступ запрещён: node.exe → Cookies"));
        assert!(events[1].contains("Доступ разрешён: python.exe → Secret.txt"));
        assert!(events[2].contains("Запрос доступа: powershell.exe → dump.log"));
        assert!(events[3].contains("Доступ запрещён: powershell.exe → dump.log"));
        assert_eq!(info.status, "Файлы защищены");
    }

    #[test]
    fn tray_menu_lists_at_most_eight_recent_events() {
        let mut s = Snapshot::default();
        s.connected = true;
        s.overview.protection_enabled = true;
        s.overview.recent = (0..12)
            .map(|i| {
                ev(
                    "cmd.exe",
                    &format!("C:\\FGTest\\file{i}.txt"),
                    FG_DECISION_DENY,
                )
            })
            .collect();
        let info = tray_content(&s, "1 мин".to_string());
        let events = &info.recent;
        assert_eq!(events.len(), 8);
        assert!(events[7].contains("file7.txt"));
        assert!(!events.iter().any(|e| e.contains("file8.txt")));
    }
}

#[cfg(test)]
mod launch_tests {
    use super::*;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn autostart_flag_is_detected() {
        assert!(is_autostart_launch(&args(&["--autostart"])));
        assert!(is_autostart_launch(&args(&["--AUTOSTART"])));
        assert!(is_autostart_launch(&args(&["--foo", "--autostart", "bar"])));
        assert!(!is_autostart_launch(&args(&[])));
        assert!(!is_autostart_launch(&args(&["--autostart=1"])));
        assert!(!is_autostart_launch(&args(&["--other"])));
    }

    #[test]
    fn notification_actions_follow_service_capability() {
        // Read-only connected client: ask-user prompts stay usable directly,
        // while plain denials get an enabled «Разрешить» marked for UAC and a
        // disabled «В чёрный список» with an administrator hint.
        let (allow, deny, allow_tip, deny_tip) =
            notif_button_flags(false, true, "cmd.exe", Some(FG_MODE_ASK), true);
        assert!(allow);
        assert!(!deny);
        assert!(allow_tip.is_empty());
        assert!(deny_tip.contains("администратора"));
        assert!(!notif_allow_needs_admin(
            false,
            true,
            "cmd.exe",
            Some(FG_MODE_ASK),
            true
        ));

        let (allow, deny, allow_tip, deny_tip) =
            notif_button_flags(false, true, "cmd.exe", Some(FG_MODE_ALLOW_LISTED), false);
        assert!(allow);
        assert!(!deny);
        assert!(allow_tip.is_empty());
        assert!(deny_tip.contains("администратора"));
        // Changing a blocking rule is what needs elevation.
        assert!(notif_allow_needs_admin(
            false,
            true,
            "cmd.exe",
            Some(FG_MODE_ALLOW_LISTED),
            false
        ));
        // A denied card from an ask-mode rule (not a prompt answered by its
        // own row) still changes the rule and needs elevation.
        assert!(notif_allow_needs_admin(
            false,
            true,
            "cmd.exe",
            Some(FG_MODE_ASK),
            false
        ));

        // Service granted management (even to a non-elevated admin client):
        // allow and blacklist work directly, without a UAC shield.
        for mode in [
            FG_MODE_ALLOW_LISTED,
            FG_MODE_DENY_LISTED,
            FG_MODE_TRUSTED_ONLY,
        ] {
            let (allow, deny, allow_tip, deny_tip) =
                notif_button_flags(true, true, "cmd.exe", Some(mode), false);
            assert!(allow, "mode={mode}");
            assert!(deny, "mode={mode}");
            assert!(allow_tip.is_empty());
            assert!(deny_tip.is_empty());
            assert!(!notif_allow_needs_admin(
                true,
                true,
                "cmd.exe",
                Some(mode),
                false
            ));
        }
        let (allow, deny, _, _) =
            notif_button_flags(true, true, "cmd.exe", Some(FG_MODE_ASK), true);
        assert!(allow);
        assert!(deny);

        // Disconnected or unknown rule disables both actions and never asks
        // for elevation: there is nothing the helper could apply.
        let (allow, deny, _, _) =
            notif_button_flags(true, false, "cmd.exe", Some(FG_MODE_ASK), true);
        assert!(!allow);
        assert!(!deny);
        let (allow, deny, _, _) = notif_button_flags(true, true, "cmd.exe", None, true);
        assert!(!allow);
        assert!(!deny);
        for mode in [Some(FG_MODE_ALLOW_LISTED), Some(FG_MODE_ASK), None] {
            assert!(!notif_allow_needs_admin(
                false,
                false,
                "cmd.exe",
                mode,
                true
            ));
            assert!(!notif_allow_needs_admin(
                false,
                true,
                "  ",
                mode,
                true
            ));
        }
        assert!(!notif_allow_needs_admin(
            false,
            true,
            "cmd.exe",
            None,
            false
        ));

        // «Запретить всем» can be relaxed for one application through a
        // per-object exception, so a managing client gets «Разрешить» but
        // never «В чёрный список». A read-only client gets an elevated
        // «Разрешить» (UAC) and still no blacklist action.
        let (allow, deny, allow_tip, deny_tip) =
            notif_button_flags(true, true, "cmd.exe", Some(FG_MODE_DENY_ALL), false);
        assert!(allow);
        assert!(!deny);
        assert!(allow_tip.is_empty());
        assert!(!deny_tip.is_empty());
        assert!(!notif_allow_needs_admin(
            true,
            true,
            "cmd.exe",
            Some(FG_MODE_DENY_ALL),
            false
        ));
        let (allow, deny, allow_tip, _) =
            notif_button_flags(false, true, "cmd.exe", Some(FG_MODE_DENY_ALL), false);
        assert!(allow);
        assert!(!deny);
        assert!(allow_tip.is_empty());
        assert!(notif_allow_needs_admin(
            false,
            true,
            "cmd.exe",
            Some(FG_MODE_DENY_ALL),
            false
        ));
    }

    #[test]
    fn settings_launch_flag_and_tabs_are_separate_from_main_pages() {
        assert!(is_settings_launch(&args(&["--settings"])));
        assert!(is_settings_launch(&args(&["--SETTINGS"])));
        assert!(!is_settings_launch(&args(&["--autostart"])));
        assert!(!is_settings_launch(&args(&[])));
        assert!(!Page::ALL.iter().any(|p| p.title() == "Настройки"));
        assert_eq!(Page::ALL.len(), 6);
        assert_eq!(SettingsTab::ALL.len(), 3);
        assert_eq!(SettingsTab::ALL[0].title(), "Защита");
        assert_eq!(SettingsTab::ALL[1].title(), "Журнал событий");
        assert_eq!(SettingsTab::ALL[2].title(), "Служба и драйвер");
        for t in SettingsTab::ALL {
            assert!(!t.hint().is_empty());
        }
        assert_eq!(EditorTab::ALL.len(), 3);
        assert_eq!(EditorTab::ALL[0].title(), "Основное");
        assert_eq!(EditorTab::ALL[1].title(), "Защищаемые объекты");
        assert_eq!(EditorTab::ALL[2].title(), "Приложения и исключения");
        assert_eq!(EDITOR_MODES.len(), 4);
        for m in EDITOR_MODES {
            assert!(!mode_name(m).is_empty());
            assert!(!mode_description(m).is_empty());
            assert!(!mode_tag(m).is_empty());
        }
    }
}

#[cfg(test)]
mod rule_launch_tests {
    use super::*;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn rule_editor_launch_parses_new_and_edit_flags() {
        assert_eq!(
            parse_rule_editor_launch(&args(&["--rule-editor", "--new"])),
            Some(RuleEditorLaunch::New { path: None })
        );
        // Forgiving: no sub-switch after --rule-editor is a new empty rule.
        assert_eq!(
            parse_rule_editor_launch(&args(&["--rule-editor"])),
            Some(RuleEditorLaunch::New { path: None })
        );
        assert_eq!(
            parse_rule_editor_launch(&args(&[
                "--rule-editor",
                "--new",
                "--path",
                r"C:\Program Files\Мои файлы\logs",
                "--kind",
                "folder",
            ])),
            Some(RuleEditorLaunch::New {
                path: Some((
                    r"C:\Program Files\Мои файлы\logs".to_string(),
                    "folder".to_string()
                ))
            })
        );
        // Kind defaults to "folder" when --path is given without --kind.
        assert_eq!(
            parse_rule_editor_launch(&args(&["--rule-editor", "--new", "--path", r"C:\Data"])),
            Some(RuleEditorLaunch::New {
                path: Some((r"C:\Data".to_string(), "folder".to_string()))
            })
        );
        assert_eq!(
            parse_rule_editor_launch(&args(&[
                "--rule-editor",
                "--new",
                "--path",
                r"D:\",
                "--kind",
                "disk",
            ])),
            Some(RuleEditorLaunch::New {
                path: Some((r"D:\".to_string(), "disk".to_string()))
            })
        );
        assert_eq!(
            parse_rule_editor_launch(&args(&["--rule-editor", "--edit", "98"])),
            Some(RuleEditorLaunch::Edit(98))
        );
        // Invalid/missing id, missing flag or other launch modes -> not the
        // rule-editor window.
        assert_eq!(
            parse_rule_editor_launch(&args(&["--rule-editor", "--edit", "abc"])),
            None
        );
        assert_eq!(
            parse_rule_editor_launch(&args(&["--rule-editor", "--edit"])),
            None
        );
        assert_eq!(parse_rule_editor_launch(&args(&["--edit", "98"])), None);
        assert_eq!(parse_rule_editor_launch(&args(&["--settings"])), None);
        assert_eq!(parse_rule_editor_launch(&args(&["--autostart"])), None);
        assert_eq!(parse_rule_editor_launch(&args(&[])), None);
        assert!(is_rule_editor_launch(&args(&[
            "--rule-editor",
            "--edit",
            "5"
        ])));
        assert!(!is_rule_editor_launch(&args(&["--settings"])));
    }

    #[test]
    fn rule_editor_launch_flags_are_case_insensitive() {
        assert_eq!(
            parse_rule_editor_launch(&args(&["--RULE-EDITOR", "--Edit", "7"])),
            Some(RuleEditorLaunch::Edit(7))
        );
        assert_eq!(
            parse_rule_editor_launch(&args(&[
                "--Rule-Editor",
                "--NEW",
                "--Path",
                r"C:\Secret\file.txt",
                "--Kind",
                "FILE",
            ])),
            Some(RuleEditorLaunch::New {
                path: Some((r"C:\Secret\file.txt".to_string(), "file".to_string()))
            })
        );
    }

    #[test]
    fn quote_windows_arg_follows_windows_rules() {
        assert_eq!(quote_windows_arg("plain"), "plain");
        assert_eq!(quote_windows_arg(""), "\"\"");
        assert_eq!(
            quote_windows_arg(r"C:\Program Files\Мои файлы\logs"),
            r#""C:\Program Files\Мои файлы\logs""#
        );
        assert_eq!(quote_windows_arg(r#"a"b"#), r#""a\"b""#);
        // No quoting needed without whitespace or quotes; trailing backslash
        // is only doubled when the argument is wrapped in quotes.
        assert_eq!(quote_windows_arg(r"C:\dir\"), r"C:\dir\");
        assert_eq!(quote_windows_arg(r"C:\My Dir\"), r#""C:\My Dir\\""#);
    }

    #[test]
    fn rule_editor_params_round_trip_through_parser() {
        let launches = [
            RuleEditorLaunch::New { path: None },
            RuleEditorLaunch::New {
                path: Some((
                    r"C:\Program Files\Мои файлы\logs".to_string(),
                    "folder".to_string(),
                )),
            },
            RuleEditorLaunch::New {
                path: Some((r"D:\".to_string(), "disk".to_string())),
            },
            RuleEditorLaunch::New {
                path: Some((r"C:\Secret\file.txt".to_string(), "file".to_string())),
            },
            RuleEditorLaunch::Edit(42),
        ];
        for launch in launches {
            let tokens = rule_editor_params(&launch);
            assert_eq!(tokens[0], "--rule-editor");
            assert_eq!(parse_rule_editor_launch(&tokens), Some(launch.clone()));
        }
        assert_eq!(
            rule_editor_params(&RuleEditorLaunch::Edit(98)),
            vec!["--rule-editor", "--edit", "98"]
        );
        assert_eq!(
            rule_editor_params(&RuleEditorLaunch::New {
                path: Some((r"C:\Program Files\Foo".to_string(), "folder".to_string()))
            }),
            vec![
                "--rule-editor",
                "--new",
                "--path",
                r"C:\Program Files\Foo",
                "--kind",
                "folder"
            ]
        );
    }

    #[test]
    fn rule_editor_command_line_quotes_paths_and_edit_ids() {
        let new_launch = RuleEditorLaunch::New {
            path: Some((
                r"C:\Program Files\Мои файлы\logs".to_string(),
                "folder".to_string(),
            )),
        };
        assert_eq!(
            rule_editor_command_line(&new_launch),
            r#"--rule-editor --new --path "C:\Program Files\Мои файлы\logs" --kind folder"#
        );
        assert_eq!(
            rule_editor_command_line(&RuleEditorLaunch::Edit(98)),
            "--rule-editor --edit 98"
        );
        assert_eq!(
            rule_editor_command_line(&RuleEditorLaunch::New { path: None }),
            "--rule-editor --new"
        );
    }

    #[test]
    fn new_rule_editor_prefills_path_and_drive_kind() {
        let ed = new_rule_editor(EditorKind::New, None);
        assert!(matches!(ed.kind, EditorKind::New));
        assert_eq!(ed.rule.mode, FG_MODE_DENY_ALL);
        assert_eq!(ed.rule.access_mask, FG_ACCESS_ALL);
        assert!(ed.rule.recursive);
        assert!(ed.rule.enabled);
        assert!(ed.rule.paths.is_empty());

        let ed = new_rule_editor(
            EditorKind::New,
            Some((
                r"C:\Program Files\Мои файлы\logs".to_string(),
                "folder".to_string(),
            )),
        );
        assert_eq!(ed.rule.paths.len(), 1);
        assert_eq!(ed.rule.paths[0].kind, "folder");
        assert_eq!(ed.rule.paths[0].path, r"C:\Program Files\Мои файлы\logs");
        assert_eq!(ed.rule.name, "logs");

        let ed = new_rule_editor(
            EditorKind::New,
            Some((r"D:\".to_string(), "folder".to_string())),
        );
        assert_eq!(ed.rule.paths[0].kind, "disk");
        assert_eq!(ed.rule.name, "Диск D:");
    }

    #[test]
    fn rule_editor_for_existing_maps_legacy_mode_and_read_mask() {
        let mut rule = Rule::default();
        rule.id = 138;
        rule.name = "Logs".into();
        rule.mode = FG_MODE_TRUSTED_ONLY;
        rule.access_mask = FG_ACCESS_READ;
        rule.paths
            .push(PathEntry::new(r"D:\Output\Logs".to_string(), "folder"));
        let ed = rule_editor_for_existing(rule);
        assert_eq!(ed.kind, EditorKind::Edit(138));
        assert_eq!(ed.rule.mode, FG_MODE_ALLOW_LISTED);
        assert_eq!(
            ed.rule.access_mask,
            FG_ACCESS_READ | FG_ACCESS_LIST_DIR
        );

        // A LIST_DIR-only legacy mask is preserved as-is; other modes stay.
        let mut rule = Rule::default();
        rule.id = 7;
        rule.mode = FG_MODE_DENY_LISTED;
        rule.access_mask = FG_ACCESS_LIST_DIR;
        let ed = rule_editor_for_existing(rule);
        assert_eq!(ed.rule.mode, FG_MODE_DENY_LISTED);
        assert_eq!(ed.rule.access_mask, FG_ACCESS_LIST_DIR);
    }

    #[test]
    fn window_modes_are_distinct() {
        assert_ne!(WindowMode::Main, WindowMode::RuleEditor);
        assert_ne!(WindowMode::Main, WindowMode::Settings);
        assert_ne!(WindowMode::Settings, WindowMode::RuleEditor);
        assert_ne!(WindowMode::Main, WindowMode::RuleWizard);
        assert_ne!(WindowMode::RuleEditor, WindowMode::RuleWizard);
        assert_ne!(WindowMode::Settings, WindowMode::RuleWizard);
        assert_eq!(WindowMode::Main, WindowMode::Main);
    }

    #[test]
    fn rule_wizard_launch_parses_optional_path_and_kind() {
        assert_eq!(
            parse_rule_wizard_launch(&args(&["--rule-wizard"])),
            Some(RuleEditorLaunch::New { path: None })
        );
        assert_eq!(
            parse_rule_wizard_launch(&args(&[
                "--rule-wizard",
                "--path",
                r"C:\Secret\file.txt",
                "--kind",
                "FILE",
            ])),
            Some(RuleEditorLaunch::New {
                path: Some((r"C:\Secret\file.txt".to_string(), "file".to_string()))
            })
        );
        assert_eq!(
            parse_rule_wizard_launch(&args(&["--rule-wizard", "--path", r"D:\"])),
            Some(RuleEditorLaunch::New {
                path: Some((r"D:\".to_string(), "folder".to_string()))
            })
        );
        assert_eq!(parse_rule_wizard_launch(&args(&["--settings"])), None);
        assert_eq!(parse_rule_wizard_launch(&args(&["--rule-editor"])), None);
        assert!(is_rule_wizard_launch(&args(&["--RULE-WIZARD"])));
        assert!(!is_rule_wizard_launch(&args(&["--rule-editor"])));
        // The wizard flag never selects the full editor window parser.
        assert_eq!(parse_rule_editor_launch(&args(&["--rule-wizard"])), None);
        assert!(!is_rule_editor_launch(&args(&["--rule-wizard"])));
    }

    #[test]
    fn rule_wizard_steps_skip_apps_for_deny_all() {
        // «Запретить всем»: Объект → Уровень доступа → Итог.
        assert_eq!(
            wizard_next_step(WizardStep::Target, FG_MODE_DENY_ALL),
            WizardStep::Mode
        );
        assert_eq!(
            wizard_next_step(WizardStep::Mode, FG_MODE_DENY_ALL),
            WizardStep::Summary
        );
        assert_eq!(
            wizard_prev_step(WizardStep::Summary, FG_MODE_DENY_ALL),
            WizardStep::Mode
        );
        assert_eq!(
            wizard_prev_step(WizardStep::Mode, FG_MODE_DENY_ALL),
            WizardStep::Target
        );

        // Остальные режимы: Объект → Уровень доступа → Приложения → Итог.
        for mode in [FG_MODE_ALLOW_LISTED, FG_MODE_DENY_LISTED, FG_MODE_ASK] {
            assert_eq!(
                wizard_next_step(WizardStep::Target, mode),
                WizardStep::Mode
            );
            assert_eq!(
                wizard_next_step(WizardStep::Mode, mode),
                WizardStep::Apps
            );
            assert_eq!(
                wizard_next_step(WizardStep::Apps, mode),
                WizardStep::Summary
            );
            assert_eq!(
                wizard_prev_step(WizardStep::Summary, mode),
                WizardStep::Apps
            );
            assert_eq!(wizard_prev_step(WizardStep::Apps, mode), WizardStep::Mode);
        }
        assert_eq!(
            wizard_prev_step(WizardStep::Target, FG_MODE_ASK),
            WizardStep::Target
        );
        assert_eq!(
            wizard_next_step(WizardStep::Summary, FG_MODE_ALLOW_LISTED),
            WizardStep::Summary
        );
    }

    #[test]
    fn wizard_step_done_marks_only_previous_steps() {
        // На шаге «Приложения» пройдены «Объект» и «Уровень доступа».
        assert!(wizard_step_done(
            WizardStep::Target,
            WizardStep::Apps,
            FG_MODE_ALLOW_LISTED
        ));
        assert!(wizard_step_done(
            WizardStep::Mode,
            WizardStep::Apps,
            FG_MODE_ALLOW_LISTED
        ));
        assert!(!wizard_step_done(
            WizardStep::Apps,
            WizardStep::Apps,
            FG_MODE_ALLOW_LISTED
        ));
        assert!(!wizard_step_done(
            WizardStep::Target,
            WizardStep::Target,
            FG_MODE_ALLOW_LISTED
        ));
        // На итоге с «Запретить всем» пройдены «Объект» и «Уровень доступа».
        assert!(wizard_step_done(
            WizardStep::Mode,
            WizardStep::Summary,
            FG_MODE_DENY_ALL
        ));
        assert!(!wizard_step_done(
            WizardStep::Summary,
            WizardStep::Summary,
            FG_MODE_DENY_ALL
        ));
        // На итоге обычного режима пройдены все три предыдущих шага.
        assert!(wizard_step_done(
            WizardStep::Apps,
            WizardStep::Summary,
            FG_MODE_ALLOW_LISTED
        ));
        assert!(!wizard_step_done(
            WizardStep::Apps,
            WizardStep::Mode,
            FG_MODE_ALLOW_LISTED
        ));
        // Подписи чипов — без «Шаг N из M».
        assert_eq!(WizardStep::ALL.len(), 4);
        assert_eq!(WizardStep::Target.number(), "1");
        assert_eq!(WizardStep::Summary.title(), "Итог");
        for s in WizardStep::ALL {
            assert!(!s.title().contains("Шаг"));
            assert!(!s.number().contains("из"));
        }
    }

    #[test]
    fn apply_rule_helper_flags_and_request_json_round_trip() {
        assert_eq!(
            parse_apply_rule(&args(&[
                "--apply-rule",
                r"C:\Temp\req.json",
                r"C:\Temp\res.txt"
            ])),
            Some((r"C:\Temp\req.json".to_string(), r"C:\Temp\res.txt".to_string()))
        );
        assert_eq!(
            parse_apply_rule(&args(&["--APPLY-RULE", "a.json", "b.res"])),
            Some(("a.json".to_string(), "b.res".to_string()))
        );
        assert_eq!(parse_apply_rule(&args(&["--apply-rule", "a.json"])), None);
        assert_eq!(parse_apply_rule(&args(&["--rule-editor"])), None);

        let mut rule = Rule::default();
        rule.name = "Секретные документы".into();
        rule.mode = FG_MODE_ALLOW_LISTED;
        rule.access_mask = FG_ACCESS_ALL;
        rule.recursive = true;
        rule.enabled = true;
        rule.paths
            .push(PathEntry::new(r"D:\Secret".to_string(), "folder"));
        rule.processes.push("notepad.exe".to_string());
        let req = ApplyRuleRequest {
            update: true,
            id: 139,
            rule: rule.clone(),
        };
        let json = serde_json::to_string(&req).unwrap();
        let back: ApplyRuleRequest = serde_json::from_str(&json).unwrap();
        assert!(back.update);
        assert_eq!(back.id, 139);
        assert_eq!(back.rule, rule);

        // A new-rule request written without the optional fields defaults to
        // `update = false`, id 0.
        let back: ApplyRuleRequest =
            serde_json::from_str(&format!(r#"{{"rule":{}}}"#, serde_json::to_string(&rule).unwrap()))
                .unwrap();
        assert!(!back.update);
        assert_eq!(back.id, 0);
        assert_eq!(back.rule, rule);
    }

    #[test]
    fn apply_notif_action_helper_flags_and_request_json_round_trip() {
        assert_eq!(
            parse_apply_notif_action(&args(&[
                "--apply-notif-action",
                r"C:\Temp\req.json",
                r"C:\Temp\res.txt"
            ])),
            Some((r"C:\Temp\req.json".to_string(), r"C:\Temp\res.txt".to_string()))
        );
        assert_eq!(
            parse_apply_notif_action(&args(&["--APPLY-NOTIF-ACTION", "a.json", "b.res"])),
            Some(("a.json".to_string(), "b.res".to_string()))
        );
        assert_eq!(
            parse_apply_notif_action(&args(&["--apply-notif-action", "a.json"])),
            None
        );
        assert_eq!(
            parse_apply_notif_action(&args(&["--apply-rule", "a.json", "b.res"])),
            None
        );

        let req = NotifActionRequest::AllowPaths {
            rule_id: 139,
            process: r"C:\Program Files\App\app.exe".to_string(),
            paths: vec![r"D:\Secret\one.txt".to_string(), r"D:\Secret\two.txt".to_string()],
            ack_ids: vec![41, 42],
        };
        let json = serde_json::to_string(&req).unwrap();
        assert!(json.contains(r#""action":"allow_paths""#), "{json}");
        let back: NotifActionRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(back, req);
        match back.into_command() {
            Command::AllowPaths {
                op,
                rule_id,
                process,
                paths,
                ack_ids,
            } => {
                assert_eq!(op, 1);
                assert_eq!(rule_id, 139);
                assert_eq!(process, r"C:\Program Files\App\app.exe");
                assert_eq!(paths.len(), 2);
                assert_eq!(ack_ids, vec![41, 42]);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        // A request without `ack_ids` defaults to an empty list: plain denials
        // acknowledge nothing, exactly like a direct non-elevated rule change.
        let back: NotifActionRequest = serde_json::from_str(
            r#"{"action":"allow_paths","rule_id":7,"process":"cmd.exe","paths":["C:\\Data\\a.txt"]}"#,
        )
        .unwrap();
        match back.into_command() {
            Command::AllowPaths { op, rule_id, ack_ids, .. } => {
                assert_eq!(op, 1);
                assert_eq!(rule_id, 7);
                assert!(ack_ids.is_empty());
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let req = NotifActionRequest::BlacklistProcess {
            rule_id: 12,
            process: "powershell.exe".to_string(),
        };
        let json = serde_json::to_string(&req).unwrap();
        assert!(json.contains(r#""action":"blacklist_process""#), "{json}");
        let back: NotifActionRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(back, req);
        match back.into_command() {
            Command::BlacklistProcess {
                op,
                rule_id,
                process,
            } => {
                assert_eq!(op, 1);
                assert_eq!(rule_id, 12);
                assert_eq!(process, "powershell.exe");
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn elevated_helper_result_text_round_trips() {
        assert_eq!(helper_result_text(&Ok(())), "ok");
        assert_eq!(helper_result_text(&Err("служба недоступна".into())), "err:служба недоступна");
        assert_eq!(parse_helper_result("ok"), Ok(()));
        assert_eq!(parse_helper_result("  ok\n"), Ok(()));
        assert_eq!(
            parse_helper_result("err:служба недоступна"),
            Err("служба недоступна".to_string())
        );
        assert_eq!(
            parse_helper_result("err:"),
            Err("Операция не выполнена".to_string())
        );
        assert_eq!(
            parse_helper_result("что-то пошло не так"),
            Err("что-то пошло не так".to_string())
        );
    }

    #[test]
    fn new_rule_editor_starts_wizard_at_target_without_elevation_state() {
        let ed = new_rule_editor(EditorKind::New, None);
        assert_eq!(ed.wizard_step, WizardStep::Target);
        assert!(ed.elevated.is_none());
        assert!(ed.pending_op.is_none());
        assert!(ed.rule.name.is_empty());
    }
}

#[cfg(test)]
mod notif_tests {
    use super::*;

    fn card(uid: u64, kind: NotifKind, entries: usize) -> NotifItem {
        NotifItem {
            uid,
            kind,
            rule_id: 37,
            process: "cmd.exe".to_string(),
            pid: 1000 + uid as u32,
            user: "user".to_string(),
            user_sid: "S-1-5-21-1".to_string(),
            reason: FG_REASON_DENY_ALL,
            timestamp_ms: 0,
            rule_name: "Секретная папка".to_string(),
            rule_mode: Some(if kind == NotifKind::Ask {
                FG_MODE_ASK
            } else {
                FG_MODE_DENY_ALL
            }),
            event_ids: vec![uid as i64],
            entries: (0..entries)
                .map(|i| NotifEntry {
                    path: format!("C:\\FGTest\\Secret\\f{i}.txt"),
                    operation: FG_OP_CREATE,
                    access_mask: 0,
                    pid: 1000,
                    timestamp_ms: 0,
                    event_ids: vec![uid as i64],
                    latest_event_id: uid as i64,
                    count: 1,
                    checked: true,
                })
                .collect(),
            count: 1,
            visible_for: Duration::ZERO,
            visible_since: None,
            remaining_secs: NOTIF_AUTO_CLOSE_SECS as u32,
            leaving: None,
            resolved: false,
        }
    }

    #[test]
    fn visible_stack_is_limited_by_free_work_area_height() {
        let three_rows = 214.0 + 3.0 * NOTIF_ROW_H;
        assert_eq!(three_rows, 298.0);
        let one_row = 214.0 + NOTIF_ROW_H;
        assert_eq!(one_row, 242.0);
        // 1080p at 125%: 816 pt work area minus two 14 pt margins = 788 pt.
        // Two 3-row cards (298 + 10 + 298 = 606) fit; a third one does not
        // (914 pt) and stays in the queue instead of being drawn off-screen.
        assert_eq!(notif_fit_count(&[three_rows; 4], 788.0), 2);
        assert_eq!(notif_stack_height(&[three_rows; 4], 2), 606.0);
        // A taller work area shows three cards, never more.
        assert_eq!(notif_fit_count(&[three_rows; 6], 1184.0), 3);
        assert_eq!(notif_fit_count(&[three_rows; 6], 3000.0), 3);
        assert_eq!(notif_stack_height(&[three_rows; 6], 3), 914.0);
        // Smaller work areas show fewer cards; one card is always shown and
        // an empty queue shows nothing.
        assert_eq!(notif_fit_count(&[three_rows, three_rows], 500.0), 1);
        assert_eq!(notif_fit_count(&[three_rows], 100.0), 1);
        assert_eq!(notif_fit_count(&[], 800.0), 0);
        assert_eq!(notif_stack_height(&[three_rows], 0), 0.0);
        // Mixed card heights: 242 + 10 + 360 = 612 fits; adding the third
        // card needs 612 + 10 + 298 = 920 pt; 611 is too small for two cards.
        assert_eq!(notif_fit_count(&[one_row, 360.0, three_rows], 920.0), 3);
        assert_eq!(notif_fit_count(&[one_row, 360.0, three_rows], 919.0), 2);
        assert_eq!(notif_fit_count(&[one_row, 360.0, three_rows], 612.0), 2);
        assert_eq!(notif_fit_count(&[one_row, 360.0, three_rows], 611.0), 1);
        // Card height depends only on the visible list rows (1..=3).
        assert_eq!(notif_card_height(&card(1, NotifKind::Denied, 1)), 242.0);
        assert_eq!(notif_card_height(&card(1, NotifKind::Denied, 3)), 298.0);
        assert_eq!(notif_card_height(&card(1, NotifKind::Denied, 40)), 298.0);
    }

    #[test]
    fn queued_cards_do_not_spend_auto_close_time_while_hidden() {
        let t0 = Instant::now();
        let mut q = vec![
            card(1, NotifKind::Denied, 1),
            card(2, NotifKind::Denied, 1),
            card(3, NotifKind::Denied, 1),
        ];
        advance_notif_visibility(&mut q, 2, t0, false);
        assert_eq!(q[0].remaining_secs, 18);
        assert_eq!(q[1].remaining_secs, 18);
        assert_eq!(q[2].remaining_secs, 18);
        assert!(q[0].visible_since.is_some());
        assert!(q[1].visible_since.is_some());
        assert!(q[2].visible_since.is_none());

        // 10 s visible: only the shown cards count down, the queued one
        // keeps its full lifetime.
        advance_notif_visibility(&mut q, 2, t0 + Duration::from_secs(10), false);
        assert_eq!(q[0].remaining_secs, 8);
        assert_eq!(q[1].remaining_secs, 8);
        assert_eq!(q[2].remaining_secs, 18);
        assert!(q[2].leaving.is_none());

        // The queued card never expires while it stays hidden, even long
        // after the lifetime of the visible cards is over.
        advance_notif_visibility(&mut q, 2, t0 + Duration::from_secs(60), false);
        assert!(q[0].leaving.is_some());
        assert!(q[1].leaving.is_some());
        assert!(q[2].leaving.is_none());
        assert_eq!(q[2].remaining_secs, 18);
        assert!(q[2].visible_since.is_none());
    }

    #[test]
    fn promoted_card_starts_full_lifetime_when_it_becomes_visible() {
        let t0 = Instant::now();
        let mut q = vec![
            card(1, NotifKind::Denied, 1),
            card(2, NotifKind::Denied, 1),
            card(3, NotifKind::Denied, 1),
        ];
        // Only one card fits; the other two wait in the queue.
        advance_notif_visibility(&mut q, 1, t0, false);
        advance_notif_visibility(&mut q, 1, t0 + Duration::from_secs(10), false);
        assert_eq!(q[0].remaining_secs, 8);
        assert_eq!(q[1].remaining_secs, 18);
        assert_eq!(q[2].remaining_secs, 18);

        // The first card closes after 18 s of visible time.
        let t1 = t0 + Duration::from_secs(18);
        advance_notif_visibility(&mut q, 1, t1, false);
        assert!(q[0].leaving.is_some());
        assert!(q[1].leaving.is_none());
        assert!(q[2].leaving.is_none());

        // Once it slid out and was removed, the next card is promoted and
        // starts its own full lifetime only now.
        q.remove(0);
        let t2 = t1 + Duration::from_millis(300);
        advance_notif_visibility(&mut q, 1, t2, false);
        assert!(q[0].leaving.is_none());
        assert_eq!(q[0].remaining_secs, 18);
        assert!(q[0].visible_since.is_some());
        assert!(q[1].visible_since.is_none());

        advance_notif_visibility(&mut q, 1, t2 + Duration::from_secs(10), false);
        assert_eq!(q[0].remaining_secs, 8);
        assert_eq!(q[1].remaining_secs, 18);
        advance_notif_visibility(&mut q, 1, t2 + Duration::from_secs(17), false);
        assert!(q[0].leaving.is_none());
        assert_eq!(q[0].remaining_secs, 1);
        advance_notif_visibility(&mut q, 1, t2 + Duration::from_secs(18), false);
        assert!(q[0].leaving.is_some());
        assert!(q[1].leaving.is_none());
        assert_eq!(q[1].remaining_secs, 18);
    }

    #[test]
    fn card_pushed_out_of_the_visible_stack_pauses_and_resumes() {
        let t0 = Instant::now();
        let mut q = vec![card(1, NotifKind::Denied, 1), card(2, NotifKind::Denied, 1)];
        advance_notif_visibility(&mut q, 2, t0, false);
        advance_notif_visibility(&mut q, 2, t0 + Duration::from_secs(3), false);
        assert_eq!(q[1].remaining_secs, 15);
        // The stack shrinks (for example the bottom card grew and no longer
        // leaves room for the second one): the second card is hidden.
        advance_notif_visibility(&mut q, 1, t0 + Duration::from_secs(5), false);
        assert_eq!(q[0].remaining_secs, 13);
        assert_eq!(q[1].remaining_secs, 13);
        assert!(q[1].visible_since.is_none());

        // While hidden it does not expire with the visible card.
        advance_notif_visibility(&mut q, 1, t0 + Duration::from_secs(25), false);
        assert!(q[0].leaving.is_some());
        assert!(q[1].leaving.is_none());
        assert_eq!(q[1].remaining_secs, 13);

        // When it is shown again it resumes from 13 s, not from scratch.
        q.remove(0);
        let t2 = t0 + Duration::from_secs(26);
        advance_notif_visibility(&mut q, 1, t2, false);
        assert!(q[0].leaving.is_none());
        assert_eq!(q[0].remaining_secs, 13);
        advance_notif_visibility(&mut q, 1, t2 + Duration::from_secs(8), false);
        assert_eq!(q[0].remaining_secs, 5);
        assert!(q[0].leaving.is_none());
        advance_notif_visibility(&mut q, 1, t2 + Duration::from_secs(13), false);
        assert!(q[0].leaving.is_some());
    }

    #[test]
    fn ask_cards_never_auto_close() {
        let t0 = Instant::now();
        let mut q = vec![card(1, NotifKind::Ask, 1)];
        advance_notif_visibility(&mut q, 1, t0, false);
        advance_notif_visibility(&mut q, 1, t0 + Duration::from_secs(600), false);
        assert!(q[0].leaving.is_none());
        assert!(q[0].visible_since.is_none());
    }

    #[test]
    fn hidden_paint_gate_forces_one_pass_and_does_not_spin() {
        let mut gate = HiddenPaintGate::default();
        // Minimized window wakes up in logic-only mode: one paint is asked.
        assert!(gate.on_logic(true));
        // Repeated logic-only passes before the paint arrives stay quiet.
        assert!(!gate.on_logic(true));
        // The requested painted pass runs logic and then ui.
        assert!(!gate.on_logic(true));
        gate.on_ui();
        // Subsequent painted passes (enter/slide animation, 200 ms countdown
        // ticks, worker snapshots) never re-arm the forced paint.
        for _ in 0..10 {
            assert!(!gate.on_logic(true));
            gate.on_ui();
        }
        // Without cards, or while the window is visible, nothing is forced.
        assert!(!gate.on_logic(false));
        gate.on_ui();
        assert!(!gate.on_logic(false));
    }

    #[test]
    fn hidden_paint_gate_rearms_only_after_a_logic_only_pass() {
        let mut gate = HiddenPaintGate::default();
        assert!(!gate.on_logic(false));

        // A painted pass marks ui as run; the next logic call stays quiet.
        gate.on_ui();
        assert!(!gate.on_logic(true));

        // That pass was logic-only (no ui followed), so the next one requests
        // a painted pass again; then it stays quiet until ui actually runs.
        assert!(gate.on_logic(true));
        assert!(!gate.on_logic(true));
        gate.on_ui();

        // Normal minimized flow: logic-only requests a paint, the painted
        // pass clears the request, following passes stay idle, and the next
        // logic-only pass requests exactly one more paint.
        let mut gate = HiddenPaintGate::default();
        assert!(gate.on_logic(true));
        assert!(!gate.on_logic(true));
        gate.on_ui();
        assert!(!gate.on_logic(true));
        gate.on_ui();
        assert!(!gate.on_logic(true));
        gate.on_ui();
    }

    #[test]
    fn notification_countdown_rounding_and_lifetime_boundary() {
        assert_eq!(notif_remaining_secs(Duration::ZERO), 18);
        assert_eq!(notif_remaining_secs(Duration::from_millis(500)), 18);
        assert_eq!(notif_remaining_secs(Duration::from_millis(800)), 18);
        assert_eq!(notif_remaining_secs(Duration::from_millis(1000)), 17);
        assert_eq!(notif_remaining_secs(Duration::from_secs_f32(17.2)), 1);
        assert_eq!(notif_remaining_secs(Duration::from_millis(17999)), 1);
        assert_eq!(notif_remaining_secs(Duration::from_secs(18)), 0);
        assert_eq!(notif_remaining_secs(Duration::from_secs(25)), 0);

        let t0 = Instant::now();
        let mut q = vec![card(1, NotifKind::Denied, 1)];
        advance_notif_visibility(&mut q, 1, t0, false);
        advance_notif_visibility(&mut q, 1, t0 + Duration::from_millis(800), false);
        assert_eq!(q[0].remaining_secs, 18);
        assert!(q[0].leaving.is_none());
        advance_notif_visibility(&mut q, 1, t0 + Duration::from_millis(17_999), false);
        assert_eq!(q[0].remaining_secs, 1);
        assert!(q[0].leaving.is_none());
        advance_notif_visibility(&mut q, 1, t0 + Duration::from_secs(18), false);
        assert_eq!(q[0].remaining_secs, 0);
        assert!(q[0].leaving.is_some());
    }

    #[test]
    fn mixed_ask_and_denied_cards_tick_independently() {
        let t0 = Instant::now();
        let mut q = vec![card(1, NotifKind::Denied, 1), card(2, NotifKind::Ask, 1)];
        advance_notif_visibility(&mut q, 2, t0, false);
        advance_notif_visibility(&mut q, 2, t0 + Duration::from_secs(10), false);
        assert_eq!(q[0].remaining_secs, 8);
        assert!(q[0].leaving.is_none());
        assert_eq!(q[1].remaining_secs, 18);
        assert!(q[1].leaving.is_none());
        assert!(q[1].visible_since.is_none());
        // Once the denial expires, the ask card is still waiting for a decision.
        advance_notif_visibility(&mut q, 2, t0 + Duration::from_secs(18), false);
        assert!(q[0].leaving.is_some());
        assert!(q[1].leaving.is_none());
        advance_notif_visibility(&mut q, 2, t0 + Duration::from_secs(600), false);
        assert!(q[1].leaving.is_none());
        assert!(q[1].visible_since.is_none());
    }

    #[test]
    fn idle_time_math_wraps_and_pauses_at_the_threshold() {
        assert_eq!(input_idle_ms(1_000, 1_000), 0);
        assert_eq!(input_idle_ms(1_000, 11_000), 10_000);
        // GetTickCount wraps every 49.7 days; the subtraction must too.
        assert_eq!(input_idle_ms(u32::MAX - 5, 10), 16);
        assert_eq!(input_idle_ms(0, u32::MAX), u32::MAX as u64);

        // Hover pauses immediately; idle pauses only after ten seconds.
        assert!(!notif_countdown_paused(false, 0));
        assert!(!notif_countdown_paused(false, 9_999));
        assert!(notif_countdown_paused(false, NOTIF_IDLE_PAUSE_MS));
        assert!(notif_countdown_paused(false, 600_000));
        assert!(notif_countdown_paused(true, 0));
        assert!(notif_countdown_paused(true, NOTIF_IDLE_PAUSE_MS));
    }

    #[test]
    fn countdown_pauses_on_hover_or_idle_and_resumes_from_remainder() {
        let t0 = Instant::now();
        let mut q = vec![
            card(1, NotifKind::Denied, 1),
            card(2, NotifKind::Denied, 1),
            card(3, NotifKind::Ask, 1),
        ];
        advance_notif_visibility(&mut q, 2, t0, false);
        advance_notif_visibility(&mut q, 2, t0 + Duration::from_secs(5), false);
        assert_eq!(q[0].remaining_secs, 13);
        assert_eq!(q[1].remaining_secs, 13);
        assert_eq!(q[2].remaining_secs, 18);

        // Pointer over the window / user idle: the elapsed time is folded into
        // the accrued visible lifetime, the running clock is cleared and no
        // card can expire while the pause lasts (even a minute later).
        advance_notif_visibility(&mut q, 2, t0 + Duration::from_secs(10), true);
        assert_eq!(q[0].remaining_secs, 8);
        assert_eq!(q[1].remaining_secs, 8);
        assert!(q[0].visible_since.is_none());
        assert!(q[1].visible_since.is_none());
        advance_notif_visibility(&mut q, 2, t0 + Duration::from_secs(60), true);
        assert_eq!(q[0].remaining_secs, 8);
        assert_eq!(q[1].remaining_secs, 8);
        assert!(q[0].leaving.is_none());
        assert!(q[1].leaving.is_none());
        // Ask cards and queued cards are unaffected by the pause.
        assert_eq!(q[2].remaining_secs, 18);
        assert!(q[2].visible_since.is_none());

        // Activity resumes: the countdown continues from the exact remainder.
        advance_notif_visibility(&mut q, 2, t0 + Duration::from_secs(60), false);
        assert_eq!(q[0].remaining_secs, 8);
        assert_eq!(q[1].remaining_secs, 8);
        advance_notif_visibility(&mut q, 2, t0 + Duration::from_secs(65), false);
        assert_eq!(q[0].remaining_secs, 3);
        assert_eq!(q[1].remaining_secs, 3);
        assert!(q[0].leaving.is_none());
        advance_notif_visibility(&mut q, 2, t0 + Duration::from_secs(70), false);
        assert!(q[0].leaving.is_some());
        assert!(q[1].leaving.is_some());
        assert!(q[2].leaving.is_none());
    }

    #[test]
    fn paused_card_that_gets_hidden_keeps_its_remainder() {
        let t0 = Instant::now();
        let mut q = vec![card(1, NotifKind::Denied, 1), card(2, NotifKind::Denied, 1)];
        advance_notif_visibility(&mut q, 1, t0, false);
        advance_notif_visibility(&mut q, 1, t0 + Duration::from_secs(4), true);
        assert_eq!(q[0].remaining_secs, 14);
        // While paused (hover/idle) the card is pushed out of the stack: its
        // accrued 4 s stay frozen and it resumes with 14 s once shown again.
        advance_notif_visibility(&mut q, 0, t0 + Duration::from_secs(40), true);
        assert_eq!(q[0].remaining_secs, 14);
        assert_eq!(q[1].remaining_secs, 18);
        assert!(q[0].visible_since.is_none());
        advance_notif_visibility(&mut q, 1, t0 + Duration::from_secs(40), false);
        assert_eq!(q[0].remaining_secs, 14);
        advance_notif_visibility(&mut q, 1, t0 + Duration::from_secs(54), false);
        assert!(q[0].leaving.is_some());
        assert!(q[1].leaving.is_none());
        assert_eq!(q[1].remaining_secs, 18);
    }

    #[test]
    fn missed_items_merge_by_rule_process_kind_and_keep_newest_first() {
        let mut missed = Vec::new();
        let mut next_uid = 0;
        let mut first = card(1, NotifKind::Denied, 1);
        first.timestamp_ms = 1_000;
        // The user unchecked the object in the first card; the merge must keep
        // that choice while a new object arrives checked.
        first.entries[0].checked = false;
        record_missed(&mut missed, first, &mut next_uid);
        assert_eq!(missed.len(), 1);
        assert_eq!(missed[0].uid, 1);
        assert_eq!(missed[0].entries.len(), 1);

        // Same rule + process + kind + reason: merged into the existing entry.
        let mut second = card(2, NotifKind::Denied, 2);
        second.timestamp_ms = 2_000;
        record_missed(&mut missed, second, &mut next_uid);
        assert_eq!(missed.len(), 1);
        assert_eq!(missed[0].uid, 1, "merged item keeps its stable uid");
        assert_eq!(missed[0].entries.len(), 2);
        assert!(!missed[0].entries[0].checked, "existing checkbox choice is kept");
        assert!(missed[0].entries[1].checked, "new objects arrive checked");
        assert_eq!(missed[0].entries[0].count, 2);
        assert_eq!(missed[0].count, 2);
        assert_eq!(missed[0].timestamp_ms, 2_000);
        assert_eq!(missed[0].pid, 1002, "latest pid wins");
        assert!(missed[0].leaving.is_none());
        assert_eq!(missed[0].remaining_secs, 0);

        // Different kind / process / reason: separate entries, newest first.
        let mut ask = card(3, NotifKind::Ask, 1);
        ask.timestamp_ms = 1_500;
        record_missed(&mut missed, ask, &mut next_uid);
        let mut other_process = card(4, NotifKind::Denied, 1);
        other_process.process = "notepad.exe".to_string();
        other_process.timestamp_ms = 1_200;
        record_missed(&mut missed, other_process, &mut next_uid);
        assert_eq!(missed.len(), 3);
        assert_eq!(
            missed.iter().map(|m| m.timestamp_ms).collect::<Vec<_>>(),
            vec![2_000, 1_500, 1_200]
        );
        let mut uids: Vec<u64> = missed.iter().map(|m| m.uid).collect();
        uids.sort_unstable();
        uids.dedup();
        assert_eq!(uids.len(), missed.len(), "missed uids are unique");
    }

    #[test]
    fn missed_items_are_capped_and_resolved_cards_are_not_recorded() {
        let mut missed = Vec::new();
        let mut next_uid = 0;
        for i in 0..(MISSED_MAX_ITEMS + 10) {
            let mut c = card(i as u64 + 1, NotifKind::Denied, 1);
            c.rule_id = 1_000 + i as u32;
            c.process = format!("app{i}.exe");
            c.timestamp_ms = i as i64;
            record_missed(&mut missed, c, &mut next_uid);
        }
        assert_eq!(missed.len(), MISSED_MAX_ITEMS);
        assert_eq!(missed[0].timestamp_ms, (MISSED_MAX_ITEMS + 9) as i64);
        assert_eq!(missed.last().unwrap().timestamp_ms, 10);

        // A card resolved by the user (Allow / Keep blocked / Blacklist) is
        // never recorded, even if its removal path calls the recorder.
        let mut resolved = card(9_999, NotifKind::Denied, 1);
        resolved.rule_id = 9_999;
        resolved.resolved = true;
        resolved.timestamp_ms = 99_999;
        record_missed(&mut missed, resolved, &mut next_uid);
        assert_eq!(missed.len(), MISSED_MAX_ITEMS);
        assert!(!missed.iter().any(|m| m.rule_id == 9_999));

        // A uid collision with a different notification key is resolved by
        // assigning a fresh uid instead of overwriting/duplicating.
        let mut collide = card(50, NotifKind::Denied, 1);
        collide.rule_id = 12_345;
        collide.process = "unique.exe".to_string();
        collide.timestamp_ms = 50_000;
        record_missed(&mut missed, collide, &mut next_uid);
        assert_eq!(missed.len(), MISSED_MAX_ITEMS);
        assert_eq!(missed[0].rule_id, 12_345);
        assert_eq!(missed[0].uid, next_uid);
        assert_eq!(missed.iter().filter(|m| m.uid == missed[0].uid).count(), 1);

        // Dropping by uid removes exactly that item.
        let removed_uid = missed[0].uid;
        assert!(drop_missed(&mut missed, removed_uid));
        assert!(!drop_missed(&mut missed, removed_uid));
        assert_eq!(missed.len(), MISSED_MAX_ITEMS - 1);
        assert!(!missed.iter().any(|m| m.uid == removed_uid));
    }

    #[test]
    fn stale_ask_missed_items_are_pruned_against_pending_ids() {
        let mut missed = Vec::new();
        let mut next_uid = 0;
        let mut ask = card(1, NotifKind::Ask, 2);
        ask.event_ids = vec![11, 12];
        ask.entries[0].event_ids = vec![11];
        ask.entries[1].event_ids = vec![12];
        record_missed(&mut missed, ask, &mut next_uid);
        let denied = card(2, NotifKind::Denied, 1);
        record_missed(&mut missed, denied, &mut next_uid);
        assert_eq!(missed.len(), 2);

        // Event 11 was resolved elsewhere: its object and id disappear, the
        // still-pending id 12 keeps the item actionable.
        let pending: HashSet<i64> = [12].into_iter().collect();
        prune_missed_ask(&mut missed, &pending);
        assert_eq!(missed.len(), 2);
        let ask = missed.iter().find(|m| m.kind == NotifKind::Ask).unwrap();
        assert_eq!(ask.event_ids, vec![12]);
        assert_eq!(ask.entries.len(), 1);
        assert_eq!(ask.entries[0].event_ids, vec![12]);

        // No pending ids at all: the ask item is dropped, denied items stay.
        prune_missed_ask(&mut missed, &HashSet::new());
        assert_eq!(missed.len(), 1);
        assert_eq!(missed[0].kind, NotifKind::Denied);
    }

    #[test]
    fn missed_ask_items_are_hidden_while_pending_card_covers_them() {
        let ask = card(1, NotifKind::Ask, 1);
        let denied = card(2, NotifKind::Denied, 1);
        let pending: HashSet<i64> = [1].into_iter().collect();
        assert!(missed_hidden_by_pending(&ask, &pending));
        assert!(!missed_hidden_by_pending(&denied, &pending));
        // A prompt whose id is not pending is not hidden.
        assert!(!missed_hidden_by_pending(&ask, &HashSet::new()));

        let missed = vec![ask, denied];
        let visible = visible_missed(&missed, &pending);
        assert_eq!(visible.len(), 1);
        assert_eq!(visible[0].kind, NotifKind::Denied);
    }
}

#[cfg(test)]
mod editor_tests {
    use super::*;

    fn editor_with(mode: u32, recursive: bool, paths: &[&str]) -> RuleEditor {
        let mut rule = Rule::default();
        rule.mode = mode;
        rule.access_mask = FG_ACCESS_ALL;
        rule.recursive = recursive;
        rule.enabled = true;
        for p in paths {
            rule.paths.push(PathEntry::new(*p, "folder"));
        }
        RuleEditor {
            kind: EditorKind::New,
            rule,
            tab: EditorTab::General,
            wizard_step: WizardStep::Target,
            new_process: String::new(),
            manual_path: String::new(),
            manual_kind: "folder".to_string(),
            grant_paths: Vec::new(),
            grant_processes: Vec::new(),
            new_grant_process: String::new(),
            error: None,
            pending_op: None,
            elevated: None,
        }
    }

    #[test]
    fn rule_path_coverage_matches_service_semantics() {
        assert!(editor_rule_path_covers(r"C:\Data", false, r"C:\Data"));
        assert!(editor_rule_path_covers(
            r"C:\Data",
            false,
            r"C:\Data:stream"
        ));
        assert!(!editor_rule_path_covers(
            r"C:\Data",
            false,
            r"C:\Data\file.txt"
        ));
        assert!(editor_rule_path_covers(
            r"C:\Data",
            true,
            r"C:\Data\file.txt"
        ));
        assert!(editor_rule_path_covers(
            r"C:\Data",
            true,
            r"C:\Data\sub\deep.txt"
        ));
        assert!(!editor_rule_path_covers(r"C:\Data", true, r"C:\Database"));
        assert!(editor_rule_path_covers(r"D:\", true, r"D:\file.txt"));
    }

    #[test]
    fn process_entries_overlap_by_path_or_bare_name() {
        let full = r"C:\Program Files\Google\Chrome\Application\chrome.exe";
        assert!(editor_proc_overlap("chrome.exe", full));
        assert!(editor_proc_overlap(full, "CHROME.EXE"));
        assert!(editor_proc_overlap(r"C:\A\chrome.exe", r"c:\a\CHROME.EXE"));
        assert!(!editor_proc_overlap(r"C:\A\chrome.exe", r"C:\B\chrome.exe"));
        assert!(!editor_proc_overlap("chrome.exe", "chrome2.exe"));
        assert!(!editor_proc_overlap("", "chrome.exe"));
    }

    #[test]
    fn editor_paths_are_multi_added_and_limited() {
        let mut ed = editor_with(FG_MODE_ALLOW_LISTED, true, &[]);
        assert!(editor_add_path(&mut ed, "D:\\", "folder"));
        assert_eq!(ed.rule.paths[0].kind, "disk");
        assert_eq!(ed.rule.name, "Диск D:");
        assert!(editor_add_path(&mut ed, r"c:\Data\", "folder"));
        assert_eq!(ed.rule.paths[1].path, r"C:\Data");
        assert_eq!(ed.rule.paths[1].kind, "folder");
        assert!(!editor_add_path(&mut ed, r"C:\DATA", "folder"));
        for i in 2..FG_MAX_RULE_PATHS {
            assert!(editor_add_path(&mut ed, &format!(r"C:\Dir{i}"), "folder"));
        }
        assert_eq!(ed.rule.paths.len(), FG_MAX_RULE_PATHS);
        assert!(!editor_add_path(&mut ed, r"C:\Overflow", "folder"));
        assert!(ed.error.as_deref().unwrap_or("").contains("не более"));
    }

    #[test]
    fn profile_adds_cross_product_of_selected_apps_and_paths() {
        let mut ed = editor_with(FG_MODE_ALLOW_LISTED, true, &[r"C:\Data", r"C:\Data\Docs"]);
        assert!(editor_add_grant_process(&mut ed, "chrome.exe"));
        // A full path to the same executable is rejected as a duplicate.
        assert!(!editor_add_grant_process(
            &mut ed,
            r"C:\Program Files\Google\Chrome\Application\chrome.exe"
        ));
        assert!(editor_add_grant_process(
            &mut ed,
            r"C:\Program Files\Mozilla Firefox\firefox.exe"
        ));
        assert_eq!(ed.grant_processes.len(), 2);
        ed.grant_paths = vec![r"C:\Data".to_string(), r"C:\Data\Docs".to_string()];
        assert!(editor_add_profile(&mut ed));
        assert_eq!(ed.rule.exceptions.len(), 4);
        assert!(ed.grant_paths.is_empty() && ed.grant_processes.is_empty());

        // Repeating the same selection adds nothing and reports duplicates.
        ed.grant_paths = vec![r"C:\Data".to_string(), r"C:\Data\Docs".to_string()];
        ed.grant_processes = vec!["chrome.exe".to_string()];
        assert!(!editor_add_profile(&mut ed));
        assert_eq!(ed.rule.exceptions.len(), 4);
        assert!(ed.error.as_deref().unwrap_or("").contains("уже добавлены"));
    }

    #[test]
    fn profile_allows_deny_all_exceptions_and_rejects_blacklisted_apps() {
        // «Запретить всем» accepts per-object exceptions for chosen apps.
        let mut ed = editor_with(FG_MODE_DENY_ALL, true, &[r"C:\Data"]);
        ed.grant_paths = vec![r"C:\Data".to_string()];
        ed.grant_processes = vec!["chrome.exe".to_string()];
        assert!(editor_add_profile(&mut ed));
        assert_eq!(ed.rule.mode, FG_MODE_DENY_ALL);
        assert_eq!(ed.rule.exceptions.len(), 1);
        assert_eq!(ed.rule.exceptions[0].process, "chrome.exe");
        assert_eq!(ed.rule.exceptions[0].path, r"C:\Data");
        assert!(ed.error.is_none());

        // The explicit black list wins over exceptions and is rejected here.
        let mut ed = editor_with(FG_MODE_ALLOW_LISTED, true, &[r"C:\Data"]);
        ed.rule.processes_deny =
            vec![r"C:\Program Files\Google\Chrome\Application\chrome.exe".to_string()];
        ed.grant_paths = vec![r"C:\Data".to_string()];
        ed.grant_processes = vec!["chrome.exe".to_string()];
        assert!(!editor_add_profile(&mut ed));
        assert!(ed.rule.exceptions.is_empty());
        assert!(ed.error.as_deref().unwrap_or("").contains("чёрный список"));
    }

    #[test]
    fn pruning_drops_exceptions_outside_remaining_paths() {
        let mut ed = editor_with(FG_MODE_ASK, false, &[r"C:\Data", r"C:\Data\Keep"]);
        ed.rule.exceptions = vec![
            RuleException {
                process: "a.exe".into(),
                path: r"C:\Data\x.txt".into(),
            },
            RuleException {
                process: "a.exe".into(),
                path: r"C:\Data\Keep\y.txt".into(),
            },
            RuleException {
                process: "a.exe".into(),
                path: r"C:\Data\Keep".into(),
            },
            RuleException {
                process: "a.exe".into(),
                path: r"C:\Data".into(),
            },
        ];
        ed.grant_paths = vec![r"C:\Data".to_string(), r"C:\Other".to_string()];
        editor_prune_exceptions(&mut ed);
        let paths: Vec<&str> = ed.rule.exceptions.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(paths, vec![r"C:\Data\Keep", r"C:\Data"]);
        assert_eq!(ed.grant_paths, vec![r"C:\Data".to_string()]);

        // With recursion disabled a folder path no longer covers descendants.
        ed.rule.exceptions = vec![RuleException {
            process: "a.exe".into(),
            path: r"C:\Data\Keep\y.txt".into(),
        }];
        editor_prune_exceptions(&mut ed);
        assert!(ed.rule.exceptions.is_empty());
    }

    #[test]
    fn editor_add_process_in_deny_all_keeps_mode() {
        let mut ed = editor_with(FG_MODE_DENY_ALL, true, &[]);
        assert!(editor_add_process(&mut ed, "chrome.exe"));
        assert_eq!(ed.rule.mode, FG_MODE_DENY_ALL);
        assert_eq!(ed.rule.processes, vec!["chrome.exe".to_string()]);
        assert!(ed.error.is_none());
        // Subsequent adds never switch the mode either.
        assert!(editor_add_process(&mut ed, "notepad.exe"));
        assert_eq!(ed.rule.mode, FG_MODE_DENY_ALL);
        assert_eq!(ed.rule.processes.len(), 2);
    }

    #[test]
    fn editor_add_process_keeps_non_deny_all_modes() {
        for mode in [
            FG_MODE_ALLOW_LISTED,
            FG_MODE_DENY_LISTED,
            FG_MODE_ASK,
            FG_MODE_TRUSTED_ONLY,
        ] {
            let mut ed = editor_with(mode, true, &[]);
            assert!(editor_add_process(&mut ed, "chrome.exe"));
            assert_eq!(ed.rule.mode, mode);
            assert_eq!(ed.rule.processes, vec!["chrome.exe".to_string()]);
            assert!(ed.error.is_none());
        }
    }

    #[test]
    fn editor_add_process_rejects_empty_duplicates_and_cap() {
        let mut ed = editor_with(FG_MODE_DENY_ALL, true, &[]);
        assert!(!editor_add_process(&mut ed, "  \"\"  "));
        assert!(ed.error.as_deref().unwrap_or("").contains("Укажите имя"));
        // Rejected adds must not switch the mode or touch the list.
        assert_eq!(ed.rule.mode, FG_MODE_DENY_ALL);
        assert!(ed.rule.processes.is_empty());

        let mut ed = editor_with(FG_MODE_ALLOW_LISTED, true, &[]);
        assert!(editor_add_process(&mut ed, "chrome.exe"));
        assert!(!editor_add_process(&mut ed, "CHROME.EXE"));
        assert!(ed.error.as_deref().unwrap_or("").contains("уже есть"));
        assert_eq!(ed.rule.processes.len(), 1);
        for i in 1..16 {
            assert!(
                editor_add_process(&mut ed, &format!("app{i}.exe")),
                "app {i} must be accepted"
            );
        }
        assert_eq!(ed.rule.processes.len(), 16);
        assert_eq!(ed.rule.mode, FG_MODE_ALLOW_LISTED);
        assert!(!editor_add_process(&mut ed, "extra.exe"));
        assert!(ed.error.as_deref().unwrap_or("").contains("16"));
        assert_eq!(ed.rule.processes.len(), 16);
    }

    #[test]
    fn editor_add_process_trims_and_strips_quotes() {
        let mut ed = editor_with(FG_MODE_DENY_ALL, true, &[]);
        assert!(editor_add_process(
            &mut ed,
            "  \"C:\\Program Files\\App\\app.exe\"  "
        ));
        assert_eq!(
            ed.rule.processes,
            vec![r"C:\Program Files\App\app.exe".to_string()]
        );
        assert_eq!(ed.rule.mode, FG_MODE_DENY_ALL);
        assert!(editor_add_process(&mut ed, "  notepad.exe "));
        assert_eq!(ed.rule.processes[1], "notepad.exe");
        // Duplicate check runs on the trimmed value.
        assert!(!editor_add_process(&mut ed, "  NOTEPAD.EXE  "));
        assert!(ed.error.as_deref().unwrap_or("").contains("уже есть"));
        assert_eq!(ed.rule.processes.len(), 2);
    }

    #[test]
    fn editor_batch_add_processes_adds_all_and_keeps_mode() {
        let mut ed = editor_with(FG_MODE_DENY_ALL, true, &[]);
        let paths = [
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files\Mozilla Firefox\firefox.exe",
            r"C:\Windows\System32\notepad.exe",
        ];
        let mut errs = Vec::new();
        for p in paths {
            if !editor_add_process(&mut ed, p) {
                if let Some(e) = ed.error.take() {
                    errs.push(e);
                }
            }
        }
        assert!(errs.is_empty());
        assert_eq!(ed.rule.mode, FG_MODE_DENY_ALL);
        assert_eq!(
            ed.rule.processes,
            paths.iter().map(|p| p.to_string()).collect::<Vec<_>>()
        );
        assert!(ed.error.is_none());

        // A duplicate is reported while the valid entry in the same batch is kept.
        let mut errs = Vec::new();
        for p in [paths[0], r"C:\Apps\ok.exe"] {
            if !editor_add_process(&mut ed, p) {
                if let Some(e) = ed.error.take() {
                    errs.push(e);
                }
            }
        }
        assert_eq!(errs.len(), 1);
        assert!(errs[0].contains("уже есть"));
        assert_eq!(ed.rule.processes.len(), 4);

        // Fill up to the 16-entry cap; further entries report the cap error.
        for i in 0..12 {
            assert!(editor_add_process(&mut ed, &format!(r"C:\Apps\a{i}.exe")));
        }
        assert_eq!(ed.rule.processes.len(), 16);
        let mut errs = Vec::new();
        for p in [r"C:\Apps\overflow1.exe", r"C:\Apps\overflow2.exe"] {
            if !editor_add_process(&mut ed, p) {
                if let Some(e) = ed.error.take() {
                    errs.push(e);
                }
            }
        }
        assert_eq!(errs.len(), 2);
        assert!(errs.iter().all(|e| e.contains("16")));
        assert_eq!(ed.rule.processes.len(), 16);
    }
}

#[cfg(test)]
mod rule_card_tests {
    use super::*;

    #[test]
    fn resolve_icon_path_keeps_full_paths_unchanged() {
        let full = r"C:\Apps\Demo\app.exe";
        assert_eq!(resolve_process_icon_path(full), full);
        assert_eq!(
            resolve_process_icon_path(r#""C:\Program Files\App\app.exe""#),
            r"C:\Program Files\App\app.exe"
        );
        assert_eq!(
            resolve_process_icon_path(r"C:\A\missing.exe"),
            r"C:\A\missing.exe"
        );
    }

    #[test]
    fn resolve_icon_path_keeps_unknown_bare_name() {
        assert_eq!(
            resolve_process_icon_path("fg_no_such_program_xyz.exe"),
            "fg_no_such_program_xyz.exe"
        );
        assert_eq!(resolve_process_icon_path("  "), "");
    }

    #[test]
    fn resolve_icon_path_finds_system_executable() {
        let resolved = resolve_process_icon_path("cmd.exe");
        assert!(
            resolved.contains('\\') && resolved.to_ascii_lowercase().ends_with("cmd.exe"),
            "unexpected resolved path: {resolved}"
        );
    }

    #[test]
    fn access_right_labels_follow_rule_mode() {
        for mode in [FG_MODE_ALLOW_LISTED, FG_MODE_ASK, FG_MODE_TRUSTED_ONLY] {
            let (label, fg, bg) = process_access_right(mode);
            assert_eq!(label, "Доступ разрешён");
            assert_eq!((fg, bg), (col_patina_deep(), col_patina_pale()));
        }
        let (label, fg, bg) = process_access_right(FG_MODE_DENY_LISTED);
        assert_eq!(label, "Доступ запрещён");
        assert_eq!((fg, bg), (col_vermilion_deep(), col_vermilion_pale()));
    }
}

#[cfg(test)]
mod ui_tests {
    use super::*;

    #[test]
    fn every_page_maps_to_a_distinct_nav_icon_and_crumb() {
        let mut icons: Vec<PageIcon> = Vec::new();
        let mut numbers: Vec<&'static str> = Vec::new();
        for page in Page::ALL {
            let icon = page.icon();
            assert!(
                !icons.contains(&icon),
                "page {:?} reuses an icon kind",
                page.title()
            );
            icons.push(icon);
            let number = page_number_for_title(page.title());
            assert_ne!(number, "00", "page {:?} has no ledger crumb", page.title());
            assert!(
                !numbers.contains(&number),
                "page {:?} reuses ledger number {number}",
                page.title()
            );
            numbers.push(number);
        }
        assert_eq!(icons.len(), Page::ALL.len());
        assert_eq!(icons.len(), PageIcon::ALL.len());
        for icon in PageIcon::ALL {
            assert_eq!(
                icons.iter().filter(|&&i| i == icon).count(),
                1,
                "icon {icon:?} must belong to exactly one page"
            );
        }
    }

    #[test]
    fn events_grid_stays_wider_than_the_window_and_has_all_columns() {
        assert_eq!(EVENTS_COL_W.len(), 10);
        assert!(EVENTS_COL_W.iter().all(|&w| w >= 48.0));
        let expected = EVENTS_COL_W.iter().sum::<f32>()
            + EVENTS_COL_GAP * (EVENTS_COL_W.len() - 1) as f32;
        assert_eq!(events_grid_min_width(), expected);
        // Wider than the content area of the minimum main window
        // (960 px window - 214 px rail - margins), so the horizontal scroll
        // bar always has a real range instead of the columns squeezing.
        assert!(
            events_grid_min_width() > 1000.0,
            "events grid width {} is too narrow to need sideways scrolling",
            events_grid_min_width()
        );
        assert!(EVENTS_TABLE_MAX_H >= 240.0);
        // 25 px per row (18 px cell + 5 px gap + 2 px) plus a ~23 px header:
        // the fitting threshold leaves a margin under the bounded height, while
        // two more rows certainly overflow it and need the scrolling viewport.
        assert!(23.0 + EVENTS_FITTING_ROWS as f32 * 25.0 <= EVENTS_TABLE_MAX_H - 20.0);
        assert!(23.0 + (EVENTS_FITTING_ROWS + 2) as f32 * 25.0 > EVENTS_TABLE_MAX_H);
    }

    #[test]
    fn app_icon_uses_the_256px_frame_while_in_app_logo_stays_64px() {
        assert_eq!(ICON_64.len(), 64 * 64 * 4);
        assert_eq!(ICON_256.len(), 256 * 256 * 4);
        let icon = app_icon();
        assert_eq!((icon.width, icon.height), (256, 256));
        assert_eq!(icon.rgba.len(), 256 * 256 * 4);
        assert!(icon.rgba.chunks_exact(4).any(|px| px[3] != 0));
        let img = egui::ColorImage::from_rgba_unmultiplied([64, 64], ICON_64);
        assert_eq!((img.width(), img.height()), (64, 64));
    }

    fn sample_events(n: usize) -> Vec<EventRecord> {
        (0..n)
            .map(|i| EventRecord {
                id: i as i64,
                timestamp_ms: 1_700_000_000_000 + i as i64 * 1000,
                pid: 1000 + i as u32,
                process: r"C:\Windows\System32\cmd.exe".to_string(),
                path: format!(r"C:\Protected\Folder\Subfolder\very_long_file_name_{i}.docx"),
                operation: FG_OP_READ,
                access_mask: FG_ACCESS_READ,
                decision: if i % 2 == 0 {
                    FG_DECISION_ALLOW
                } else {
                    FG_DECISION_DENY
                },
                rule_id: 1,
                rule_name: "Rule".to_string(),
                ..Default::default()
            })
            .collect()
    }

    /// Handles of the scroll bars painted by `draw_events_table`: 8 px thick
    /// bars filled with the muted stroke colour at rest, ink on hover or gold
    /// while dragged. Returns every such bar (horizontal and vertical).
    fn scroll_bar_handles(out: &egui::FullOutput) -> Vec<Rect> {
        out.shapes
            .iter()
            .filter_map(|cs| match &cs.shape {
                egui::Shape::Rect(r)
                    if (r.fill == col_muted() || r.fill == col_ink() || r.fill == col_gold_deep())
                        && ((r.rect.height() - 8.0).abs() < 0.6
                            || (r.rect.width() - 8.0).abs() < 0.6) =>
                {
                    Some(r.rect)
                }
                _ => None,
            })
            .collect()
    }

    /// Horizontal scroll-bar handle painted by `draw_events_table`.
    fn horizontal_handle(out: &egui::FullOutput) -> Option<Rect> {
        scroll_bar_handles(out)
            .into_iter()
            .find(|r| (r.height() - 8.0).abs() < 0.6 && r.width() > 24.0)
    }

    /// Vertical scroll-bar handle painted by `draw_events_table`.
    fn vertical_handle(out: &egui::FullOutput) -> Option<Rect> {
        scroll_bar_handles(out)
            .into_iter()
            .find(|r| (r.width() - 8.0).abs() < 0.6 && r.height() > 24.0)
    }

    #[test]
    fn events_table_has_a_pinned_draggable_horizontal_scroll_bar() {
        use eframe::egui::{self, pos2, vec2, Modifiers, PointerButton, Rect};
        let events = sample_events(80);
        let ctx = egui::Context::default();
        setup_style(&ctx);
        let run = |events_in: Vec<egui::Event>| -> egui::FullOutput {
            let mut out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(700.0, 600.0))),
                    events: events_in,
                    ..Default::default()
                },
                |ui| draw_events_table(ui, &events),
            );
            out.textures_delta.clear();
            out
        };
        // Two settling frames so the scroll areas know their content sizes.
        let _ = run(vec![]);
        let first = run(vec![]);
        let handle = horizontal_handle(&first).expect("horizontal scroll bar handle must be drawn");
        let bar_y = handle.center().y;
        // Pinned at the bottom of the 400 px table box, with the row area above
        // and the scroll bar inside the content height (not below 80 rows).
        assert!(
            (EVENTS_TABLE_MAX_H - 16.0..=EVENTS_TABLE_MAX_H).contains(&bar_y),
            "scroll bar must sit at the bottom of the bounded table box, got y={bar_y}"
        );
        assert!(handle.height() >= 7.0 && handle.height() <= 10.0);
        // The grid is wider than the 700 px viewport, so the handle covers only
        // part of the track and there is a real horizontal range to drag.
        assert!(
            handle.width() > 80.0 && handle.width() < 500.0,
            "unexpected handle width {}",
            handle.width()
        );
        // The rows viewport also shows its own vertical bar pinned to the
        // right edge of the visible table (inside the 700 px window).
        let vbar = vertical_handle(&first).expect("vertical scroll bar handle must be drawn");
        assert!(
            vbar.right() <= 700.0 && vbar.left() > 600.0,
            "vertical bar must sit at the right edge of the viewport, got {:?}",
            vbar
        );
        assert!(
            vbar.height() > 30.0 && vbar.height() < EVENTS_TABLE_MAX_H,
            "vertical handle must represent the hidden rows, got height {}",
            vbar.height()
        );
        let start = handle.center();
        let _ = run(vec![
            egui::Event::PointerMoved(start),
            egui::Event::PointerButton {
                pos: start,
                button: PointerButton::Primary,
                pressed: true,
                modifiers: Modifiers::NONE,
            },
        ]);
        let moved = start + vec2(90.0, 0.0);
        let _ = run(vec![egui::Event::PointerMoved(moved)]);
        let dragged = run(vec![
            egui::Event::PointerMoved(moved),
            egui::Event::PointerButton {
                pos: moved,
                button: PointerButton::Primary,
                pressed: false,
                modifiers: Modifiers::NONE,
            },
        ]);
        let after = horizontal_handle(&dragged).expect("handle must still be drawn after dragging");
        assert!(
            after.left() > handle.left() + 20.0,
            "dragging the bar must scroll the table right: before {:?}, after {:?}",
            handle,
            after
        );
        // Vertical wheel over the table must not be turned into horizontal
        // scrolling by the horizontal ScrollArea.
        let _ = run(vec![]);
        let hover = pos2(200.0, 120.0);
        let _ = run(vec![egui::Event::PointerMoved(hover)]);
        let _ = run(vec![
            egui::Event::PointerMoved(hover),
            egui::Event::MouseWheel {
                unit: egui::MouseWheelUnit::Point,
                delta: vec2(0.0, -60.0),
                phase: egui::TouchPhase::Move,
                source: egui::MouseWheelSource::Unknown,
                modifiers: Modifiers::NONE,
            },
        ]);
        let wheeled = run(vec![egui::Event::PointerMoved(hover)]);
        let wheel_handle = horizontal_handle(&wheeled).expect("handle must still be drawn");
        assert!(
            (wheel_handle.left() - after.left()).abs() < 8.0,
            "plain wheel must not scroll the table sideways: {:?} -> {:?}",
            after,
            wheel_handle
        );
        // The same wheel belongs to the rows viewport: the table scrolls its
        // rows vertically inside the bounded box instead of ignoring the wheel.
        let painted_texts = |out: &egui::FullOutput| -> Vec<String> {
            out.shapes
                .iter()
                .filter_map(|cs| match &cs.shape {
                    egui::Shape::Text(t) => Some(t.galley.text().to_owned()),
                    _ => None,
                })
                .collect()
        };
        let before_texts = painted_texts(&first);
        let after_texts = painted_texts(&wheeled);
        assert_ne!(
            before_texts, after_texts,
            "mouse wheel over the rows must scroll them vertically"
        );
        // Rows are clipped to the 400 px box: nothing from the lower 80-row
        // tail is visible below the horizontal scroll bar.
        let lowest = wheeled
            .shapes
            .iter()
            .filter_map(|cs| match &cs.shape {
                egui::Shape::Text(t) if cs.clip_rect.contains(t.pos) => Some(t.pos.y),
                _ => None,
            })
            .fold(f32::MIN, f32::max);
        assert!(
            lowest <= 404.0,
            "rows must stay inside the bounded table box, lowest visible text at y={lowest}"
        );
    }

    #[test]
    fn short_events_table_keeps_page_wheel_and_hides_idle_vertical_bar() {
        use eframe::egui::{self, pos2, vec2, Modifiers, Rect};
        let events = sample_events(EVENTS_FITTING_ROWS);
        let ctx = egui::Context::default();
        setup_style(&ctx);
        let run = |events_in: Vec<egui::Event>| -> egui::FullOutput {
            let mut out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(700.0, 600.0))),
                    events: events_in,
                    ..Default::default()
                },
                |ui| draw_events_table(ui, &events),
            );
            out.textures_delta.clear();
            out
        };
        let _ = run(vec![]);
        let first = run(vec![]);
        let handle = horizontal_handle(&first).expect("horizontal scroll bar handle must be drawn");
        // The whole short table fits in the bounded height, so its horizontal
        // bar sits at the natural bottom of the rows, not at a 400 px viewport.
        assert!(
            handle.center().y > 200.0 && handle.center().y <= EVENTS_TABLE_MAX_H,
            "short table must not be padded to the full viewport height, bar at y={}",
            handle.center().y
        );
        assert!(
            vertical_handle(&first).is_none(),
            "a short table fitting in EVENTS_TABLE_MAX_H must not draw a vertical bar"
        );
        // A plain wheel over the short table is not captured by it: the rows
        // stay put, so the surrounding page scroll area receives the wheel.
        let hover = pos2(200.0, 120.0);
        let _ = run(vec![egui::Event::PointerMoved(hover)]);
        let _ = run(vec![
            egui::Event::PointerMoved(hover),
            egui::Event::MouseWheel {
                unit: egui::MouseWheelUnit::Point,
                delta: vec2(0.0, -60.0),
                phase: egui::TouchPhase::Move,
                source: egui::MouseWheelSource::Unknown,
                modifiers: Modifiers::NONE,
            },
        ]);
        let wheeled = run(vec![egui::Event::PointerMoved(hover)]);
        let handle_after = horizontal_handle(&wheeled).expect("handle must still be drawn");
        assert!(
            (handle_after.left() - handle.left()).abs() < 0.5,
            "wheel over a short table must not move it sideways: {:?} -> {:?}",
            handle,
            handle_after
        );
        let row_tops = |out: &egui::FullOutput| -> Vec<i32> {
            out.shapes
                .iter()
                .filter_map(|cs| match &cs.shape {
                    egui::Shape::Text(t) if t.galley.text() == "cmd.exe" => {
                        Some(t.pos.y.round() as i32)
                    }
                    _ => None,
                })
                .collect()
        };
        assert_eq!(
            row_tops(&first),
            row_tops(&wheeled),
            "wheel over a short table must not scroll its rows"
        );
    }

    #[test]
    fn nav_entry_geometry_matches_the_shifted_icon_layout() {
        let content_w = NAV_RAIL_W - 16.0; // 8 px inner margins on both sides
        // The icon clears the 3 px gold active-index bar and ends before the
        // ledger number; the number ends before the text column.
        assert!(NAV_ICON_X >= 6.0);
        let icon_right = NAV_ICON_X + NAV_ICON_SIZE;
        assert!(icon_right + 4.0 <= NAV_NUM_X, "number overlaps the icon");
        let num_right = NAV_NUM_X + 14.0; // two monospace digits at 10 px
        assert!(num_right + 4.0 <= NAV_TEXT_X, "text overlaps the number");
        // The icon is vertically centred in the entry; text starts near the top.
        assert!(NAV_ICON_SIZE <= NAV_ITEM_H);
        assert!(NAV_ICON_X + NAV_ICON_SIZE <= content_w);
        // Even after the shift the text column keeps room for the hint inside
        // the rail (8 px right padding plus the elision in paint_nav_line).
        assert!(
            content_w - 8.0 - NAV_TEXT_X >= 110.0,
            "text column {} is too narrow",
            content_w - 8.0 - NAV_TEXT_X
        );
    }

    #[test]
    fn every_nav_icon_paints_shapes_inside_its_own_box() {
        use eframe::egui::{self, pos2, vec2, Rect};
        let ctx = egui::Context::default();
        setup_style(&ctx);
        let origin = |i: usize| {
            Rect::from_min_size(
                pos2(10.0 + i as f32 * 40.0, 20.0),
                vec2(NAV_ICON_SIZE, NAV_ICON_SIZE),
            )
        };
        let mut out = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(400.0, 200.0))),
                ..Default::default()
            },
            |ui| {
                let painter = ui.painter().clone();
                for (i, page) in Page::ALL.into_iter().enumerate() {
                    page_icon(&painter, origin(i), page, col_ink());
                }
            },
        );
        out.textures_delta.clear();
        let bounds: Vec<Rect> = out
            .shapes
            .iter()
            .map(|cs| cs.shape.visual_bounding_rect())
            .filter(|r| r.is_finite() && r.is_positive())
            .collect();
        let boxes: Vec<Rect> = (0..Page::ALL.len())
            .map(|i| origin(i).expand(2.0))
            .collect();
        for (i, page) in Page::ALL.into_iter().enumerate() {
            let count = bounds.iter().filter(|r| boxes[i].intersects(**r)).count();
            assert!(
                count >= 1,
                "nav icon {:?} painted nothing in its box",
                page.icon()
            );
        }
        // The 20 px icons sit in 40 px slots: every shape belongs to exactly
        // one icon and none spills into a neighbouring slot.
        for r in bounds.iter().filter(|r| boxes.iter().any(|b| b.intersects(**r))) {
            let owners = boxes.iter().filter(|b| b.intersects(*r)).count();
            assert_eq!(owners, 1, "icon shape {r:?} intersects {owners} icon boxes");
        }
    }
}
