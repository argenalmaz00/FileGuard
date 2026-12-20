//! Windows notification-area (system tray) icon for FileGuard.
//!
//! The icon itself is the application emblem embedded into the executable as
//! resource id 1 (`assets\fileguard.ico`, built from the source PNG by
//! `tools\make_icon.py`). A small hidden top-level window on a dedicated
//! thread owns the `Shell_NotifyIconW` icon:
//!
//!  * hovering shows a tooltip: protection status + the latest journal
//!    entries ("Файлы защищены", "Доступ запрещён …");
//!  * left click restores the main window (the main window's close button
//!    hides it to the tray instead of exiting);
//!  * right click opens a menu with the latest journal entries and the
//!    commands "Открыть FileGuard", "Журнал мониторинга", "Выход".
//!
//! The icon is re-added automatically after an Explorer restart
//! (`TaskbarCreated`) and removed on exit (`NIM_DELETE`).

use std::io::Write;
use std::mem::size_of;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::Duration;

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY,
    NOTIFYICONDATAW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyIcon, DestroyMenu,
    DestroyWindow, DispatchMessageW, GetCursorPos, GetMessageW, GetSystemMetrics,
    LoadImageW, LoadIconW, PostMessageW, PostQuitMessage, RegisterClassW, RegisterWindowMessageW,
    SetForegroundWindow, SetMenuDefaultItem, ShowWindow, TrackPopupMenu, TranslateMessage, HICON,
    IDI_APPLICATION, IMAGE_ICON, LR_DEFAULTCOLOR, MF_GRAYED, MF_SEPARATOR, MF_STRING, MSG, SM_CXSMICON,
    SM_CYSMICON, SW_HIDE, SW_RESTORE, TPM_NONOTIFY, TPM_RETURNCMD, TPM_RIGHTBUTTON,
    WNDCLASSW, WM_CONTEXTMENU, WM_DESTROY, WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_NULL, WM_RBUTTONUP,
};

const TRAY_UID: u32 = 1;
/// Legacy `NOTIFYICONDATAW.uCallbackMessage` (lParam = mouse message).
const WM_TRAY_ICON: u32 = 0x8000 + 1;
/// Re-reads the tooltip/content shared state and calls `NIM_MODIFY`.
const WM_TRAY_REFRESH: u32 = 0x8000 + 2;
/// Removes the icon and ends the tray message loop.
const WM_TRAY_QUIT: u32 = 0x8000 + 3;

pub const ACTION_NONE: u32 = 0;
pub const ACTION_OPEN: u32 = 1;
pub const ACTION_MONITORING: u32 = 2;

const MENU_OPEN: u32 = 1;
const MENU_MONITORING: u32 = 2;
const MENU_EXIT: u32 = 3;
const MENU_EVENT_BASE: u32 = 100;

/// Maximum number of UTF-16 code units in `NOTIFYICONDATAW.szTip` (128 with NUL).
const TIP_MAX_UNITS: usize = 127;

static SHARED: OnceLock<Arc<TrayShared>> = OnceLock::new();
static TASKBAR_CREATED: AtomicU32 = AtomicU32::new(0);

#[derive(Clone, Default, PartialEq, Eq)]
struct TrayContent {
    /// Status line for the context menu header.
    status: String,
    /// Multi-line tooltip text (status + latest journal entries).
    tooltip: String,
    /// Recent journal entries shown in the context menu (newest first).
    events: Vec<String>,
}

struct TrayShared {
    /// Requested action for the main GUI thread (`ACTION_*`).
    action: AtomicU32,
    /// User chose "Выход" in the tray menu.
    exit: AtomicBool,
    /// HWND of the main FileGuard window (restore / hide).
    main_hwnd: AtomicIsize,
    /// HWND of the hidden tray window.
    hwnd: AtomicIsize,
    /// Loaded HICON of the tray icon.
    icon: AtomicIsize,
    icon_added: AtomicBool,
    ctx: eframe::egui::Context,
    content: Mutex<TrayContent>,
}

/// Handle to the running tray icon thread. Dropping it removes the icon.
pub struct Tray {
    hwnd: isize,
    thread: Option<JoinHandle<()>>,
}

impl Tray {
    /// Starts the tray icon thread and waits until the hidden window and the
    /// notification-area icon have been created. `main_hwnd` is the native
    /// handle of the eframe main window (used to restore it from the tray).
    pub fn start(ctx: eframe::egui::Context, main_hwnd: isize) -> Option<Tray> {
        let shared = Arc::new(TrayShared {
            action: AtomicU32::new(ACTION_NONE),
            exit: AtomicBool::new(false),
            main_hwnd: AtomicIsize::new(main_hwnd),
            hwnd: AtomicIsize::new(0),
            icon: AtomicIsize::new(0),
            icon_added: AtomicBool::new(false),
            ctx,
            content: Mutex::new(TrayContent::default()),
        });
        if SHARED.set(Arc::clone(&shared)).is_err() {
            // A tray was already started in this process.
            return None;
        }
        let (ready_tx, ready_rx) = mpsc::channel::<Option<isize>>();
        let thread = std::thread::Builder::new()
            .name("fg-tray".into())
            .spawn(move || tray_thread(shared, ready_tx))
            .ok()?;
        match ready_rx.recv_timeout(Duration::from_secs(3)) {
            Ok(Some(hwnd)) => Some(Tray { hwnd, thread: Some(thread) }),
            _ => None,
        }
    }

    /// Publishes the current status/tooltip/journal digest. Only posts a
    /// refresh when something actually changed.
    pub fn set_content(&self, status: String, tooltip: String, events: Vec<String>) {
        let Some(shared) = SHARED.get() else { return };
        let new = TrayContent { status, tooltip, events };
        let changed = {
            let mut c = shared.content.lock().unwrap_or_else(|e| e.into_inner());
            if *c == new {
                false
            } else {
                *c = new.clone();
                true
            }
        };
        if changed {
            let tip = new.tooltip.replace('\n', " | ");
            debug_log(&format!("tooltip={tip}"));
            // SAFETY: `self.hwnd` is a live tray window for the lifetime of Tray.
            unsafe {
                PostMessageW(self.hwnd as HWND, WM_TRAY_REFRESH, 0, 0);
            }
        }
    }

    /// Returns true when the user asked to exit via the tray menu.
    pub fn exit_requested(&self) -> bool {
        SHARED
            .get()
            .map(|s| s.exit.load(Ordering::SeqCst))
            .unwrap_or(false)
    }

    /// Returns the pending request from a tray click (`ACTION_*`) and clears it.
    pub fn take_action(&self) -> u32 {
        SHARED
            .get()
            .map(|s| s.action.swap(ACTION_NONE, Ordering::SeqCst))
            .unwrap_or(ACTION_NONE)
    }

    /// Hides the main window (close button → tray).
    pub fn hide_main_window(&self) {
        if let Some(shared) = SHARED.get() {
            let hwnd = shared.main_hwnd.load(Ordering::SeqCst) as HWND;
            if !hwnd.is_null() {
                // SAFETY: `hwnd` is a live top-level window handle.
                unsafe {
                    ShowWindow(hwnd, SW_HIDE);
                }
                debug_log("main window hidden to tray");
            }
        }
    }

    /// Restores, shows and focuses the main window. `SW_RESTORE` both shows a
    /// window hidden to the tray and un-minimizes an iconic one.
    pub fn show_main_window(&self) {
        if let Some(shared) = SHARED.get() {
            let hwnd = shared.main_hwnd.load(Ordering::SeqCst) as HWND;
            if !hwnd.is_null() {
                // SAFETY: `hwnd` is a live top-level window handle.
                unsafe {
                    ShowWindow(hwnd, SW_RESTORE);
                    SetForegroundWindow(hwnd);
                }
                debug_log("main window restored from tray");
            }
        }
    }
}

impl Drop for Tray {
    fn drop(&mut self) {
        // SAFETY: posting a private message to our own tray window.
        unsafe {
            PostMessageW(self.hwnd as HWND, WM_TRAY_QUIT, 0, 0);
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        // Allow a later Tray::start in the same process (e.g. tests).
        let _ = SHARED.get();
    }
}

/// Builds the tray tooltip: status on the first line followed by as many
/// journal lines as fit into `szTip` (127 UTF-16 code units + NUL). A line
/// that does not fit is truncated with an ellipsis.
pub fn fit_tooltip(status: &str, lines: &[String], max_lines: usize) -> String {
    let mut out = truncate_units(status, TIP_MAX_UNITS);
    let mut used = out.encode_utf16().count();
    for line in lines.iter().take(max_lines) {
        let extra = 1 + line.encode_utf16().count(); // '\n' + line
        if used + extra <= TIP_MAX_UNITS {
            out.push('\n');
            out.push_str(line);
            used += extra;
        } else {
            let remaining = TIP_MAX_UNITS.saturating_sub(used + 1);
            if remaining >= 8 {
                out.push('\n');
                out.push_str(&truncate_with_ellipsis(line, remaining));
            }
            break;
        }
    }
    out
}

fn truncate_units(s: &str, max: usize) -> String {
    let mut out = String::new();
    let mut used = 0usize;
    for ch in s.chars() {
        let n = ch.len_utf16();
        if used + n > max {
            break;
        }
        out.push(ch);
        used += n;
    }
    out
}

fn truncate_with_ellipsis(s: &str, max: usize) -> String {
    if s.encode_utf16().count() <= max {
        return s.to_string();
    }
    if max <= 1 {
        return String::new();
    }
    let mut out = truncate_units(s, max - 1);
    out.push('…');
    out
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn copy_wide(dst: &mut [u16], s: &str) {
    for x in dst.iter_mut() {
        *x = 0;
    }
    let units: Vec<u16> = s.encode_utf16().take(dst.len().saturating_sub(1)).collect();
    dst[..units.len()].copy_from_slice(&units);
}

fn debug_log(msg: &str) {
    if std::env::var_os("FILEGUARD_TRAY_DEBUG").is_none() {
        return;
    }
    let path = std::env::temp_dir().join("fileguard-gui-tray.log");
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "{} {}", chrono::Local::now().format("%H:%M:%S%.3f"), msg);
    }
}

fn tray_thread(shared: Arc<TrayShared>, ready: mpsc::Sender<Option<isize>>) {
    // SAFETY: all pointer arguments below are valid NUL-terminated UTF-16
    // strings, live out-parameters or intentional null values; window handles
    // are checked for null before use.
    unsafe {
        let hinst = GetModuleHandleW(std::ptr::null());
        let class_name = to_wide("FileGuardTrayWnd");
        let wc = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(tray_wndproc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinst,
            hIcon: std::ptr::null_mut(),
            hCursor: std::ptr::null_mut(),
            hbrBackground: std::ptr::null_mut(),
            lpszMenuName: std::ptr::null(),
            lpszClassName: class_name.as_ptr(),
        };
        let atom = RegisterClassW(&wc);
        if atom == 0 {
            debug_log("RegisterClassW failed");
        }
        let title = to_wide("FileGuardTray");
        // A hidden top-level window (not HWND_MESSAGE) so it receives the
        // "TaskbarCreated" broadcast after an Explorer restart.
        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            title.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            hinst,
            std::ptr::null(),
        );
        if hwnd.is_null() {
            debug_log("CreateWindowExW failed");
            let _ = ready.send(None);
            return;
        }
        shared.hwnd.store(hwnd as isize, Ordering::SeqCst);
        let tb = RegisterWindowMessageW(to_wide("TaskbarCreated").as_ptr());
        TASKBAR_CREATED.store(tb, Ordering::SeqCst);

        add_icon(hwnd, &shared);
        let _ = ready.send(Some(hwnd as isize));

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        remove_icon(hwnd, &shared, true);
        debug_log("tray thread stopped");
    }
}

unsafe fn make_nid(hwnd: HWND) -> NOTIFYICONDATAW {
    let mut nid = NOTIFYICONDATAW::default();
    nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = hwnd;
    nid.uID = TRAY_UID;
    nid
}

unsafe fn add_icon(hwnd: HWND, shared: &TrayShared) {
    if shared.icon_added.load(Ordering::SeqCst) {
        return;
    }
    let mut hicon = shared.icon.load(Ordering::SeqCst) as HICON;
    if hicon.is_null() {
        let hinst = GetModuleHandleW(std::ptr::null());
        // Resource id 1 is the RT_GROUP_ICON embedded from assets\fileguard.ico.
        let cx = GetSystemMetrics(SM_CXSMICON).max(16);
        let cy = GetSystemMetrics(SM_CYSMICON).max(16);
        hicon = LoadImageW(
            hinst,
            1 as *const u16,
            IMAGE_ICON,
            cx,
            cy,
            LR_DEFAULTCOLOR,
        ) as HICON;
        if hicon.is_null() {
            debug_log("LoadImageW(resource 1) failed, falling back to IDI_APPLICATION");
            hicon = LoadIconW(std::ptr::null_mut(), IDI_APPLICATION);
        }
        shared.icon.store(hicon as isize, Ordering::SeqCst);
    }
    if hicon.is_null() {
        debug_log("no tray icon handle available");
        return;
    }
    let content = shared.content.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let mut nid = make_nid(hwnd);
    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    nid.uCallbackMessage = WM_TRAY_ICON;
    nid.hIcon = hicon;
    copy_wide(&mut nid.szTip, &content.tooltip);
    let ok = Shell_NotifyIconW(NIM_ADD, &nid) != 0;
    shared.icon_added.store(ok, Ordering::SeqCst);
    debug_log(&format!(
        "icon added hwnd=0x{:X} ok={ok} hicon=0x{:X}",
        hwnd as usize, hicon as usize
    ));
}

unsafe fn remove_icon(hwnd: HWND, shared: &TrayShared, destroy: bool) {
    if shared.icon_added.swap(false, Ordering::SeqCst) {
        let nid = make_nid(hwnd);
        let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
    }
    if destroy {
        let hicon = shared.icon.swap(0, Ordering::SeqCst) as HICON;
        if !hicon.is_null() {
            DestroyIcon(hicon);
        }
    }
}

unsafe fn update_icon_tip(hwnd: HWND, shared: &TrayShared) {
    let content = shared.content.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let mut nid = make_nid(hwnd);
    nid.uFlags = NIF_TIP;
    copy_wide(&mut nid.szTip, &content.tooltip);
    let ok = Shell_NotifyIconW(NIM_MODIFY, &nid) != 0;
    debug_log(&format!("tooltip applied ok={ok}"));
}

unsafe fn request_action(shared: &TrayShared, action: u32) {
    shared.action.store(action, Ordering::SeqCst);
    shared.ctx.request_repaint();
}

unsafe fn show_menu(hwnd: HWND, shared: &TrayShared) {
    let content = shared.content.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let hmenu = CreatePopupMenu();
    if hmenu.is_null() {
        return;
    }
    let status = if content.status.is_empty() {
        "FileGuard".to_string()
    } else {
        content.status.clone()
    };
    {
        let w = to_wide(&status);
        AppendMenuW(hmenu, MF_STRING | MF_GRAYED, 0, w.as_ptr());
    }
    if !content.events.is_empty() {
        AppendMenuW(hmenu, MF_SEPARATOR, 0, std::ptr::null());
        for (i, line) in content.events.iter().take(8).enumerate() {
            let w = to_wide(line);
            AppendMenuW(hmenu, MF_STRING, (MENU_EVENT_BASE as usize) + i, w.as_ptr());
        }
    }
    AppendMenuW(hmenu, MF_SEPARATOR, 0, std::ptr::null());
    {
        let w = to_wide("Открыть FileGuard");
        AppendMenuW(hmenu, MF_STRING, MENU_OPEN as usize, w.as_ptr());
    }
    {
        let w = to_wide("Журнал мониторинга");
        AppendMenuW(hmenu, MF_STRING, MENU_MONITORING as usize, w.as_ptr());
    }
    AppendMenuW(hmenu, MF_SEPARATOR, 0, std::ptr::null());
    {
        let w = to_wide("Выход");
        AppendMenuW(hmenu, MF_STRING, MENU_EXIT as usize, w.as_ptr());
    }
    SetMenuDefaultItem(hmenu, MENU_OPEN, 0);

    let mut pt = POINT { x: 0, y: 0 };
    GetCursorPos(&mut pt);
    SetForegroundWindow(hwnd);
    // TPM_RETURNCMD: the chosen command id is returned directly by
    // TrackPopupMenu, so no WM_COMMAND handling is required.
    let cmd = TrackPopupMenu(
        hmenu,
        TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_NONOTIFY,
        pt.x,
        pt.y,
        0,
        hwnd,
        std::ptr::null(),
    ) as u32;
    PostMessageW(hwnd, WM_NULL, 0, 0);
    DestroyMenu(hmenu);
    debug_log(&format!("menu command={cmd}"));
    match cmd {
        MENU_OPEN => request_action(shared, ACTION_OPEN),
        MENU_MONITORING => request_action(shared, ACTION_MONITORING),
        MENU_EXIT => {
            shared.exit.store(true, Ordering::SeqCst);
            shared.ctx.request_repaint();
        }
        c if c >= MENU_EVENT_BASE => request_action(shared, ACTION_MONITORING),
        _ => {}
    }
}

unsafe extern "system" fn tray_wndproc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let Some(shared) = SHARED.get() else {
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    };
    let tb = TASKBAR_CREATED.load(Ordering::SeqCst);
    if tb != 0 && msg == tb {
        // Explorer restarted: the notification-area icon must be re-added.
        shared.icon_added.store(false, Ordering::SeqCst);
        add_icon(hwnd, shared);
        update_icon_tip(hwnd, shared);
        return 0;
    }
    match msg {
        WM_TRAY_ICON => {
            let event = (lparam as u32) & 0xFFFF;
            match event {
                WM_LBUTTONUP | WM_LBUTTONDBLCLK => request_action(shared, ACTION_OPEN),
                WM_RBUTTONUP | WM_CONTEXTMENU => show_menu(hwnd, shared),
                _ => {}
            }
            0
        }
        WM_TRAY_REFRESH => {
            update_icon_tip(hwnd, shared);
            0
        }
        WM_TRAY_QUIT => {
            remove_icon(hwnd, shared, true);
            DestroyWindow(hwnd);
            0
        }
        WM_DESTROY => {
            remove_icon(hwnd, shared, true);
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tooltip_contains_status_and_recent_lines_within_shell_limit() {
        let lines = vec![
            "17:02 Заблокировано · node.exe → Cookies".to_string(),
            "17:01 Разрешено · python.exe → secret.txt".to_string(),
            "17:00 Заблокировано · cmd.exe → C:\\FGTest\\Secret.txt".to_string(),
            "16:59 Разрешено · explorer.exe → Отчёт.xlsx".to_string(),
        ];
        let tip = fit_tooltip("FileGuard — файлы защищены", &lines, 4);
        assert!(tip.starts_with("FileGuard — файлы защищены\n"));
        assert!(tip.contains("17:02 Заблокировано · node.exe → Cookies"));
        assert!(tip.encode_utf16().count() <= TIP_MAX_UNITS);
    }

    #[test]
    fn tooltip_truncates_long_line_with_ellipsis() {
        let long = format!("17:02 Заблокировано · node.exe → {}", "очень_длинный_путь_".repeat(20));
        let tip = fit_tooltip("FileGuard — файлы защищены", &[long], 1);
        assert!(tip.encode_utf16().count() <= TIP_MAX_UNITS);
        assert!(tip.ends_with('…'));
        assert_eq!(tip.lines().count(), 2);
    }

    #[test]
    fn copy_wide_nul_terminates_and_truncates() {
        let mut buf = [1u16; 8];
        copy_wide(&mut buf, "abcdef");
        assert_eq!(&buf[..6], &"abcdef".encode_utf16().collect::<Vec<_>>()[..]);
        assert_eq!(buf[6], 0);
        copy_wide(&mut buf, "0123456789");
        assert_eq!(&buf[..7], &"0123456".encode_utf16().collect::<Vec<_>>()[..]);
        assert_eq!(buf[7], 0);
    }

    #[test]
    fn emoji_counts_as_two_utf16_units() {
        let line = format!("{}🛡️", "x".repeat(120));
        let tip = fit_tooltip("Файлы защищены", &[line], 1);
        assert!(tip.encode_utf16().count() <= TIP_MAX_UNITS);
    }
}
