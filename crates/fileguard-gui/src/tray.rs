//! Windows notification-area (system tray) icon for FileGuard.
//!
//! The icon itself is the application emblem embedded into the executable as
//! resource id 1 (`assets\fileguard.ico`, built from the source PNG by
//! `tools\make_icon.py`). A small hidden top-level window on a dedicated
//! thread owns the `Shell_NotifyIconW` icon and a second hidden window renders
//! the hover popup.
//!
//!  * The icon uses the Shell notification-icon version 4 protocol
//!    (`NIM_SETVERSION` + `NOTIFYICON_VERSION_4`) without any classic
//!    `szTip` tooltip. Hovering the icon produces `NIN_POPUPOPEN` /
//!    `NIN_POPUPCLOSE`, which show/hide a custom dark popup rendered with GDI
//!    into a 32-bit ARGB DIB and presented through `UpdateLayeredWindow`
//!    (rounded corners, click-through, never takes focus).
//!  * The popup shows the protection status, two counters ("Заблокировано",
//!    "Разрешено"), the latest journal entries and the uptime.
//!  * Left click restores the main window (`ACTION_OPEN`); right click opens
//!    a context menu with the single command "Настройки"
//!    (`ACTION_SETTINGS`). Closing the menu or the popup never exits the
//!    application.
//!  * A second GUI launch does not start another process: it posts
//!    `WM_TRAY_ACTIVATE` to the running instance's tray window
//!    (`activate_existing`), which restores the main window (`ACTION_OPEN`).
//!    An `--autostart` second launch exits silently instead.
//!
//! The icon is re-added automatically after an Explorer restart
//! (`TaskbarCreated`) and removed on exit (`NIM_DELETE`).

use std::ffi::c_void;
use std::io::Write;
use std::mem::size_of;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{COLORREF, HWND, LPARAM, LRESULT, POINT, RECT, SIZE, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    CreateCompatibleDC, CreateDIBSection, CreateFontW, DeleteDC, DeleteObject, DrawTextW, GetDC,
    GetMonitorInfoW, MonitorFromPoint, ReleaseDC, SelectObject, SetBkMode, SetTextColor,
    AC_SRC_ALPHA, AC_SRC_OVER, ANTIALIASED_QUALITY, BITMAPINFO, BITMAPINFOHEADER, BI_RGB,
    BLENDFUNCTION, DEFAULT_CHARSET, DIB_RGB_COLORS, DRAW_TEXT_FORMAT, DT_END_ELLIPSIS, DT_NOPREFIX,
    DT_SINGLELINE, DT_VCENTER, FW_SEMIBOLD, HDC, HFONT, HGDIOBJ, MONITORINFO,
    MONITOR_DEFAULTTONEAREST, RGBQUAD, TRANSPARENT,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::HiDpi::GetDpiForWindow;
use windows_sys::Win32::UI::Shell::{
    Shell_NotifyIconGetRect, Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIM_ADD, NIM_DELETE,
    NIM_SETVERSION, NIN_POPUPCLOSE, NIN_POPUPOPEN, NIN_SELECT, NOTIFYICONDATAW,
    NOTIFYICONIDENTIFIER, NOTIFYICON_VERSION_4,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AllowSetForegroundWindow, AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW,
    DestroyIcon, DestroyMenu, DestroyWindow, DispatchMessageW, DrawIconEx, FindWindowW,
    GetCursorPos, GetMessageW, GetSystemMetrics, KillTimer, LoadIconW, LoadImageW, PostMessageW,
    PostQuitMessage, RegisterClassW, RegisterWindowMessageW, SetForegroundWindow,
    SetMenuDefaultItem, SetTimer, SetWindowPos, ShowWindow, SystemParametersInfoW, TrackPopupMenu,
    TranslateMessage, UpdateLayeredWindow, ASFW_ANY, DI_NORMAL, HICON, HTTRANSPARENT, HWND_TOPMOST,
    IDI_APPLICATION, IMAGE_ICON, LR_DEFAULTCOLOR, MA_NOACTIVATE, MF_STRING, MSG, SM_CXSCREEN,
    SM_CXSMICON, SM_CYSCREEN, SM_CYSMICON, SPI_GETWORKAREA, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE,
    SWP_NOZORDER, SW_HIDE, SW_SHOWNOACTIVATE, TPM_NONOTIFY, TPM_RETURNCMD,
    TPM_RIGHTBUTTON, ULW_ALPHA, WM_APP, WM_CONTEXTMENU, WM_DESTROY, WM_DISPLAYCHANGE,
    WM_ERASEBKGND, WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_MOUSEACTIVATE, WM_NCHITTEST, WM_NULL,
    WM_SETTINGCHANGE, WM_TIMER, WNDCLASSW, WS_EX_LAYERED, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW,
    WS_EX_TOPMOST, WS_EX_TRANSPARENT, WS_POPUP,
};

const TRAY_UID: u32 = 1;
/// `NOTIFYICONDATAW.uCallbackMessage`: in version 4 the low word of `lParam`
/// carries the notification event (`NIN_*`) and the high word the icon id.
const WM_TRAY_ICON: u32 = 0x8000 + 1;
/// Re-reads the shared info after `Tray::set_info` and refreshes the popup.
const WM_TRAY_REFRESH: u32 = 0x8000 + 2;
/// Removes the icon and ends the tray message loop (posted by `Drop`).
const WM_TRAY_QUIT: u32 = 0x8000 + 3;
/// Posted by a second GUI launch to the already running instance: restore
/// and focus its main window (`ACTION_OPEN`), even if it was started hidden
/// by the `--autostart` Run entry. Sent by `activate_existing`.
const WM_TRAY_ACTIVATE: u32 = WM_APP + 5;

/// `WM_USER + 1`: keyboard selection, same numeric value as `NIN_SELECT + 1`.
const NIN_KEYSELECT: u32 = 0x0401;

const TRAY_CLASS: &str = "FileGuardTrayWnd";
const POPUP_CLASS: &str = "FileGuardTrayPopupWnd";

const POPUP_TIMER_ID: usize = 1;
/// Hover poll interval: how often the cursor position is checked while the
/// popup is visible.
const POPUP_TIMER_MS: u32 = 180;
/// Grace period before hiding after the cursor left the icon/popup zone.
const POPUP_HIDE_DELAY_MS: u64 = 360;

pub const ACTION_NONE: u32 = 0;
/// Left click on the icon: show/restore the main window.
pub const ACTION_OPEN: u32 = 1;
/// Context-menu command "Настройки": open the settings page.
pub const ACTION_SETTINGS: u32 = 2;

const MENU_SETTINGS: u32 = 1;
const MENU_SETTINGS_LABEL: &str = "Настройки";

/// Maximum number of journal lines shown in the popup.
const MAX_RECENT: usize = 5;

// ---- popup palette (0xRRGGBB, matching the application theme) -------------
const C_BG: u32 = 0x0D121C;
const C_RECENT_BG: u32 = 0x131A27;
const C_CARD: u32 = 0x192232;
const C_BORDER: u32 = 0x2C3A52;
const C_TEXT: u32 = 0xE4EAF3;
const C_MUTED: u32 = 0x8E9EB5;
const C_GREEN: u32 = 0x34D399;
const C_RED: u32 = 0xF87171;
const C_AMBER: u32 = 0xFBBF24;

/// Single-line, vertically centred, no mnemonics, pixel ellipsis for
/// overlong text (journal lines, status).
const TEXT_FLAGS: DRAW_TEXT_FORMAT = DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX | DT_END_ELLIPSIS;

static SHARED: OnceLock<Arc<TrayShared>> = OnceLock::new();
static TASKBAR_CREATED: AtomicU32 = AtomicU32::new(0);

/// Content published by the main GUI thread and rendered in the popup.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrayInfo {
    /// Protection status, e.g. "Файлы защищены" / "Защита отключена" /
    /// "Служба недоступна".
    pub status: String,
    /// Blocked accesses counter.
    pub blocked: i64,
    /// Allowed accesses counter.
    pub allowed: i64,
    /// Latest journal entries, newest first, e.g.
    /// "16:53 Доступ запрещён: powershell.exe → report.docx".
    pub recent: Vec<String>,
    /// Already formatted uptime, e.g. "1 ч 05 мин" / "12 мин 03 с" / "45 с".
    pub uptime: String,
}

/// Formats an uptime in Russian:
/// "45 с" / "12 мин 03 с" / "1 ч 05 мин" / "2 д 03 ч 10 мин".
pub fn format_uptime(d: Duration) -> String {
    let total = d.as_secs();
    let days = total / 86_400;
    let hours = (total % 86_400) / 3_600;
    let mins = (total % 3_600) / 60;
    let secs = total % 60;
    if days > 0 {
        format!("{days} д {hours:02} ч {mins:02} мин")
    } else if hours > 0 {
        format!("{hours} ч {mins:02} мин")
    } else if mins > 0 {
        format!("{mins} мин {secs:02} с")
    } else {
        format!("{secs} с")
    }
}

/// Integer with space-separated thousands: 1234567 → "1 234 567".
fn format_count(n: i64) -> String {
    let neg = n < 0;
    let digits = n.unsigned_abs().to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3 + 1);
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

/// Lines shown in the "Последние действия" block: control characters are
/// flattened, blank lines skipped and at most `MAX_RECENT` newest entries
/// kept. Long lines are ellipsized at draw time by GDI (`DT_END_ELLIPSIS`).
fn recent_lines(info: &TrayInfo) -> Vec<String> {
    info.recent
        .iter()
        .map(|s| s.replace(['\r', '\n', '\t'], " "))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .take(MAX_RECENT)
        .collect()
}

/// Stores `new` into `slot`; returns true when the value actually changed.
fn update_info_if_changed(slot: &mut TrayInfo, new: TrayInfo) -> bool {
    if *slot == new {
        false
    } else {
        *slot = new;
        true
    }
}

/// True when the fields worth logging (everything except the ticking uptime)
/// differ.
fn info_summary_changed(a: &TrayInfo, b: &TrayInfo) -> bool {
    a.status != b.status || a.blocked != b.blocked || a.allowed != b.allowed || a.recent != b.recent
}

/// Color of the status line.
fn status_color(status: &str) -> u32 {
    let s = status.to_lowercase();
    if s.contains("недоступ") {
        C_RED
    } else if s.contains("отключ") {
        C_AMBER
    } else if s.contains("защищ") {
        C_GREEN
    } else {
        C_MUTED
    }
}

/// Journal lines are tinted by decision: red for blocked/access requests,
/// green for allowed accesses, neutral otherwise.
fn recent_color(line: &str) -> u32 {
    let s = line.to_lowercase();
    if s.contains("запрещ") || s.contains("запрос доступа") {
        C_RED
    } else if s.contains("разреш") {
        C_GREEN
    } else {
        C_TEXT
    }
}

/// 0xRRGGBB → Win32 `COLORREF` (0x00BBGGRR).
fn col_gdi(rgb: u32) -> COLORREF {
    ((rgb & 0x0000FF) << 16) | (rgb & 0x00FF00) | ((rgb & 0xFF0000) >> 16)
}

/// 0xRRGGBB → opaque 0xAARRGGBB pixel of a 32-bit top-down DIB.
fn col_px(rgb: u32) -> u32 {
    0xFF000000 | (rgb & 0x00FFFFFF)
}

// ---- geometry helpers ------------------------------------------------------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct RectI {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

impl RectI {
    fn from_rect(r: RECT) -> Self {
        Self {
            left: r.left,
            top: r.top,
            right: r.right,
            bottom: r.bottom,
        }
    }

    fn width(&self) -> i32 {
        (self.right - self.left).max(0)
    }

    fn height(&self) -> i32 {
        (self.bottom - self.top).max(0)
    }

    fn contains(&self, x: i32, y: i32) -> bool {
        x >= self.left && x < self.right && y >= self.top && y < self.bottom
    }

    fn inflate(&self, d: i32) -> Self {
        Self {
            left: self.left - d,
            top: self.top - d,
            right: self.right + d,
            bottom: self.bottom + d,
        }
    }
}

/// Computes the popup top-left corner next to the notification icon.
///
/// Preference order: above the icon, below it, to the right, to the left;
/// the result is always clamped into the monitor work area (keeping a small
/// margin) so the popup never lands under the taskbar or off-screen.
fn place_popup(icon: RectI, w: i32, h: i32, work: RectI, gap: i32) -> (i32, i32) {
    let margin = 4;
    let min_x = work.left + margin;
    let max_x = (work.right - w - margin).max(min_x);
    let min_y = work.top + margin;
    let max_y = (work.bottom - h - margin).max(min_y);
    let cx = icon.left + icon.width() / 2;
    let cy = icon.top + icon.height() / 2;

    // 1) above the icon (normal taskbar at the bottom of the screen)
    let above_y = icon.top - gap - h;
    if above_y >= min_y {
        return ((cx - w / 2).clamp(min_x, max_x), above_y.min(max_y));
    }
    // 2) below the icon (taskbar at the top of the screen)
    let below_y = icon.bottom + gap;
    if below_y + h <= work.bottom - margin {
        return ((cx - w / 2).clamp(min_x, max_x), below_y.max(min_y));
    }
    // 3) right of the icon (narrow work area / vertical taskbar)
    let right_x = (icon.right + gap).max(min_x);
    if right_x + w <= work.right - margin {
        let y = (cy - h / 2).clamp(min_y, max_y);
        return (right_x, y);
    }
    // 4) left of the icon
    let left_x = (icon.left - gap - w).min(max_x);
    if left_x >= work.left + margin {
        let y = (cy - h / 2).clamp(min_y, max_y);
        return (left_x, y);
    }
    // 5) degenerate case: clamp into the work area
    (
        (cx - w / 2).clamp(min_x, max_x),
        above_y.clamp(min_y, max_y),
    )
}

/// Decodes the low/high words of the notification-icon callback `lParam`:
/// returns `(event, icon_id)`.
fn decode_callback(lparam: LPARAM) -> (u32, u32) {
    let v = lparam as u32;
    (v & 0xFFFF, (v >> 16) & 0xFFFF)
}

/// Maps a context-menu command id to an `ACTION_*` value. Only the single
/// "Настройки" item exists; dismissing the menu (0) does nothing.
fn menu_command_action(cmd: u32) -> u32 {
    match cmd {
        MENU_SETTINGS => ACTION_SETTINGS,
        _ => ACTION_NONE,
    }
}

// ---- shared state ----------------------------------------------------------

struct PopupState {
    visible: bool,
    /// Screen rectangle of the popup window.
    rect: RectI,
    /// Screen rectangle reported by `Shell_NotifyIconGetRect` (or a cursor
    /// fallback), used to keep the popup open while hovering the icon.
    icon_zone: RectI,
    /// When the cursor was first seen outside `rect ∪ icon_zone` since the
    /// last time it was inside; drives the auto-hide delay.
    outside_since: Option<Instant>,
    /// Content revision currently rendered in the popup.
    rendered_rev: u64,
}

impl Default for PopupState {
    fn default() -> Self {
        Self {
            visible: false,
            rect: RectI::default(),
            icon_zone: RectI::default(),
            outside_since: None,
            rendered_rev: 0,
        }
    }
}

struct TrayShared {
    /// Pending request for the main GUI thread (`ACTION_*`).
    action: AtomicU32,
    /// HWND of the hidden tray window.
    hwnd: AtomicIsize,
    /// HWND of the hidden layered popup window.
    popup_hwnd: AtomicIsize,
    /// Loaded HICON of the tray icon (small size).
    icon: AtomicIsize,
    /// Larger HICON of the same resource for the popup header.
    popup_icon: AtomicIsize,
    icon_added: AtomicBool,
    ctx: eframe::egui::Context,
    /// Latest content published via `Tray::set_info`.
    info: Mutex<TrayInfo>,
    /// Incremented every time `info` changes; lets the popup timer detect
    /// that a redraw is due even if a refresh message was coalesced.
    revision: AtomicU64,
    /// Popup visibility/hover state; touched only on the tray thread.
    popup: Mutex<PopupState>,
}

/// Handle to the running tray icon thread. Dropping it removes the icon.
pub struct Tray {
    hwnd: isize,
    thread: Option<JoinHandle<()>>,
}

impl Tray {
    /// Starts the tray icon thread and waits until the hidden windows and the
    /// notification-area icon have been created.
    pub fn start(ctx: eframe::egui::Context) -> Option<Tray> {
        let shared = Arc::new(TrayShared {
            action: AtomicU32::new(ACTION_NONE),
            hwnd: AtomicIsize::new(0),
            popup_hwnd: AtomicIsize::new(0),
            icon: AtomicIsize::new(0),
            popup_icon: AtomicIsize::new(0),
            icon_added: AtomicBool::new(false),
            ctx,
            info: Mutex::new(TrayInfo::default()),
            revision: AtomicU64::new(0),
            popup: Mutex::new(PopupState::default()),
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
            Ok(Some(hwnd)) => Some(Tray {
                hwnd,
                thread: Some(thread),
            }),
            _ => None,
        }
    }

    /// Publishes the current tray content. Duplicate info is ignored; an
    /// actual change bumps the revision and asks the tray window to refresh
    /// the popup when it is visible.
    pub fn set_info(&self, info: TrayInfo) {
        let Some(shared) = SHARED.get() else { return };
        let (changed, summary) = {
            let mut cur = shared.info.lock().unwrap_or_else(|e| e.into_inner());
            let summary = info_summary_changed(&cur, &info);
            let changed = update_info_if_changed(&mut cur, info.clone());
            (changed, summary)
        };
        if !changed {
            return;
        }
        if summary {
            debug_log(&format!(
                "info status={:?} blocked={} allowed={} recent={}",
                info.status,
                info.blocked,
                info.allowed,
                info.recent.len()
            ));
        }
        shared.revision.fetch_add(1, Ordering::SeqCst);
        // SAFETY: `self.hwnd` is a live tray window for the lifetime of Tray.
        unsafe {
            PostMessageW(self.hwnd as HWND, WM_TRAY_REFRESH, 0, 0);
        }
    }

    /// Returns the pending request from a tray click (`ACTION_*`) and clears it.
    pub fn take_action(&self) -> u32 {
        SHARED
            .get()
            .map(|s| s.action.swap(ACTION_NONE, Ordering::SeqCst))
            .unwrap_or(ACTION_NONE)
    }

    /// Hides the main window to the notification area (close button). Uses
    /// the egui viewport command rather than `ShowWindow(SW_HIDE)` so winit's
    /// stored `VISIBLE` flag stays in sync; otherwise a later minimize or
    /// maximize on a window restored from `--autostart` hides it again.
    pub fn hide_main_window(&self) {
        if let Some(shared) = SHARED.get() {
            shared
                .ctx
                .send_viewport_cmd(eframe::egui::ViewportCommand::Visible(false));
            debug_log("main window hidden to tray");
        }
    }

    /// Shows, restores and focuses the main window.
    ///
    /// All transitions go through winit viewport commands, never raw
    /// `ShowWindow`: an `--autostart` window is created with winit's stored
    /// `VISIBLE` flag off, and a direct `ShowWindow(SW_RESTORE)` would leave
    /// it off. Clicking "Свернуть" afterwards makes winit apply
    /// `SW_MINIMIZE` and then `SW_HIDE` (because the flag still says
    /// invisible), so the window vanished like it had been closed. The
    /// commands run in order: show a tray-hidden window, un-minimize an
    /// iconic one, then bring it to the foreground.
    pub fn show_main_window(&self) {
        if let Some(shared) = SHARED.get() {
            shared
                .ctx
                .send_viewport_cmd(eframe::egui::ViewportCommand::Visible(true));
            shared
                .ctx
                .send_viewport_cmd(eframe::egui::ViewportCommand::Minimized(false));
            shared
                .ctx
                .send_viewport_cmd(eframe::egui::ViewportCommand::Focus);
            debug_log("main window restored from tray");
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
    }
}

/// Activates the already running FileGuard GUI instance (single-instance
/// hand-off from a second launch). Finds its hidden tray window class,
/// grants this process the right to hand over the foreground and posts
/// `WM_TRAY_ACTIVATE`, which makes the owner restore and focus its main
/// window. Retries for up to ~3 s to cover the startup race with a freshly
/// launched instance. Returns `true` when the message was posted.
pub fn activate_existing() -> bool {
    let class = to_wide(TRAY_CLASS);
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        // SAFETY: `class` is a valid NUL-terminated UTF-16 class name; an
        // empty window title matches any window of that class.
        let hwnd = unsafe { FindWindowW(class.as_ptr(), std::ptr::null()) };
        if !hwnd.is_null() {
            // SAFETY: `hwnd` was returned by FindWindowW. The existing
            // instance's tray window restores its own main window; allowing
            // it to take the foreground makes SetForegroundWindow succeed.
            unsafe {
                AllowSetForegroundWindow(ASFW_ANY);
                PostMessageW(hwnd, WM_TRAY_ACTIVATE, 0, 0);
            }
            debug_log("posted WM_TRAY_ACTIVATE to existing instance");
            return true;
        }
        if Instant::now() >= deadline {
            debug_log("activate_existing: no running tray window found");
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn debug_log(msg: &str) {
    if std::env::var_os("FILEGUARD_TRAY_DEBUG").is_none() {
        return;
    }
    let path = std::env::temp_dir().join("fileguard-gui-tray.log");
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        let _ = writeln!(f, "{} {}", chrono::Local::now().format("%H:%M:%S%.3f"), msg);
    }
}

// ---- offscreen popup rendering ---------------------------------------------

/// Layout of the popup in physical pixels for a given DPI scale and number
/// of journal lines.
struct Layout {
    w: i32,
    h: i32,
    radius: i32,
    gap: i32,
    icon_x: i32,
    icon_y: i32,
    icon_size: i32,
    title: RECT,
    status: RECT,
    tile_blocked: RECT,
    tile_allowed: RECT,
    tile_radius: i32,
    tile_border: i32,
    dot_blocked: (i32, i32, i32),
    dot_allowed: (i32, i32, i32),
    label_blocked: RECT,
    label_allowed: RECT,
    value_blocked: RECT,
    value_allowed: RECT,
    recent_card: RECT,
    recent_radius: i32,
    recent_border: i32,
    section: RECT,
    lines_x: i32,
    lines_right: i32,
    lines_top: i32,
    line_h: i32,
    divider_y: i32,
    divider_x0: i32,
    divider_x1: i32,
    divider_h: i32,
    uptime: RECT,
}

/// All dimensions are designed at 96 DPI (logical pixels) and scaled by the
/// popup window's DPI.
fn compute_layout(scale: f32, line_count: usize) -> Layout {
    let p = |v: i32| -> i32 { (v as f32 * scale).round() as i32 };
    let w = p(360);
    let pad = p(14);
    let radius = p(12);
    let gap = p(8);
    let icon_size = p(30);
    let icon_x = pad;
    let icon_y = pad + p(2);
    let text_x = icon_x + icon_size + p(12);
    let title = RECT {
        left: text_x,
        top: pad - p(2),
        right: w - pad,
        bottom: pad - p(2) + p(21),
    };
    let status = RECT {
        left: text_x,
        top: pad + p(17),
        right: w - pad,
        bottom: pad + p(17) + p(18),
    };

    let tiles_top = pad + p(32) + p(14);
    let tiles_gap = p(10);
    let tile_w = (w - 2 * pad - tiles_gap) / 2;
    let tile_h = p(62);
    let tile_blocked = RECT {
        left: pad,
        top: tiles_top,
        right: pad + tile_w,
        bottom: tiles_top + tile_h,
    };
    let tile_allowed = RECT {
        left: pad + tile_w + tiles_gap,
        top: tiles_top,
        right: w - pad,
        bottom: tiles_top + tile_h,
    };
    let tile_radius = p(10);
    let tile_border = p(1).max(1);
    let dot_r = p(3).max(2);
    let dot_blocked = (tile_blocked.left + p(19), tile_blocked.top + p(19), dot_r);
    let dot_allowed = (tile_allowed.left + p(19), tile_allowed.top + p(19), dot_r);
    let label_top = tile_blocked.top + p(10);
    let label_bottom = label_top + p(18);
    let value_top = tile_blocked.top + p(28);
    let value_bottom = value_top + p(28);
    let label_blocked = RECT {
        left: tile_blocked.left + p(30),
        top: label_top,
        right: tile_blocked.right - p(12),
        bottom: label_bottom,
    };
    let label_allowed = RECT {
        left: tile_allowed.left + p(30),
        top: label_top,
        right: tile_allowed.right - p(12),
        bottom: label_bottom,
    };
    let value_blocked = RECT {
        left: tile_blocked.left + p(14),
        top: value_top,
        right: tile_blocked.right - p(12),
        bottom: value_bottom,
    };
    let value_allowed = RECT {
        left: tile_allowed.left + p(14),
        top: value_top,
        right: tile_allowed.right - p(12),
        bottom: value_bottom,
    };

    let recent_top = tile_blocked.bottom + p(14);
    let section_top = recent_top + p(10);
    let section_h = p(18);
    let section = RECT {
        left: pad + p(12),
        top: section_top,
        right: w - pad - p(12),
        bottom: section_top + section_h,
    };
    let lines_top = section_top + section_h + p(6);
    let line_h = p(22);
    let n = line_count.max(1) as i32;
    let recent_bottom = lines_top + n * line_h + p(8);
    let recent_card = RECT {
        left: pad,
        top: recent_top,
        right: w - pad,
        bottom: recent_bottom,
    };
    let divider_y = recent_bottom + p(9);
    let uptime_top = divider_y + p(8);
    let uptime = RECT {
        left: pad + p(2),
        top: uptime_top,
        right: w - pad,
        bottom: uptime_top + p(18),
    };
    let h = uptime.bottom + pad - p(1);
    Layout {
        w,
        h,
        radius,
        gap,
        icon_x,
        icon_y,
        icon_size,
        title,
        status,
        tile_blocked,
        tile_allowed,
        tile_radius,
        tile_border,
        dot_blocked,
        dot_allowed,
        label_blocked,
        label_allowed,
        value_blocked,
        value_allowed,
        recent_card,
        recent_radius: tile_radius,
        recent_border: tile_border,
        section,
        lines_x: pad + p(12),
        lines_right: w - pad - p(12),
        lines_top,
        line_h,
        divider_y,
        divider_x0: pad + p(2),
        divider_x1: w - pad - p(2),
        divider_h: p(1).max(1),
        uptime,
    }
}

/// Signed distance from point `(px, py)` to a rounded rectangle
/// `[x0, x1] × [y0, y1]` with corner radius `r` (negative inside).
fn sdf_round_rect(px: f32, py: f32, x0: f32, y0: f32, x1: f32, y1: f32, r: f32) -> f32 {
    let cx = (x0 + x1) * 0.5;
    let cy = (y0 + y1) * 0.5;
    let hx = ((x1 - x0) * 0.5 - r).max(0.0);
    let hy = ((y1 - y0) * 0.5 - r).max(0.0);
    let qx = (px - cx).abs() - hx;
    let qy = (py - cy).abs() - hy;
    let ox = qx.max(0.0);
    let oy = qy.max(0.0);
    (ox * ox + oy * oy).sqrt() + qx.max(qy).min(0.0) - r
}

/// Alpha-composites `color` (0xRRGGBB) with coverage `cov` over an opaque
/// pixel of the canvas.
fn blend_over(buf: &mut [u32], w: i32, h: i32, x: i32, y: i32, color: u32, cov: f32) {
    if x < 0 || y < 0 || x >= w || y >= h {
        return;
    }
    let cov = cov.clamp(0.0, 1.0);
    let idx = (y * w + x) as usize;
    let dst = buf[idx];
    let inv = 1.0 - cov;
    let sr = ((color >> 16) & 0xFF) as f32;
    let sg = ((color >> 8) & 0xFF) as f32;
    let sb = (color & 0xFF) as f32;
    let dr = ((dst >> 16) & 0xFF) as f32;
    let dg = ((dst >> 8) & 0xFF) as f32;
    let db = (dst & 0xFF) as f32;
    let r = (sr * cov + dr * inv).round() as u32;
    let g = (sg * cov + dg * inv).round() as u32;
    let b = (sb * cov + db * inv).round() as u32;
    buf[idx] = 0xFF000000 | (r << 16) | (g << 8) | b;
}

/// Anti-aliased filled rounded rectangle.
fn fill_round_rect(
    buf: &mut [u32],
    w: i32,
    h: i32,
    x0: f32,
    y0: f32,
    x1: f32,
    y1: f32,
    radius: f32,
    color: u32,
) {
    let xs = ((x0 - 1.0).floor().max(0.0)) as i32;
    let xe = ((x1 + 1.0).ceil().min(w as f32)) as i32;
    let ys = ((y0 - 1.0).floor().max(0.0)) as i32;
    let ye = ((y1 + 1.0).ceil().min(h as f32)) as i32;
    for y in ys..ye {
        for x in xs..xe {
            let d = sdf_round_rect(x as f32 + 0.5, y as f32 + 0.5, x0, y0, x1, y1, radius);
            let cov = (0.5 - d).clamp(0.0, 1.0);
            if cov > 0.0 {
                blend_over(buf, w, h, x, y, color, cov);
            }
        }
    }
}

/// Anti-aliased filled circle.
fn fill_circle(buf: &mut [u32], w: i32, h: i32, cx: f32, cy: f32, r: f32, color: u32) {
    let xs = ((cx - r - 1.0).floor().max(0.0)) as i32;
    let xe = ((cx + r + 1.0).ceil().min(w as f32)) as i32;
    let ys = ((cy - r - 1.0).floor().max(0.0)) as i32;
    let ye = ((cy + r + 1.0).ceil().min(h as f32)) as i32;
    for y in ys..ye {
        for x in xs..xe {
            let dx = x as f32 + 0.5 - cx;
            let dy = y as f32 + 0.5 - cy;
            let d = (dx * dx + dy * dy).sqrt() - r;
            let cov = (0.5 - d).clamp(0.0, 1.0);
            if cov > 0.0 {
                blend_over(buf, w, h, x, y, color, cov);
            }
        }
    }
}

/// Card with a rounded border: border-coloured shape with the fill shape
/// inset by the border width.
fn fill_card(
    buf: &mut [u32],
    w: i32,
    h: i32,
    rect: RECT,
    radius: f32,
    border_w: f32,
    fill: u32,
    border: u32,
) {
    fill_round_rect(
        buf,
        w,
        h,
        rect.left as f32,
        rect.top as f32,
        rect.right as f32,
        rect.bottom as f32,
        radius,
        border,
    );
    let b = border_w.max(1.0);
    fill_round_rect(
        buf,
        w,
        h,
        rect.left as f32 + b,
        rect.top as f32 + b,
        rect.right as f32 - b,
        rect.bottom as f32 - b,
        (radius - b).max(0.0),
        fill,
    );
}

/// Paints all background chrome (cards, accent dots, divider) into the
/// opaque canvas. Text and the header icon are drawn afterwards by GDI.
fn paint_shapes(px: &mut [u32], layout: &Layout) {
    let w = layout.w;
    let h = layout.h;
    fill_card(
        px,
        w,
        h,
        layout.tile_blocked,
        layout.tile_radius as f32,
        layout.tile_border as f32,
        C_CARD,
        C_BORDER,
    );
    fill_card(
        px,
        w,
        h,
        layout.tile_allowed,
        layout.tile_radius as f32,
        layout.tile_border as f32,
        C_CARD,
        C_BORDER,
    );
    fill_card(
        px,
        w,
        h,
        layout.recent_card,
        layout.recent_radius as f32,
        layout.recent_border as f32,
        C_RECENT_BG,
        C_BORDER,
    );
    let (bx, by, br) = layout.dot_blocked;
    fill_circle(px, w, h, bx as f32 + 0.5, by as f32 + 0.5, br as f32, C_RED);
    let (ax, ay, ar) = layout.dot_allowed;
    fill_circle(
        px,
        w,
        h,
        ax as f32 + 0.5,
        ay as f32 + 0.5,
        ar as f32,
        C_GREEN,
    );
    // Thin divider between the journal card and the uptime line.
    fill_round_rect(
        px,
        w,
        h,
        layout.divider_x0 as f32,
        layout.divider_y as f32,
        layout.divider_x1 as f32,
        (layout.divider_y + layout.divider_h) as f32,
        layout.divider_h as f32 * 0.5,
        C_BORDER,
    );
}

unsafe fn make_font(px_height: i32, weight: u32, face: &str) -> HFONT {
    let name = to_wide(face);
    CreateFontW(
        -px_height.max(1),
        0,
        0,
        0,
        weight as i32,
        0,
        0,
        0,
        DEFAULT_CHARSET as u32,
        0,
        0,
        ANTIALIASED_QUALITY as u32,
        0,
        name.as_ptr(),
    )
}

unsafe fn draw_text(hdc: HDC, font: HFONT, text: &str, mut rect: RECT, color: u32, flags: u32) {
    if font.is_null() {
        return;
    }
    let old = SelectObject(hdc, font as HGDIOBJ);
    SetTextColor(hdc, col_gdi(color));
    SetBkMode(hdc, TRANSPARENT as i32);
    let wide = to_wide(text);
    DrawTextW(hdc, wide.as_ptr(), -1, &mut rect, flags);
    SelectObject(hdc, old);
}

/// Draws the header icon and every text element with GDI. The destination
/// memory DC holds the opaque canvas painted by `paint_shapes`.
unsafe fn paint_gdi(
    hdc: HDC,
    layout: &Layout,
    scale: f32,
    info: &TrayInfo,
    lines: &[String],
    hicon: HICON,
) {
    let p = |v: i32| -> i32 { (v as f32 * scale).round() as i32 };
    let f_title = make_font(p(15), FW_SEMIBOLD, "Segoe UI");
    let f_section = make_font(p(12), FW_SEMIBOLD, "Segoe UI");
    let f_small = make_font(p(12), 400, "Segoe UI");
    let f_body = make_font(p(13), 400, "Segoe UI");
    let f_number = make_font(p(23), FW_SEMIBOLD, "Segoe UI");

    if !hicon.is_null() {
        DrawIconEx(
            hdc,
            layout.icon_x,
            layout.icon_y,
            hicon,
            layout.icon_size,
            layout.icon_size,
            0,
            std::ptr::null_mut(),
            DI_NORMAL,
        );
    }

    draw_text(hdc, f_title, "FileGuard", layout.title, C_TEXT, TEXT_FLAGS);

    let status = info.status.trim();
    if status.is_empty() {
        draw_text(
            hdc,
            f_body,
            "Нет данных",
            layout.status,
            C_MUTED,
            TEXT_FLAGS,
        );
    } else {
        draw_text(
            hdc,
            f_body,
            status,
            layout.status,
            status_color(status),
            TEXT_FLAGS,
        );
    }

    draw_text(
        hdc,
        f_small,
        "Заблокировано",
        layout.label_blocked,
        C_MUTED,
        TEXT_FLAGS,
    );
    draw_text(
        hdc,
        f_small,
        "Разрешено",
        layout.label_allowed,
        C_MUTED,
        TEXT_FLAGS,
    );
    let blocked_text = format_count(info.blocked);
    let allowed_text = format_count(info.allowed);
    draw_text(
        hdc,
        f_number,
        &blocked_text,
        layout.value_blocked,
        C_RED,
        TEXT_FLAGS,
    );
    draw_text(
        hdc,
        f_number,
        &allowed_text,
        layout.value_allowed,
        C_GREEN,
        TEXT_FLAGS,
    );

    draw_text(
        hdc,
        f_section,
        "Последние действия",
        layout.section,
        C_MUTED,
        TEXT_FLAGS,
    );
    if lines.is_empty() {
        let rc = RECT {
            left: layout.lines_x,
            top: layout.lines_top,
            right: layout.lines_right,
            bottom: layout.lines_top + layout.line_h,
        };
        draw_text(hdc, f_body, "Пока нет событий", rc, C_MUTED, TEXT_FLAGS);
    } else {
        for (i, line) in lines.iter().enumerate() {
            let top = layout.lines_top + i as i32 * layout.line_h;
            let rc = RECT {
                left: layout.lines_x,
                top,
                right: layout.lines_right,
                bottom: top + layout.line_h,
            };
            draw_text(hdc, f_body, line, rc, recent_color(line), TEXT_FLAGS);
        }
    }

    let up = info.uptime.trim();
    let uptime_text = if up.is_empty() {
        "Время работы: —".to_string()
    } else {
        format!("Время работы: {up}")
    };
    draw_text(
        hdc,
        f_small,
        &uptime_text,
        layout.uptime,
        C_MUTED,
        TEXT_FLAGS,
    );

    for f in [f_title, f_section, f_small, f_body, f_number] {
        if !f.is_null() {
            DeleteObject(f as HGDIOBJ);
        }
    }
}

/// Builds the rounded-corner alpha mask of the panel and premultiplies the
/// RGB values at the anti-aliased corners (required by `UpdateLayeredWindow`
/// with `AC_SRC_ALPHA`). Everything strictly inside the panel becomes fully
/// opaque, transparent pixels outside stay zero.
fn apply_panel_mask(buf: &mut [u32], w: i32, h: i32, radius: f32) {
    for y in 0..h {
        for x in 0..w {
            let d = sdf_round_rect(
                x as f32 + 0.5,
                y as f32 + 0.5,
                0.0,
                0.0,
                w as f32,
                h as f32,
                radius,
            );
            let cov = (0.5 - d).clamp(0.0, 1.0);
            let idx = (y * w + x) as usize;
            let p = buf[idx];
            buf[idx] = if cov <= 0.0 {
                0
            } else if cov >= 1.0 {
                0xFF000000 | (p & 0x00FFFFFF)
            } else {
                let r = (((p >> 16) & 0xFF) as f32 * cov).round() as u32;
                let g = (((p >> 8) & 0xFF) as f32 * cov).round() as u32;
                let b = ((p & 0xFF) as f32 * cov).round() as u32;
                let a = (cov * 255.0).round() as u32;
                (a << 24) | (r << 16) | (g << 8) | b
            };
        }
    }
}

// ---- Win32 popup / tray plumbing -------------------------------------------

unsafe fn query_icon_rect(tray_hwnd: HWND) -> Option<RectI> {
    let id = NOTIFYICONIDENTIFIER {
        cbSize: size_of::<NOTIFYICONIDENTIFIER>() as u32,
        hWnd: tray_hwnd,
        uID: TRAY_UID,
        guidItem: std::mem::zeroed(),
    };
    let mut rc = RECT::default();
    let hr = Shell_NotifyIconGetRect(&id, &mut rc);
    if hr >= 0 && rc.right > rc.left && rc.bottom > rc.top {
        Some(RectI::from_rect(rc))
    } else {
        None
    }
}

/// Fallback anchor when `Shell_NotifyIconGetRect` is unavailable: a small
/// rectangle around the current cursor position.
unsafe fn cursor_icon_rect() -> RectI {
    let mut pt = POINT::default();
    GetCursorPos(&mut pt);
    RectI {
        left: pt.x - 16,
        top: pt.y - 16,
        right: pt.x + 16,
        bottom: pt.y + 16,
    }
}

unsafe fn work_area_for(point: POINT) -> RectI {
    let mon = MonitorFromPoint(point, MONITOR_DEFAULTTONEAREST);
    if !mon.is_null() {
        let mut mi = MONITORINFO {
            cbSize: size_of::<MONITORINFO>() as u32,
            rcMonitor: RECT::default(),
            rcWork: RECT::default(),
            dwFlags: 0,
        };
        if GetMonitorInfoW(mon, &mut mi) != 0 && mi.rcWork.right > mi.rcWork.left {
            return RectI::from_rect(mi.rcWork);
        }
    }
    let mut rc = RECT::default();
    if SystemParametersInfoW(SPI_GETWORKAREA, 0, &mut rc as *mut RECT as *mut c_void, 0) != 0
        && rc.right > rc.left
    {
        return RectI::from_rect(rc);
    }
    RectI {
        left: 0,
        top: 0,
        right: GetSystemMetrics(SM_CXSCREEN),
        bottom: GetSystemMetrics(SM_CYSCREEN),
    }
}

/// Renders the popup offscreen and presents it through
/// `UpdateLayeredWindow`. `fixed_pos` keeps the current top-left while the
/// popup is already visible (live refresh); otherwise the position is
/// computed next to `icon_rect` (or the cursor fallback). Returns the final
/// screen rectangle on success.
unsafe fn render_layered(
    popup_hwnd: HWND,
    shared: &TrayShared,
    fixed_pos: Option<(i32, i32)>,
    icon_rect: Option<RectI>,
) -> Option<RectI> {
    let info = shared
        .info
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let lines = recent_lines(&info);

    let dpi = {
        let d = GetDpiForWindow(popup_hwnd);
        if d == 0 {
            96
        } else {
            d
        }
    };
    let scale = dpi as f32 / 96.0;
    let layout = compute_layout(scale, lines.len());

    let (dst_x, dst_y) = if let Some(p) = fixed_pos {
        p
    } else {
        let icon = icon_rect.unwrap_or_else(|| cursor_icon_rect());
        let cx = icon.left + icon.width() / 2;
        let cy = icon.top + icon.height() / 2;
        let work = work_area_for(POINT { x: cx, y: cy });
        place_popup(icon, layout.w, layout.h, work, layout.gap)
    };
    let dst_rect = RectI {
        left: dst_x,
        top: dst_y,
        right: dst_x + layout.w,
        bottom: dst_y + layout.h,
    };

    let screen_dc = GetDC(std::ptr::null_mut());
    if screen_dc.is_null() {
        return None;
    }
    let mem_dc = CreateCompatibleDC(screen_dc);
    if mem_dc.is_null() {
        ReleaseDC(std::ptr::null_mut(), screen_dc);
        return None;
    }

    let bmi = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: layout.w,
            biHeight: -layout.h,
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB,
            biSizeImage: 0,
            biXPelsPerMeter: 0,
            biYPelsPerMeter: 0,
            biClrUsed: 0,
            biClrImportant: 0,
        },
        bmiColors: [RGBQUAD {
            rgbBlue: 0,
            rgbGreen: 0,
            rgbRed: 0,
            rgbReserved: 0,
        }],
    };
    let mut bits: *mut c_void = std::ptr::null_mut();
    let hbmp = CreateDIBSection(
        mem_dc,
        &bmi,
        DIB_RGB_COLORS,
        &mut bits,
        std::ptr::null_mut(),
        0,
    );
    if hbmp.is_null() || bits.is_null() {
        if !hbmp.is_null() {
            DeleteObject(hbmp as HGDIOBJ);
        }
        DeleteDC(mem_dc);
        ReleaseDC(std::ptr::null_mut(), screen_dc);
        debug_log("CreateDIBSection failed");
        return None;
    }
    let old_bmp = SelectObject(mem_dc, hbmp as HGDIOBJ);

    if let Some(px) = (bits as *mut u32).as_mut() {
        let count = (layout.w * layout.h) as usize;
        let px = std::slice::from_raw_parts_mut(px, count);
        let bg = col_px(C_BG);
        for p in px.iter_mut() {
            *p = bg;
        }
        paint_shapes(px, &layout);

        let big = shared.popup_icon.load(Ordering::SeqCst) as HICON;
        let hicon = if !big.is_null() {
            big
        } else {
            shared.icon.load(Ordering::SeqCst) as HICON
        };
        paint_gdi(mem_dc, &layout, scale, &info, &lines, hicon);
        apply_panel_mask(px, layout.w, layout.h, layout.radius as f32);
    }

    let pt_dst = POINT { x: dst_x, y: dst_y };
    let size = SIZE {
        cx: layout.w,
        cy: layout.h,
    };
    let pt_src = POINT { x: 0, y: 0 };
    let blend = BLENDFUNCTION {
        BlendOp: AC_SRC_OVER as u8,
        BlendFlags: 0,
        SourceConstantAlpha: 255,
        AlphaFormat: AC_SRC_ALPHA as u8,
    };
    let ok = UpdateLayeredWindow(
        popup_hwnd,
        std::ptr::null_mut(),
        &pt_dst,
        &size,
        mem_dc,
        &pt_src,
        0,
        &blend,
        ULW_ALPHA,
    ) != 0;

    SelectObject(mem_dc, old_bmp);
    DeleteObject(hbmp as HGDIOBJ);
    DeleteDC(mem_dc);
    ReleaseDC(std::ptr::null_mut(), screen_dc);

    if ok {
        Some(dst_rect)
    } else {
        debug_log("UpdateLayeredWindow failed");
        None
    }
}

/// Shows (or repositions/refreshes) the custom popup next to the tray icon.
unsafe fn show_popup(tray_hwnd: HWND, shared: &TrayShared) {
    let popup_hwnd = shared.popup_hwnd.load(Ordering::SeqCst) as HWND;
    if popup_hwnd.is_null() {
        return;
    }
    let was_visible = shared
        .popup
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .visible;
    let icon_rect = query_icon_rect(tray_hwnd).unwrap_or_else(|| cursor_icon_rect());
    if !was_visible {
        // Move the hidden popup onto the icon's monitor first so
        // `GetDpiForWindow` inside `render_layered` picks the right scale.
        let cx = icon_rect.left + icon_rect.width() / 2;
        let cy = icon_rect.top + icon_rect.height() / 2;
        SetWindowPos(
            popup_hwnd,
            std::ptr::null_mut(),
            cx,
            cy,
            0,
            0,
            SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
        );
    }
    let Some(rect) = render_layered(popup_hwnd, shared, None, Some(icon_rect)) else {
        return;
    };
    ShowWindow(popup_hwnd, SW_SHOWNOACTIVATE);
    // Keep the popup above the taskbar without activating it.
    SetWindowPos(
        popup_hwnd,
        HWND_TOPMOST,
        0,
        0,
        0,
        0,
        SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
    );
    let rev = shared.revision.load(Ordering::SeqCst);
    {
        let mut st = shared.popup.lock().unwrap_or_else(|e| e.into_inner());
        st.visible = true;
        st.rect = rect;
        st.icon_zone = icon_rect.inflate(4);
        st.outside_since = None;
        st.rendered_rev = rev;
    }
    SetTimer(popup_hwnd, POPUP_TIMER_ID, POPUP_TIMER_MS, None);
    if !was_visible {
        debug_log(&format!(
            "popup shown x={} y={} w={} h={} icon=({},{},{},{})",
            rect.left,
            rect.top,
            rect.width(),
            rect.height(),
            icon_rect.left,
            icon_rect.top,
            icon_rect.right,
            icon_rect.bottom
        ));
    }
}

/// Hides the popup if visible and stops the hover timer.
unsafe fn hide_popup(shared: &TrayShared, reason: &str) {
    let popup_hwnd = shared.popup_hwnd.load(Ordering::SeqCst) as HWND;
    let rect = {
        let mut st = shared.popup.lock().unwrap_or_else(|e| e.into_inner());
        if !st.visible {
            return;
        }
        st.visible = false;
        st.outside_since = None;
        st.rect
    };
    if !popup_hwnd.is_null() {
        KillTimer(popup_hwnd, POPUP_TIMER_ID);
        ShowWindow(popup_hwnd, SW_HIDE);
    }
    debug_log(&format!(
        "popup hidden x={} y={} w={} h={} reason={reason}",
        rect.left,
        rect.top,
        rect.width(),
        rect.height()
    ));
}

/// Re-renders the visible popup in place with the latest shared info.
unsafe fn refresh_popup(shared: &TrayShared) {
    let popup_hwnd = shared.popup_hwnd.load(Ordering::SeqCst) as HWND;
    if popup_hwnd.is_null() {
        return;
    }
    let top_left = {
        let st = shared.popup.lock().unwrap_or_else(|e| e.into_inner());
        if !st.visible {
            return;
        }
        (st.rect.left, st.rect.top)
    };
    let rev = shared.revision.load(Ordering::SeqCst);
    if let Some(rect) = render_layered(popup_hwnd, shared, Some(top_left), None) {
        let mut st = shared.popup.lock().unwrap_or_else(|e| e.into_inner());
        st.rect = rect;
        st.rendered_rev = rev;
    }
}

/// `NIN_POPUPCLOSE`: the cursor left the icon. If it is not already over the
/// popup, start the grace period (the timer hides the popup unless the
/// cursor comes back or moves onto the popup).
unsafe fn on_popup_close(shared: &TrayShared) {
    let mut pt = POINT::default();
    GetCursorPos(&mut pt);
    let mut st = shared.popup.lock().unwrap_or_else(|e| e.into_inner());
    if !st.visible {
        return;
    }
    let inside = st.rect.contains(pt.x, pt.y) || st.icon_zone.contains(pt.x, pt.y);
    if inside {
        st.outside_since = None;
    } else if st.outside_since.is_none() {
        st.outside_since = Some(Instant::now());
    }
}

/// Hover timer: hides the popup once the cursor has stayed outside the
/// popup/icon zone for `POPUP_HIDE_DELAY_MS`, and re-renders it when new
/// content (e.g. the ticking uptime) was published.
unsafe fn on_popup_timer(shared: &TrayShared) {
    let mut pt = POINT::default();
    GetCursorPos(&mut pt);

    let hide = {
        let mut st = shared.popup.lock().unwrap_or_else(|e| e.into_inner());
        if !st.visible {
            return;
        }
        let inside = st.rect.contains(pt.x, pt.y) || st.icon_zone.contains(pt.x, pt.y);
        if inside {
            st.outside_since = None;
            false
        } else {
            let now = Instant::now();
            let since = *st.outside_since.get_or_insert(now);
            now.duration_since(since) >= Duration::from_millis(POPUP_HIDE_DELAY_MS)
        }
    };
    if hide {
        hide_popup(shared, "hover-left");
        return;
    }

    let rev = shared.revision.load(Ordering::SeqCst);
    let needs_render = {
        let st = shared.popup.lock().unwrap_or_else(|e| e.into_inner());
        st.visible && st.rendered_rev != rev
    };
    if needs_render {
        refresh_popup(shared);
    }
}

// ---- tray thread -----------------------------------------------------------

unsafe fn make_nid(hwnd: HWND) -> NOTIFYICONDATAW {
    let mut nid = NOTIFYICONDATAW::default();
    nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = hwnd;
    nid.uID = TRAY_UID;
    nid
}

/// Loads the tray icon (small) and the popup header icon (large) from
/// resource id 1, falling back to `IDI_APPLICATION` for the tray icon.
unsafe fn ensure_icons(shared: &TrayShared) {
    let hinst = GetModuleHandleW(std::ptr::null());
    if shared.icon.load(Ordering::SeqCst) == 0 {
        // Resource id 1 is the RT_GROUP_ICON embedded from assets\fileguard.ico.
        let cx = GetSystemMetrics(SM_CXSMICON).max(16);
        let cy = GetSystemMetrics(SM_CYSMICON).max(16);
        let mut hicon =
            LoadImageW(hinst, 1 as *const u16, IMAGE_ICON, cx, cy, LR_DEFAULTCOLOR) as HICON;
        if hicon.is_null() {
            debug_log("LoadImageW(resource 1) failed, falling back to IDI_APPLICATION");
            hicon = LoadIconW(std::ptr::null_mut(), IDI_APPLICATION);
        }
        shared.icon.store(hicon as isize, Ordering::SeqCst);
    }
    if shared.popup_icon.load(Ordering::SeqCst) == 0 {
        let big = LoadImageW(hinst, 1 as *const u16, IMAGE_ICON, 48, 48, LR_DEFAULTCOLOR) as HICON;
        if !big.is_null() {
            shared.popup_icon.store(big as isize, Ordering::SeqCst);
        }
    }
}

/// Applies `NOTIFYICON_VERSION_4` to the icon: the callback then receives
/// `NIN_POPUPOPEN` / `NIN_POPUPCLOSE` / `NIN_SELECT` / `WM_CONTEXTMENU` with
/// the event in the low word of `lParam` and the icon id in the high word.
unsafe fn apply_icon_version(hwnd: HWND) -> bool {
    let mut nid = make_nid(hwnd);
    nid.uCallbackMessage = WM_TRAY_ICON;
    nid.Anonymous.uVersion = NOTIFYICON_VERSION_4;
    Shell_NotifyIconW(NIM_SETVERSION, &nid) != 0
}

/// Adds the notification icon. No `NIF_TIP` / `szTip` is ever supplied: the
/// classic tooltip is replaced by the custom popup above.
unsafe fn add_icon(hwnd: HWND, shared: &TrayShared) {
    if shared.icon_added.load(Ordering::SeqCst) {
        return;
    }
    ensure_icons(shared);
    let hicon = shared.icon.load(Ordering::SeqCst) as HICON;
    if hicon.is_null() {
        debug_log("no tray icon handle available");
        return;
    }
    let mut nid = make_nid(hwnd);
    nid.uFlags = NIF_MESSAGE | NIF_ICON;
    nid.uCallbackMessage = WM_TRAY_ICON;
    nid.hIcon = hicon;
    let ok = Shell_NotifyIconW(NIM_ADD, &nid) != 0;
    shared.icon_added.store(ok, Ordering::SeqCst);
    debug_log(&format!(
        "icon added hwnd=0x{:X} ok={ok} hicon=0x{:X}",
        hwnd as usize, hicon as usize
    ));
    if ok {
        let v_ok = apply_icon_version(hwnd);
        debug_log(&format!("version set v4 ok={v_ok}"));
    }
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
        let big = shared.popup_icon.swap(0, Ordering::SeqCst) as HICON;
        if !big.is_null() && big != hicon {
            DestroyIcon(big);
        }
    }
}

unsafe fn request_action(shared: &TrayShared, action: u32) {
    shared.action.store(action, Ordering::SeqCst);
    shared.ctx.request_repaint();
}

/// Context menu with the single command "Настройки". Dismissing the menu
/// returns 0 and does nothing.
unsafe fn show_menu(hwnd: HWND, shared: &TrayShared) {
    let hmenu = CreatePopupMenu();
    if hmenu.is_null() {
        return;
    }
    let label = to_wide(MENU_SETTINGS_LABEL);
    AppendMenuW(hmenu, MF_STRING, MENU_SETTINGS as usize, label.as_ptr());
    SetMenuDefaultItem(hmenu, MENU_SETTINGS, 0);

    let mut pt = POINT::default();
    GetCursorPos(&mut pt);
    // Required so the popup menu closes when the user clicks elsewhere.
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
    let action = menu_command_action(cmd);
    debug_log(&format!("menu command={cmd} action={action}"));
    if action != ACTION_NONE {
        request_action(shared, action);
    }
}

fn tray_thread(shared: Arc<TrayShared>, ready: mpsc::Sender<Option<isize>>) {
    // SAFETY: all pointer arguments below are valid NUL-terminated UTF-16
    // strings, live out-parameters or intentional null values; window handles
    // are checked for null before use.
    unsafe {
        let hinst = GetModuleHandleW(std::ptr::null());
        let class_name = to_wide(TRAY_CLASS);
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
            debug_log("RegisterClassW(tray) failed");
        }
        let popup_class = to_wide(POPUP_CLASS);
        let pwc = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(popup_wndproc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinst,
            hIcon: std::ptr::null_mut(),
            hCursor: std::ptr::null_mut(),
            hbrBackground: std::ptr::null_mut(),
            lpszMenuName: std::ptr::null(),
            lpszClassName: popup_class.as_ptr(),
        };
        if RegisterClassW(&pwc) == 0 {
            debug_log("RegisterClassW(popup) failed");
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
            debug_log("CreateWindowExW(tray) failed");
            let _ = ready.send(None);
            return;
        }
        shared.hwnd.store(hwnd as isize, Ordering::SeqCst);

        // Hidden, borderless, click-through layered window for the hover popup.
        let popup_title = to_wide("FileGuardTrayPopup");
        let popup = CreateWindowExW(
            WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_TOPMOST | WS_EX_LAYERED | WS_EX_TRANSPARENT,
            popup_class.as_ptr(),
            popup_title.as_ptr(),
            WS_POPUP,
            0,
            0,
            100,
            100,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            hinst,
            std::ptr::null(),
        );
        if popup.is_null() {
            debug_log("CreateWindowExW(popup) failed");
        }
        shared.popup_hwnd.store(popup as isize, Ordering::SeqCst);

        let tb = RegisterWindowMessageW(to_wide("TaskbarCreated").as_ptr());
        TASKBAR_CREATED.store(tb, Ordering::SeqCst);

        add_icon(hwnd, &shared);
        let _ = ready.send(Some(hwnd as isize));

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        let popup = shared.popup_hwnd.load(Ordering::SeqCst) as HWND;
        if !popup.is_null() {
            DestroyWindow(popup);
        }
        remove_icon(hwnd, &shared, true);
        debug_log("tray thread stopped");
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
        // Explorer restarted: the notification-area icon must be re-added
        // and switched back to version 4.
        hide_popup(shared, "taskbar");
        shared.icon_added.store(false, Ordering::SeqCst);
        add_icon(hwnd, shared);
        return 0;
    }
    match msg {
        WM_TRAY_ICON => {
            let (event, id) = decode_callback(lparam);
            debug_log(&format!(
                "callback event=0x{event:X} id={id} wparam=0x{:X} lparam=0x{:X}",
                wparam as usize, lparam as usize
            ));
            if id != TRAY_UID && id != 0 {
                return 0;
            }
            match event {
                NIN_POPUPOPEN => show_popup(hwnd, shared),
                NIN_POPUPCLOSE => on_popup_close(shared),
                NIN_SELECT | NIN_KEYSELECT | WM_LBUTTONUP | WM_LBUTTONDBLCLK => {
                    hide_popup(shared, "activate");
                    request_action(shared, ACTION_OPEN);
                }
                // Version-4 icons deliver the right click as WM_CONTEXTMENU
                // (0x7B); WM_RBUTTONUP arrives just before it and must not
                // open the menu a second time inside TrackPopupMenu's loop.
                WM_CONTEXTMENU => {
                    hide_popup(shared, "menu");
                    show_menu(hwnd, shared);
                }
                _ => {}
            }
            0
        }
        WM_TRAY_REFRESH => {
            refresh_popup(shared);
            0
        }
        WM_TRAY_ACTIVATE => {
            // A second launch asks this (possibly hidden or tray-only)
            // instance to show its main window.
            hide_popup(shared, "activate-external");
            request_action(shared, ACTION_OPEN);
            0
        }
        WM_TRAY_QUIT => {
            hide_popup(shared, "quit");
            remove_icon(hwnd, shared, true);
            DestroyWindow(hwnd);
            0
        }
        WM_DISPLAYCHANGE | WM_SETTINGCHANGE => {
            // Taskbar/work-area changes move the icon; drop the stale popup.
            hide_popup(shared, "display-change");
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_DESTROY => {
            hide_popup(shared, "destroy");
            remove_icon(hwnd, shared, true);
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

unsafe extern "system" fn popup_wndproc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let Some(shared) = SHARED.get() else {
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    };
    match msg {
        WM_MOUSEACTIVATE => MA_NOACTIVATE as LRESULT,
        WM_NCHITTEST => HTTRANSPARENT as LRESULT,
        WM_ERASEBKGND => 1,
        WM_TIMER if wparam == POPUP_TIMER_ID => {
            on_popup_timer(shared);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uptime_is_formatted_in_russian() {
        assert_eq!(format_uptime(Duration::from_secs(0)), "0 с");
        assert_eq!(format_uptime(Duration::from_secs(45)), "45 с");
        assert_eq!(format_uptime(Duration::from_secs(59)), "59 с");
        assert_eq!(format_uptime(Duration::from_secs(60)), "1 мин 00 с");
        assert_eq!(
            format_uptime(Duration::from_secs(12 * 60 + 3)),
            "12 мин 03 с"
        );
        assert_eq!(format_uptime(Duration::from_secs(3600)), "1 ч 00 мин");
        assert_eq!(
            format_uptime(Duration::from_secs(3600 + 5 * 60 + 59)),
            "1 ч 05 мин"
        );
        assert_eq!(
            format_uptime(Duration::from_secs(2 * 86400 + 3 * 3600 + 10 * 60 + 42)),
            "2 д 03 ч 10 мин"
        );
        assert_eq!(format_uptime(Duration::from_millis(999)), "0 с");
    }

    #[test]
    fn counts_are_grouped_with_spaces() {
        assert_eq!(format_count(0), "0");
        assert_eq!(format_count(999), "999");
        assert_eq!(format_count(1000), "1 000");
        assert_eq!(format_count(1234567), "1 234 567");
        assert_eq!(format_count(-1234), "-1 234");
        assert_eq!(format_count(i64::MIN), "-9 223 372 036 854 775 808");
    }

    #[test]
    fn recent_lines_are_cleaned_and_limited() {
        let info = TrayInfo {
            recent: vec![
                "16:53 Доступ запрещён: powershell.exe → report.docx".to_string(),
                "  ".to_string(),
                "16:52 Доступ разрешён:\tpython.exe →\nsecret.txt".to_string(),
                "16:51 a".to_string(),
                "16:50 b".to_string(),
                "16:49 c".to_string(),
                "16:48 d".to_string(),
                "16:47 e".to_string(),
            ],
            ..Default::default()
        };
        let lines = recent_lines(&info);
        assert_eq!(lines.len(), MAX_RECENT);
        assert_eq!(
            lines[0],
            "16:53 Доступ запрещён: powershell.exe → report.docx"
        );
        assert_eq!(lines[1], "16:52 Доступ разрешён: python.exe → secret.txt");
        assert_eq!(lines[4], "16:49 c");
        assert!(!lines.iter().any(|l| l.contains('\n') || l.contains('\t')));
        assert!(recent_lines(&TrayInfo::default()).is_empty());
    }

    #[test]
    fn info_update_is_deduplicated() {
        let a = TrayInfo {
            status: "Файлы защищены".to_string(),
            blocked: 3,
            allowed: 10,
            recent: vec!["16:53 Доступ запрещён: a.exe → b.txt".to_string()],
            uptime: "1 ч 05 мин".to_string(),
        };
        let mut cur = TrayInfo::default();
        assert!(update_info_if_changed(&mut cur, a.clone()));
        assert!(!update_info_if_changed(&mut cur, a.clone()));
        assert_eq!(cur, a);

        let mut b = a.clone();
        b.uptime = "1 ч 06 мин".to_string();
        // A ticking uptime is a real change (redraw) but not worth logging.
        assert!(!info_summary_changed(&a, &b));
        assert!(update_info_if_changed(&mut cur, b.clone()));
        assert!(!update_info_if_changed(&mut cur, b.clone()));

        let mut c = b.clone();
        c.blocked = 4;
        assert!(info_summary_changed(&b, &c));
        assert!(update_info_if_changed(&mut cur, c));
    }

    #[test]
    fn status_and_journal_colors_follow_the_theme() {
        assert_eq!(status_color("Файлы защищены"), C_GREEN);
        assert_eq!(status_color("Файлы защищены · запросов: 2"), C_GREEN);
        assert_eq!(status_color("Защита отключена"), C_AMBER);
        assert_eq!(status_color("Служба недоступна"), C_RED);
        assert_eq!(status_color(""), C_MUTED);

        assert_eq!(
            recent_color("16:53 Доступ запрещён: powershell.exe → report.docx"),
            C_RED
        );
        assert_eq!(
            recent_color("16:53 Запрос доступа: powershell.exe → dump.log"),
            C_RED
        );
        assert_eq!(
            recent_color("16:53 Доступ разрешён: python.exe → secret.txt"),
            C_GREEN
        );
        assert_eq!(recent_color("16:53 Что-то ещё"), C_TEXT);
    }

    #[test]
    fn colors_convert_to_win32_layouts() {
        assert_eq!(col_gdi(0x0D121C), 0x001C120D);
        assert_eq!(col_gdi(0xF87171), 0x007171F8);
        assert_eq!(col_px(0x192232), 0xFF192232);
    }

    #[test]
    fn text_flags_ellipsize_single_line() {
        // Journal rows must stay single-line and cut overlong text with an
        // ellipsis instead of wrapping or being clipped mid-glyph.
        assert_ne!(TEXT_FLAGS & DT_SINGLELINE, 0);
        assert_ne!(TEXT_FLAGS & DT_END_ELLIPSIS, 0);
        assert_ne!(TEXT_FLAGS & DT_NOPREFIX, 0);
        assert_ne!(TEXT_FLAGS & DT_VCENTER, 0);
        assert_eq!(TEXT_FLAGS & 0x0010 /* DT_WORDBREAK */, 0);
    }

    #[test]
    fn popup_opens_above_the_icon_and_stays_on_screen() {
        let work = RectI {
            left: 0,
            top: 0,
            right: 1920,
            bottom: 1040,
        };
        // Icon at the bottom-right corner in the taskbar (outside rcWork).
        let icon = RectI {
            left: 1800,
            top: 1024,
            right: 1824,
            bottom: 1048,
        };
        let (x, y) = place_popup(icon, 360, 336, work, 8);
        assert_eq!(y, 1024 - 8 - 336);
        assert_eq!(x, 1920 - 360 - 4); // clamped to the right work-area margin
        assert!(x >= work.left && x + 360 <= work.right);
    }

    #[test]
    fn popup_flips_below_when_no_room_above() {
        let work = RectI {
            left: 0,
            top: 0,
            right: 1366,
            bottom: 728,
        };
        let icon = RectI {
            left: 100,
            top: 0,
            right: 124,
            bottom: 24,
        };
        let (x, y) = place_popup(icon, 360, 336, work, 8);
        assert_eq!(y, 24 + 8);
        assert_eq!(x, 4); // centred on the icon would be negative → clamped
        assert!(y + 336 <= work.bottom);
    }

    #[test]
    fn popup_moves_beside_the_icon_in_a_short_work_area() {
        let work = RectI {
            left: 48,
            top: 0,
            right: 1920,
            bottom: 400,
        };
        let icon = RectI {
            left: 6,
            top: 190,
            right: 30,
            bottom: 214,
        };
        let (x, y) = place_popup(icon, 360, 336, work, 8);
        // Beside the icon, but pushed at least to the work-area margin.
        assert_eq!(x, work.left + 4);
        assert!(x + 360 <= work.right);
        assert_eq!(y, 190 + 12 - 168); // vertically centred on the icon
        assert!(y >= work.top && y + 336 <= work.bottom);
    }

    #[test]
    fn notification_constants_match_version_four_protocol() {
        assert_eq!(NOTIFYICON_VERSION_4, 4);
        assert_eq!(NIN_SELECT, 0x0400);
        assert_eq!(NIN_KEYSELECT, 0x0401);
        assert_eq!(NIN_POPUPOPEN, 0x0406);
        assert_eq!(NIN_POPUPCLOSE, 0x0407);
        assert_eq!(WM_TRAY_REFRESH, 0x8002);
        // The popup timer id and refresh/quit messages must not collide with
        // the notification callback or its event codes.
        assert_ne!(WM_TRAY_ICON, WM_TRAY_REFRESH);
        assert_ne!(WM_TRAY_REFRESH, WM_TRAY_QUIT);
    }

    #[test]
    fn activate_message_is_a_distinct_private_tray_message() {
        assert_eq!(WM_TRAY_ACTIVATE, WM_APP + 5);
        assert_eq!(WM_TRAY_ACTIVATE, 0x8005);
        assert_ne!(WM_TRAY_ACTIVATE, WM_TRAY_ICON);
        assert_ne!(WM_TRAY_ACTIVATE, WM_TRAY_REFRESH);
        assert_ne!(WM_TRAY_ACTIVATE, WM_TRAY_QUIT);
        assert_ne!(WM_TRAY_ACTIVATE, TASKBAR_CREATED.load(Ordering::SeqCst));
    }

    #[test]
    fn callback_lparam_is_decoded_as_low_event_high_id() {
        let lparam = ((TRAY_UID as isize) << 16) | (NIN_POPUPOPEN as isize);
        assert_eq!(decode_callback(lparam), (NIN_POPUPOPEN, TRAY_UID));
        let lparam = ((TRAY_UID as isize) << 16) | (NIN_POPUPCLOSE as isize);
        assert_eq!(decode_callback(lparam), (NIN_POPUPCLOSE, TRAY_UID));
        let lparam = ((TRAY_UID as isize) << 16) | (NIN_SELECT as isize);
        assert_eq!(decode_callback(lparam), (NIN_SELECT, TRAY_UID));
        // Legacy messages without the id in the high word still decode.
        assert_eq!(decode_callback(WM_LBUTTONUP as isize), (WM_LBUTTONUP, 0));
    }

    #[test]
    fn menu_has_only_the_settings_command() {
        assert_eq!(ACTION_NONE, 0);
        assert_eq!(ACTION_OPEN, 1);
        assert_eq!(ACTION_SETTINGS, 2);
        assert_eq!(MENU_SETTINGS_LABEL, "Настройки");
        assert_eq!(menu_command_action(MENU_SETTINGS), ACTION_SETTINGS);
        assert_eq!(menu_command_action(0), ACTION_NONE); // menu dismissed
        assert_ne!(menu_command_action(MENU_SETTINGS), ACTION_OPEN);
        // No exit / open / monitoring command id maps to an action.
        for cmd in 2..=1000 {
            assert_eq!(menu_command_action(cmd), ACTION_NONE, "cmd={cmd}");
        }
    }

    #[test]
    fn layout_scales_with_dpi_and_grows_with_journal_lines() {
        let one = compute_layout(1.0, 1);
        let five = compute_layout(1.0, 5);
        let hidpi = compute_layout(2.0, 5);
        assert_eq!(one.w, 360);
        assert_eq!(five.w, 360);
        assert_eq!(hidpi.w, 720);
        assert!(five.h > one.h);
        assert_eq!(five.h - one.h, 4 * five.line_h);
        assert_eq!(hidpi.h, five.h * 2);
        // Every block stays inside the panel.
        for (l, rows) in [(&one, 1), (&five, 5)] {
            assert!(l.tile_blocked.right < l.tile_allowed.left);
            assert!(l.tile_blocked.bottom < l.recent_card.top);
            assert_eq!(l.lines_top + rows * l.line_h + 8, l.recent_card.bottom);
            assert!(l.recent_card.bottom < l.divider_y);
            assert!(l.divider_y < l.uptime.top);
            assert!(l.uptime.bottom < l.h);
            assert!(l.lines_right <= l.recent_card.right);
        }
        // 0 lines still reserves one placeholder row.
        assert_eq!(compute_layout(1.0, 0).h, one.h);
    }

    #[test]
    fn rect_helpers() {
        let r = RectI {
            left: 10,
            top: 20,
            right: 30,
            bottom: 40,
        };
        assert_eq!(r.width(), 20);
        assert_eq!(r.height(), 20);
        assert!(r.contains(10, 20));
        assert!(r.contains(29, 39));
        assert!(!r.contains(30, 40));
        let z = r.inflate(4);
        assert_eq!(
            z,
            RectI {
                left: 6,
                top: 16,
                right: 34,
                bottom: 44
            }
        );
    }

    #[test]
    fn panel_mask_makes_interior_opaque_and_corners_premultiplied() {
        let (w, h) = (40, 40);
        let mut buf = vec![col_px(C_BG); (w * h) as usize];
        apply_panel_mask(&mut buf, w, h, 8.0);
        // Centre and edges are fully opaque.
        assert_eq!(buf[(20 * w + 20) as usize], col_px(C_BG));
        assert_eq!(buf[(0 * w + 20) as usize], col_px(C_BG));
        // The exact corner is outside the rounded rectangle → transparent.
        assert_eq!(buf[0], 0);
        // A pixel straddling the rounded corner is partially transparent and
        // its RGB is premultiplied by the same coverage.
        let corner = buf[(2 * w + 2) as usize];
        let a = corner >> 24;
        assert!(a > 0 && a < 255, "corner alpha={a}");
        assert!(corner & 0x00FF0000 <= col_px(C_BG) & 0x00FF0000);
    }
}
