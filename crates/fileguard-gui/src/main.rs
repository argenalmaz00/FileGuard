#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! FileGuard GUI: Russian-language egui/eframe desktop client for the
//! FileGuard service. Talks to the service over the local control pipe
//! (see `ipc.rs`); all protection decisions are taken in the kernel driver.

mod ipc;
mod sound;
mod tray;
mod winicons;

use std::collections::{HashMap, HashSet};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use eframe::egui::{
    self, Align, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Frame, Layout, Margin,
    RichText, ScrollArea, Sense, Stroke, TextStyle, Ui, ViewportCommand,
};
use fileguard_core::*;
use fileguard_protocol::paths::normalize_dos_path;
use fileguard_protocol::*;
use ipc::{Command, Snapshot};

// ---------------------------------------------------------------------------
// Palette
// ---------------------------------------------------------------------------

const BG: Color32 = Color32::from_rgb(13, 18, 28);
const PANEL: Color32 = Color32::from_rgb(19, 26, 39);
const CARD: Color32 = Color32::from_rgb(25, 34, 50);
const BORDER: Color32 = Color32::from_rgb(44, 58, 82);
const TEXT: Color32 = Color32::from_rgb(228, 234, 243);
const MUTED: Color32 = Color32::from_rgb(142, 158, 181);
const ACCENT: Color32 = Color32::from_rgb(59, 130, 246);
const ACCENT_DARK: Color32 = Color32::from_rgb(30, 58, 105);
const GREEN: Color32 = Color32::from_rgb(52, 211, 153);
const GREEN_DARK: Color32 = Color32::from_rgb(16, 78, 60);
const RED: Color32 = Color32::from_rgb(248, 113, 113);
const RED_DARK: Color32 = Color32::from_rgb(88, 30, 36);
const AMBER: Color32 = Color32::from_rgb(251, 191, 36);
const AMBER_DARK: Color32 = Color32::from_rgb(88, 64, 16);
const CYAN: Color32 = Color32::from_rgb(56, 189, 248);
const VIOLET: Color32 = Color32::from_rgb(167, 139, 250);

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
const NOTIF_MAX_ENTRIES: usize = 64;
const NOTIF_MAX_QUEUE: usize = 24;

// ---------------------------------------------------------------------------
// Small utilities
// ---------------------------------------------------------------------------

fn is_elevated() -> bool {
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    // SAFETY: valid pseudo handle and out-pointers owned by this function.
    unsafe {
        let mut tok: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) == 0 {
            return false;
        }
        let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut len = 0u32;
        let ok = GetTokenInformation(
            tok,
            TokenElevation,
            &mut elev as *mut TOKEN_ELEVATION as *mut c_void,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        );
        CloseHandle(tok);
        ok != 0 && elev.TokenIsElevated != 0
    }
}

/// Re-launches the GUI elevated through UAC ("Запустить от имени
/// администратора"). On success the current, non-elevated instance exits; if
/// the user declines the UAC prompt this instance simply stays open.
fn relaunch_elevated() {
    use std::os::windows::ffi::OsStrExt;
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let verb: Vec<u16> = "runas\0".encode_utf16().collect();
    let path: Vec<u16> = exe.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    // SAFETY: both strings are valid NUL-terminated UTF-16; no output buffers.
    let r = unsafe {
        windows_sys::Win32::UI::Shell::ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            path.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
        )
    };
    if r as usize > 32 {
        std::process::exit(0);
    }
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
        trimmed.rsplit('\\').next().filter(|s| !s.is_empty()).unwrap_or(path).to_string()
    }
}

fn drives() -> Vec<String> {
    (0..26u8)
        .filter_map(|i| {
            let letter = (b'A' + i) as char;
            let root = format!("{letter}:\\");
            if std::path::Path::new(&root).exists() { Some(root) } else { None }
        })
        .collect()
}

fn proc_short(path: &str) -> String {
    let p = path.trim();
    if p.is_empty() {
        return "(не определён)".to_string();
    }
    p.rsplit(['\\', '/']).next().filter(|s| !s.is_empty()).unwrap_or(p).to_string()
}

/// Clock time `HH:MM` for the tray tooltip/menu.
fn tray_time(ms: i64) -> String {
    match chrono::DateTime::from_timestamp_millis(ms) {
        Some(dt) => dt.with_timezone(&chrono::Local).format("%H:%M").to_string(),
        None => "--:--".to_string(),
    }
}

/// One compact journal line for the tray tooltip and context menu:
/// `17:02 Доступ запрещён: node.exe → Cookies`.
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

/// Builds `(status, tooltip, recent_menu_lines)` for the tray icon from the
/// current snapshot: protection status plus the latest journal entries.
fn tray_content(s: &Snapshot) -> (String, String, Vec<String>) {
    let base = if !s.connected {
        "FileGuard — служба недоступна".to_string()
    } else if !s.overview.protection_enabled {
        "FileGuard — защита отключена".to_string()
    } else {
        "FileGuard — файлы защищены".to_string()
    };
    let status = if s.connected && !s.overview.pending.is_empty() {
        format!("{base} · запросов: {}", s.overview.pending.len())
    } else {
        base
    };
    let events: Vec<String> = s
        .overview
        .recent
        .iter()
        .take(8)
        .map(tray_event_line)
        .collect();
    let tooltip = tray::fit_tooltip(&status, &events, 4);
    (status, tooltip, events)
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
    if neg { format!("-{out}") } else { out }
}

fn time_full(ms: i64) -> String {
    match chrono::DateTime::from_timestamp_millis(ms) {
        Some(dt) => dt.with_timezone(&chrono::Local).format("%d.%m.%Y %H:%M:%S").to_string(),
        None => "—".to_string(),
    }
}

fn mode_color(mode: u32) -> (Color32, Color32) {
    match mode {
        FG_MODE_DENY_ALL => (RED, RED_DARK),
        FG_MODE_ALLOW_LISTED => (GREEN, GREEN_DARK),
        FG_MODE_DENY_LISTED => (AMBER, AMBER_DARK),
        FG_MODE_ASK => (CYAN, Color32::from_rgb(14, 62, 86)),
        FG_MODE_TRUSTED_ONLY => (VIOLET, Color32::from_rgb(55, 42, 100)),
        _ => (MUTED, CARD),
    }
}

fn kind_color(kind: &str) -> (Color32, Color32) {
    match kind {
        "file" => (CYAN, Color32::from_rgb(14, 62, 86)),
        "folder" => (AMBER, AMBER_DARK),
        "disk" => (VIOLET, Color32::from_rgb(55, 42, 100)),
        _ => (MUTED, CARD),
    }
}

fn mask_for_editor(mask: u32) -> u32 { mask & FG_ACCESS_ALL }

// ---------------------------------------------------------------------------
// Reusable widgets
// ---------------------------------------------------------------------------

fn card_frame() -> Frame {
    Frame::NONE
        .fill(CARD)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(16))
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

/// Small rounded status label with a fixed height, painted directly so it does
/// not stretch in horizontal rows.
fn badge(ui: &mut Ui, text: &str, fg: Color32, bg: Color32) {
    let font = FontId::proportional(11.5);
    let galley = ui.painter().layout_no_wrap(text.to_owned(), font, fg);
    let pad = egui::vec2(7.0, 2.0);
    let size = egui::vec2(galley.size().x + pad.x * 2.0, 16.0 + pad.y * 2.0);
    let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
    ui.painter().rect_filled(rect, CornerRadius::same(5), bg);
    let text_pos = egui::pos2(rect.left() + pad.x, rect.center().y - galley.size().y / 2.0);
    ui.painter().galley(text_pos, galley, fg);
}

fn accent_button(text: &str) -> egui::Button<'static> {
    egui::Button::new(RichText::new(text.to_owned()).color(Color32::WHITE).strong())
        .fill(ACCENT)
        .corner_radius(CornerRadius::same(7))
}

fn danger_button(text: &str) -> egui::Button<'static> {
    egui::Button::new(RichText::new(text.to_owned()).color(Color32::from_rgb(255, 235, 235)).strong())
        .fill(Color32::from_rgb(153, 27, 27))
        .corner_radius(CornerRadius::same(7))
}

/// Primary positive action ("Разрешить") of the notification window.
fn success_button(text: &str) -> egui::Button<'static> {
    egui::Button::new(RichText::new(text.to_owned()).color(Color32::from_rgb(236, 253, 245)).strong())
        .fill(Color32::from_rgb(15, 118, 86))
        .corner_radius(CornerRadius::same(7))
}

/// "Разрешить" button of a blocked notification. When `shield` is set, the
/// Windows UAC shield is shown before the label: allowing a plain denial
/// changes the protection rule and requires an elevated administrator token.
/// For "ask user" prompts (mode 4) the shield is omitted because an ordinary
/// user answers them directly.
fn allow_button(label: &str, shield: Option<&egui::TextureHandle>, size: f32) -> egui::Button<'static> {
    let text = RichText::new(label.to_owned())
        .size(size)
        .color(Color32::from_rgb(236, 253, 245))
        .strong();
    let btn = match shield {
        Some(tex) => {
            let img = egui::Image::new(egui::load::SizedTexture::new(tex.id(), egui::vec2(17.0, 17.0)));
            egui::Button::new((img, text)).gap(5.0)
        }
        None => egui::Button::new(text),
    };
    btn.fill(Color32::from_rgb(15, 118, 86))
        .corner_radius(CornerRadius::same(7))
}

/// "Оставить блокировку" button of a notification card (slightly smaller text
/// so all three card buttons, including the shield icon, fit on one row).
fn card_keep_button(label: &str) -> egui::Button<'static> {
    egui::Button::new(RichText::new(label.to_owned()).size(12.5).color(TEXT))
        .fill(Color32::from_rgb(36, 48, 69))
        .corner_radius(CornerRadius::same(7))
}

/// "В чёрный список" button of a notification card (same compact size).
fn card_danger_button(label: &str) -> egui::Button<'static> {
    egui::Button::new(
        RichText::new(label.to_owned())
            .size(12.5)
            .color(Color32::from_rgb(255, 235, 235))
            .strong(),
    )
    .fill(Color32::from_rgb(153, 27, 27))
    .corner_radius(CornerRadius::same(7))
}

fn short_time(ms: i64) -> String {
    match chrono::DateTime::from_timestamp_millis(ms) {
        Some(dt) => dt.with_timezone(&chrono::Local).format("%H:%M:%S").to_string(),
        None => "—".to_string(),
    }
}

fn ghost_button(text: &str) -> egui::Button<'static> {
    egui::Button::new(RichText::new(text.to_owned()).color(TEXT))
        .fill(Color32::from_rgb(36, 48, 69))
        .corner_radius(CornerRadius::same(7))
}

fn page_header(ui: &mut Ui, title: &str, subtitle: &str) {
    ui.label(RichText::new(title).size(24.0).strong().color(TEXT));
    ui.label(RichText::new(subtitle).size(13.0).color(MUTED));
    ui.add_space(12.0);
}

fn card_title(ui: &mut Ui, title: &str) {
    ui.label(RichText::new(title).size(15.5).strong().color(TEXT));
    ui.add_space(8.0);
}

fn stat_card(ui: &mut Ui, title: &str, value: &str, hint: &str, accent: Color32) {
    card(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.set_min_height(86.0);
        ui.label(RichText::new(title).size(12.5).color(MUTED));
        ui.add_space(4.0);
        ui.label(RichText::new(value).size(26.0).strong().color(accent));
        ui.add_space(2.0);
        ui.label(RichText::new(hint).size(11.5).color(MUTED));
    });
}

fn kv_row(ui: &mut Ui, key: &str, value: &str) {
    ui.label(RichText::new(key).size(12.5).color(MUTED));
    ui.label(RichText::new(value).size(12.5).color(TEXT));
    ui.end_row();
}

fn status_dot(ui: &mut Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(10.0, 10.0), Sense::hover());
    ui.painter().circle_filled(rect.center(), 4.5, color);
}

fn draw_events_table(ui: &mut Ui, events: &[EventRecord]) {
    if events.is_empty() {
        ui.label(RichText::new("Событий пока нет").size(13.0).color(MUTED));
        return;
    }
    ScrollArea::horizontal()
        .id_salt("fg_events_scroll")
        .auto_shrink([false, true])
        .show(ui, |ui| {
            egui::Grid::new("fg_events_grid")
                .num_columns(10)
                .striped(true)
                .spacing([14.0, 7.0])
                .show(ui, |ui| {
                    for h in ["Время", "Решение", "Приложение", "PID", "Пользователь", "Операция", "Доступ", "Объект", "Правило", "Причина"] {
                        ui.label(RichText::new(h).size(12.0).color(MUTED).strong());
                    }
                    ui.end_row();
                    for e in events {
                        ui.label(RichText::new(time_full(e.timestamp_ms)).size(12.0).color(MUTED));
                        if e.decision == FG_DECISION_DENY {
                            badge(ui, "Заблокировано", RED, RED_DARK);
                        } else {
                            badge(ui, "Разрешено", GREEN, GREEN_DARK);
                        }
                        let pname = proc_short(&e.process);
                        let r = ui.add_sized(
                            [120.0, 18.0],
                            egui::Label::new(RichText::new(pname).size(12.5)).truncate(),
                        );
                        let tip = if e.process.is_empty() {
                            "Процесс не определён (системный/сетевой запрос)".to_string()
                        } else {
                            e.process.clone()
                        };
                        let _ = r.on_hover_text(tip);
                        ui.label(RichText::new(e.pid.to_string()).size(12.0).color(MUTED));
                        let user_txt = if e.user_name.is_empty() {
                            "не определён".to_string()
                        } else {
                            e.user_name.clone()
                        };
                        let r = ui.add_sized(
                            [140.0, 18.0],
                            egui::Label::new(
                                RichText::new(&user_txt)
                                    .size(12.0)
                                    .color(if e.user_name.is_empty() { MUTED } else { TEXT }),
                            )
                            .truncate(),
                        );
                        let user_tip = if e.user_sid.is_empty() {
                            user_txt.clone()
                        } else {
                            format!("{user_txt}\nSID: {}", e.user_sid)
                        };
                        let _ = r.on_hover_text(user_tip);
                        ui.label(RichText::new(operation_name(e.operation)).size(12.5));
                        let mask_txt = access_mask_names(e.access_mask);
                        let r = ui.add_sized(
                            [150.0, 18.0],
                            egui::Label::new(RichText::new(&mask_txt).size(12.0).color(MUTED)).truncate(),
                        );
                        let _ = r.on_hover_text(mask_txt);
                        let r = ui.add_sized(
                            [320.0, 18.0],
                            egui::Label::new(RichText::new(&e.path).size(12.0).color(TEXT)).truncate(),
                        );
                        let _ = r.on_hover_text(&e.path);
                        let rule_txt = if e.rule_name.is_empty() {
                            format!("Правило #{}", e.rule_id)
                        } else {
                            e.rule_name.clone()
                        };
                        let r = ui.add_sized(
                            [140.0, 18.0],
                            egui::Label::new(RichText::new(&rule_txt).size(12.5)).truncate(),
                        );
                        let _ = r.on_hover_text(rule_txt);
                        let mut reason = reason_name(e.reason).to_string();
                        if e.flags & FG_EVENT_FLAG_NEEDS_CONFIRMATION != 0 {
                            reason.push_str(" · запрос");
                        }
                        ui.label(
                            RichText::new(reason)
                                .size(12.0)
                                .color(if e.decision == FG_DECISION_DENY { RED } else { MUTED }),
                        );
                        ui.end_row();
                    }
                });
        });
}

fn bar_row(ui: &mut Ui, label: &str, value: i64, max: i64, color: Color32, suffix: &str, tooltip: &str) {
    ui.horizontal(|ui| {
        let r = ui.add_sized(
            [165.0, 18.0],
            egui::Label::new(RichText::new(label).size(12.5)).truncate(),
        );
        if !tooltip.is_empty() {
            let _ = r.on_hover_text(tooltip);
        }
        let frac = if max > 0 { (value as f32 / max as f32).clamp(0.0, 1.0) } else { 0.0 };
        let text = if suffix.is_empty() {
            fmt_num(value)
        } else {
            format!("{}  {suffix}", fmt_num(value))
        };
        ui.add(
            egui::ProgressBar::new(frac)
                .desired_width(260.0)
                .fill(color)
                .corner_radius(CornerRadius::same(4))
                .text(RichText::new(text).size(12.0)),
        );
    });
}

fn empty_state(ui: &mut Ui, title: &str, hint: &str) {
    card(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.vertical_centered(|ui| {
            ui.add_space(18.0);
            ui.label(RichText::new(title).size(16.0).strong().color(TEXT));
            ui.label(RichText::new(hint).size(13.0).color(MUTED));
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
    Settings,
}

impl Page {
    const ALL: [Page; 7] = [
        Page::Overview,
        Page::Files,
        Page::Rules,
        Page::Monitoring,
        Page::Stats,
        Page::Audit,
        Page::Settings,
    ];

    fn title(self) -> &'static str {
        match self {
            Page::Overview => "Обзор",
            Page::Files => "Защищённые файлы",
            Page::Rules => "Правила доступа",
            Page::Monitoring => "Мониторинг",
            Page::Stats => "Статистика",
            Page::Audit => "История событий",
            Page::Settings => "Настройки",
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
            Page::Settings => "Служба и журнал",
        }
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
    const ALL: [StatsRange; 4] = [StatsRange::All, StatsRange::Today, StatsRange::Days7, StatsRange::Days30];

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
                Local.from_local_datetime(&today).single().map(|dt| dt.timestamp_millis())
            }
            StatsRange::Days7 => Some(anchor_ms - 7 * 86_400_000),
            StatsRange::Days30 => Some(anchor_ms - 30 * 86_400_000),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EditorKind {
    New,
    Edit(u32),
}

struct RuleEditor {
    kind: EditorKind,
    rule: Rule,
    new_process: String,
    manual_path: String,
    manual_kind: String,
    error: Option<String>,
    pending_op: Option<u64>,
}

// ---------------------------------------------------------------------------
// Notification model (separate frameless window + pending list in main window)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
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
    created: Instant,
    /// When the user resolved the card: it slides out and is then removed.
    leaving: Option<Instant>,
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
    elevated: bool,
    connected: bool,
}

struct NotifView {
    shared: NotifShared,
    icons: HashMap<String, Option<egui::TextureHandle>>,
    /// Actions queued by the notification window as `(item uid, action)`.
    actions: Vec<(u64, NotifAction)>,
    /// Checkbox changes from the window: `(item uid, path or all, checked)`.
    toggles: Vec<(u64, Option<String>, bool)>,
}

impl NotifView {
    fn new() -> Self {
        Self {
            shared: NotifShared {
                cards: Vec::new(),
                waiting: 0,
                total_h: 0.0,
                elevated: false,
                connected: false,
            },
            icons: HashMap::new(),
            actions: Vec::new(),
            toggles: Vec::new(),
        }
    }
}

/// Availability of the "Разрешить" and "В чёрный список" actions for an
/// event/notification, with explanatory tooltips when disabled.
///
/// Privilege model:
///  * "ask user" prompts (rule mode 4) are runtime questions to the person at
///    the console: an ordinary, non-elevated user may allow the requested
///    objects or keep them blocked;
///  * a plain denial from a blocking rule (allow-list, deny-list, trusted
///    only, deny-all) is policy enforcement. Allowing the application changes
///    the rule, so it requires an elevated (administrator) GUI. The service
///    enforces the same split, so this is not only a UI restriction.
fn notif_button_flags(
    elevated: bool,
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
        Some(FG_MODE_DENY_ALL) => (
            false,
            false,
            "Правило «Запретить всем» не разрешает доступ ни одному процессу",
            "Правило «Запретить всем» уже блокирует все процессы",
        ),
        Some(FG_MODE_ASK) if ask => (
            true,
            elevated,
            "",
            if elevated {
                ""
            } else {
                "Добавление в чёрный список требует прав администратора"
            },
        ),
        Some(_) => {
            if elevated {
                (true, true, "", "")
            } else {
                (
                    false,
                    false,
                    "Разрешение доступа по этому правилу требует прав администратора: запустите FileGuard от имени администратора",
                    "Изменение правил требует прав администратора",
                )
            }
        }
    }
}

fn hash_str(s: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    s.hash(&mut h);
    h.finish()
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
        let img = egui::ColorImage::from_rgba_unmultiplied([ic.width as usize, ic.height as usize], &ic.rgba);
        Some(ctx.load_texture(format!("fg_exe_{:x}", hash_str(&key)), img, egui::TextureOptions::LINEAR))
    });
    icons.insert(key, tex.clone());
    tex
}

/// Returns (and caches) the Windows UAC shield used on the "Разрешить" button
/// of blocked notifications. It marks actions that need an elevated
/// administrator token, exactly like UAC shields elsewhere in Windows.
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
        let img = egui::ColorImage::from_rgba_unmultiplied([ic.width as usize, ic.height as usize], &ic.rgba);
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
    let radius = (size * 0.22).round().clamp(2.0, 40.0) as u8;
    ui.painter().rect_filled(rect, CornerRadius::same(radius), Color32::from_rgb(31, 42, 62));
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
        let name = if path.trim().is_empty() { "?".to_string() } else { proc_short(path) };
        let letter = name
            .chars()
            .find(|c| c.is_alphanumeric())
            .map(|c| c.to_uppercase().next().unwrap_or('?'))
            .unwrap_or('?');
        let palette = [
            Color32::from_rgb(59, 130, 246),
            Color32::from_rgb(16, 185, 129),
            Color32::from_rgb(245, 158, 11),
            Color32::from_rgb(139, 92, 246),
            Color32::from_rgb(236, 72, 153),
            Color32::from_rgb(14, 165, 233),
        ];
        let col = palette[(hash_str(&name) as usize) % palette.len()];
        let r = rect.shrink(size * 0.1);
        ui.painter().rect_filled(r, CornerRadius::same(radius.saturating_sub(1)), col);
        ui.painter().text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            letter.to_string(),
            FontId::proportional((size * 0.46).max(11.0)),
            Color32::WHITE,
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
/// (388 + 10 + 388 = 786 pt) still fit a 816 pt work area.
fn notif_card_height(item: &NotifItem) -> f32 {
    304.0 + notif_rows(item) as f32 * NOTIF_ROW_H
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
    elevated: bool,
    connected: bool,
    icons: &mut HashMap<String, Option<egui::TextureHandle>>,
    toggles: &mut Vec<(Option<String>, bool)>,
) -> Option<NotifAction> {
    let mut action: Option<NotifAction> = None;
    let card = ui.max_rect();
    let ask = item.kind == NotifKind::Ask;
    let accent = if ask { AMBER } else { RED };
    let badge_bg = if ask { AMBER_DARK } else { RED_DARK };
    let badge_fg = if ask { Color32::from_rgb(253, 230, 138) } else { Color32::from_rgb(254, 226, 226) };
    let card_bg = if ask { Color32::from_rgb(22, 27, 41) } else { Color32::from_rgb(27, 22, 34) };
    {
        let painter = ui.painter();
        painter.rect_filled(card, CornerRadius::same(18), card_bg);
        painter.rect_stroke(
            card.shrink(0.75),
            CornerRadius::same(17),
            Stroke::new(1.5, accent),
            egui::StrokeKind::Inside,
        );
    }
    let inner = card.shrink2(egui::vec2(16.0, 14.0));
    ui.scope_builder(egui::UiBuilder::new().max_rect(inner), |ui| {
        ui.set_clip_rect(inner);
        ui.spacing_mut().item_spacing = egui::vec2(8.0, 0.0);

        // ---- header: FileGuard logo + name + close
        ui.horizontal(|ui| {
            let (logo, _) = ui.allocate_exact_size(egui::vec2(26.0, 26.0), Sense::hover());
            ui.painter().rect_filled(logo, CornerRadius::same(8), ACCENT);
            ui.painter().text(
                logo.center(),
                egui::Align2::CENTER_CENTER,
                "FG",
                FontId::proportional(12.0),
                Color32::WHITE,
            );
            ui.add_space(1.0);
            ui.label(RichText::new("FileGuard").size(15.5).strong().color(TEXT));
            ui.label(RichText::new("ЗАЩИТА ФАЙЛОВ").size(9.5).strong().color(Color32::from_rgb(140, 174, 236)));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let close = egui::Button::new(RichText::new("✕").size(11.5).color(MUTED))
                    .fill(Color32::TRANSPARENT)
                    .corner_radius(CornerRadius::same(6))
                    .min_size(egui::vec2(22.0, 22.0));
                // No hover tooltips inside the notification card: the child
                // viewport is only as tall as the cards, so a popup would be
                // clipped by the window edges and overlap neighbouring cards.
                if ui.add_enabled(interactive, close).clicked() {
                    action = Some(NotifAction::Close);
                }
                ui.label(RichText::new(short_time(item.timestamp_ms)).size(11.0).color(MUTED));
            });
        });
        ui.add_space(8.0);

        // ---- application: icon, name, full exe path
        ui.horizontal(|ui| {
            draw_exe_icon(ui, icons, &item.process, 40.0);
            ui.add_space(1.0);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                let app_name = if item.process.trim().is_empty() {
                    "Системный запрос".to_string()
                } else {
                    proc_short(&item.process)
                };
                ui.label(RichText::new(app_name).size(15.5).strong().color(TEXT));
                let sub = if item.process.trim().is_empty() {
                    format!("Процесс не определён · PID {}", item.pid)
                } else {
                    format!("{}  ·  PID {}", item.process, item.pid)
                };
                let w = ui.available_width().max(90.0);
                ui.add_sized(
                    [w, 16.0],
                    egui::Label::new(RichText::new(&sub).size(11.0).color(MUTED)).truncate(),
                );
            });
        });
        ui.add_space(7.0);

        // ---- title block
        ui.horizontal(|ui| {
            badge(
                ui,
                if ask { "ТРЕБУЕТСЯ РЕШЕНИЕ" } else { "ДОСТУП ЗАБЛОКИРОВАН" },
                badge_fg,
                badge_bg,
            );
            let meta = if item.entries.len() > 1 {
                format!("объектов: {} · повторов: {}", item.entries.len(), item.count)
            } else if item.count > 1 {
                format!("повторов: {}", item.count)
            } else {
                String::new()
            };
            if !meta.is_empty() {
                ui.label(RichText::new(meta).size(10.5).color(MUTED));
            }
        });
        ui.add_space(2.0);
        let title = if ask { "Запрос доступа" } else { "Доступ запрещён" };
        ui.label(
            RichText::new(title)
                .size(20.5)
                .strong()
                .color(if ask { Color32::from_rgb(253, 230, 138) } else { Color32::from_rgb(254, 202, 202) }),
        );
        let subtitle = if ask {
            "Приложение запрашивает доступ к защищённым объектам"
        } else {
            match item.reason {
                FG_REASON_DENY_ALL => "Доступ к объекту запрещён всем приложениям",
                FG_REASON_NOT_LISTED => "Приложение не входит в список разрешённых для этого правила",
                FG_REASON_PROCESS_DENIED => "Приложение внесено в чёрный список этого правила",
                FG_REASON_NOT_TRUSTED => "Приложение не входит в число доверенных для этого правила",
                _ => "Доступ заблокирован правилом защиты FileGuard",
            }
        };
        ui.add_sized(
            [ui.available_width(), 15.0],
            egui::Label::new(RichText::new(subtitle).size(11.5).color(MUTED)).truncate(),
        );
        ui.add_space(6.0);

        // ---- protected objects with checkboxes
        let rows = notif_rows(item);
        let panel_h = 36.0 + rows as f32 * NOTIF_ROW_H;
        Frame::NONE
            .fill(CARD)
            .stroke(Stroke::new(1.0, BORDER))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(Margin::symmetric(10, 8))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.set_min_height(panel_h - 16.0);
                ui.spacing_mut().item_spacing = egui::vec2(6.0, 0.0);
                let n_entries = item.entries.len();
                let all_checked = item.entries.iter().all(|e| e.checked);
                let none_checked = item.entries.iter().all(|e| !e.checked);
                ui.horizontal(|ui| {
                    let head = if n_entries == 1 {
                        "Объект (1)".to_string()
                    } else {
                        format!("Объекты ({n_entries})")
                    };
                    ui.label(RichText::new(head).size(10.5).color(MUTED));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let clear = ui.add_enabled(
                            interactive && !none_checked,
                            egui::Label::new(RichText::new("Снять").size(10.5).color(ACCENT)).sense(Sense::click()),
                        );
                        if clear.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                            for e in item.entries.iter_mut() {
                                if e.checked {
                                    e.checked = false;
                                    toggles.push((Some(e.path.clone()), false));
                                }
                            }
                        }
                        let all = ui.add_enabled(
                            interactive && !all_checked,
                            egui::Label::new(RichText::new("Все").size(10.5).color(ACCENT)).sense(Sense::click()),
                        );
                        if all.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                            for e in item.entries.iter_mut() {
                                if !e.checked {
                                    e.checked = true;
                                    toggles.push((Some(e.path.clone()), true));
                                }
                            }
                        }
                    });
                });
                ui.add_space(4.0);
                ScrollArea::vertical()
                    .id_salt(("fg_notif_entries", item.uid))
                    .max_height(rows as f32 * NOTIF_ROW_H)
                    // ScrollArea's default minimum is 64 pt; without this a
                    // one-object list would be taller than its 28 pt row.
                    .min_scrolled_height(0.0)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 1.0;
                        let row_w = ui.available_width();
                        let n_rows = item.entries.len();
                        for idx in 0..n_rows {
                            let entry = &mut item.entries[idx];
                            let (row_rect, _) =
                                ui.allocate_exact_size(egui::vec2(row_w, NOTIF_ROW_H - 1.0), Sense::hover());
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
                                    CornerRadius::same(6),
                                    Color32::from_rgb(35, 46, 66),
                                );
                            }
                            // checkbox
                            let cb = egui::Rect::from_center_size(
                                row_rect.left_center() + egui::vec2(10.0, 0.0),
                                egui::vec2(15.0, 15.0),
                            );
                            if entry.checked {
                                ui.painter().rect_filled(cb, CornerRadius::same(4), ACCENT);
                                ui.painter().text(
                                    cb.center(),
                                    egui::Align2::CENTER_CENTER,
                                    "✓",
                                    FontId::proportional(10.5),
                                    Color32::WHITE,
                                );
                            } else {
                                ui.painter().rect_filled(cb, CornerRadius::same(4), Color32::from_rgb(16, 22, 33));
                                ui.painter().rect_stroke(
                                    cb,
                                    CornerRadius::same(4),
                                    Stroke::new(1.0, Color32::from_rgb(96, 116, 146)),
                                    egui::StrokeKind::Inside,
                                );
                            }
                            // operation + path + repeat counter
                            let content = egui::Rect::from_min_max(
                                egui::pos2(row_rect.left() + 23.0, row_rect.top() + 3.0),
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
                                        [58.0, 16.0],
                                        egui::Label::new(
                                            RichText::new(short_op_name(entry.operation)).size(10.5).color(MUTED),
                                        )
                                        .truncate(),
                                    );
                                    let cnt_w = if entry.count > 1 { 34.0 } else { 0.0 };
                                    let path_w = (ui.available_width() - cnt_w).max(40.0);
                                    ui.add_sized(
                                        [path_w, 18.0],
                                        egui::Label::new(
                                            RichText::new(&entry.path).size(12.0).strong().color(TEXT),
                                        )
                                        .truncate(),
                                    );
                                    if entry.count > 1 {
                                        ui.add_sized(
                                            [cnt_w, 16.0],
                                            egui::Label::new(
                                                RichText::new(format!("×{}", entry.count))
                                                    .size(10.5)
                                                    .color(MUTED),
                                            )
                                            .truncate(),
                                        );
                                    }
                                },
                            );
                        }
                    });
            });
        ui.add_space(6.0);

        // ---- rule
        let rl = item.rule_label();
        ui.add_sized(
            [ui.available_width(), 15.0],
            egui::Label::new(RichText::new(&rl).size(11.0).color(MUTED)).truncate(),
        );
        ui.add_space(6.0);

        // ---- actions: allow checked objects, keep blocked, blacklist
        let (allow_ok, deny_ok, _, _) =
            notif_button_flags(elevated, connected, &item.process, item.rule_mode, ask);
        // Allowing a plain denial changes the rule and needs an administrator
        // token (the service enforces this). Mark the button with the Windows
        // UAC shield so that requirement is visible at a glance, both when the
        // button is active (elevated GUI) and when it is disabled.
        let admin_allow = !ask
            && connected
            && !item.process.trim().is_empty()
            && matches!(item.rule_mode, Some(m) if m != FG_MODE_DENY_ALL);
        let shield_tex = if admin_allow {
            shield_texture(icons, ui.ctx())
        } else {
            None
        };
        let n_entries = item.entries.len();
        let n_checked = item.checked_count();
        ui.scope(|ui| {
            ui.spacing_mut().button_padding = egui::vec2(8.0, 5.0);
            ui.spacing_mut().item_spacing.x = 5.0;
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 5.0;
                let allow_label = if n_entries > 1 {
                    format!("Разрешить ({n_checked}/{n_entries})")
                } else {
                    "Разрешить".to_string()
                };
                let allow_enabled = interactive && allow_ok && n_checked > 0;
                let allow = ui.add_enabled(allow_enabled, allow_button(&allow_label, shield_tex.as_ref(), 12.5));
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
        let hint = if show_queue_hint && queue_waiting > 0 {
            format!("Ещё уведомлений в очереди: {queue_waiting}")
        } else if ask {
            "Доступ заблокирован до принятия решения".to_string()
        } else {
            // Live countdown: the card is removed (with a short slide-out)
            // once the plain-denial lifetime expires.
            let elapsed = item.created.elapsed().as_secs_f32();
            let left = (NOTIF_AUTO_CLOSE_SECS as f32 - elapsed).ceil().max(0.0) as u64;
            if elevated {
                format!("Закроется автоматически через {left} с")
            } else {
                format!("Закроется через {left} с · разрешить доступ может администратор")
            }
        };
        let _ = ui.add_sized(
            [ui.available_width(), 14.0],
            egui::Label::new(RichText::new(hint).size(10.5).color(Color32::from_rgb(110, 124, 146))).truncate(),
        );
    });
    action
}

struct FileGuardApp {
    tx: Sender<Command>,
    rx: Receiver<Snapshot>,
    snap: Snapshot,
    page: Page,
    elevated: bool,
    // notification window queue (ask-mode confirmations + plain denials)
    notif_ready: bool,
    seen_event_id: i64,
    notifs: Vec<NotifItem>,
    notif_uid: u64,
    seen_pending: HashSet<i64>,
    muted_pending: HashSet<i64>,
    /// Start of the window slide-in animation while it is shown.
    notif_enter: Option<Instant>,
    notif_last_x: Option<f32>,
    notif_last_h: Option<f32>,
    exe_icons: HashMap<String, Option<egui::TextureHandle>>,
    notif_view: Arc<Mutex<NotifView>>,
    /// Notification-area icon (system tray): restore / journal / exit and
    /// tooltip with protection status and the latest journal entries.
    tray: Option<tray::Tray>,
    /// Set when the user chose "Выход" in the tray menu so the close request
    /// is not intercepted as "hide to tray".
    tray_exit: bool,
    next_op: u64,
    op_success: HashMap<u64, String>,
    action_msg: Option<(bool, String, Instant)>,
    add_chooser: bool,
    editor: Option<RuleEditor>,
    delete_confirm: Option<Rule>,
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
    last_settings: Option<(bool, i64)>,
}

impl FileGuardApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        setup_fonts(&cc.egui_ctx);
        setup_style(&cc.egui_ctx);
        let (tx, rx) = ipc::spawn_worker();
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
        let tray = tray::Tray::start(cc.egui_ctx.clone(), main_hwnd);
        Self {
            tx,
            rx,
            snap: Snapshot::default(),
            page: Page::Overview,
            elevated: is_elevated(),
            notif_ready: false,
            seen_event_id: 0,
            notifs: Vec::new(),
            notif_uid: 0,
            seen_pending: HashSet::new(),
            muted_pending: HashSet::new(),
            notif_enter: None,
            notif_last_x: None,
            notif_last_h: None,
            exe_icons: HashMap::new(),
            notif_view: Arc::new(Mutex::new(NotifView::new())),
            tray,
            tray_exit: false,
            next_op: 1,
            op_success: HashMap::new(),
            action_msg: None,
            add_chooser: false,
            editor: None,
            delete_confirm: None,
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
            last_settings: None,
        }
    }

    // ---- IPC helpers -------------------------------------------------------

    /// Polls tray requests and publishes status/journal content to the tray
    /// tooltip and context menu.
    fn handle_tray(&mut self, ctx: &egui::Context) {
        let exit = self.tray.as_ref().map(|t| t.exit_requested()).unwrap_or(false);
        if exit {
            self.tray_exit = true;
            // Removes the notification-area icon before the process exits.
            self.tray = None;
            ctx.send_viewport_cmd(ViewportCommand::Close);
            return;
        }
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
            tray::ACTION_MONITORING => {
                self.page = Page::Monitoring;
                if let Some(t) = &self.tray {
                    t.show_main_window();
                }
                ctx.request_repaint();
            }
            _ => {}
        }
        let (status, tooltip, events) = tray_content(&self.snap);
        if let Some(t) = &self.tray {
            t.set_content(status, tooltip, events);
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

    fn apply_snapshot(&mut self, s: Snapshot) {
        // keep the settings form in sync when the stored settings change
        let cur = (s.settings.protection_enabled, s.settings.retention_days);
        if self.last_settings != Some(cur) {
            self.settings_retention = s.settings.retention_days;
            self.last_settings = Some(cur);
        }

        if let Some(r) = s.op_result.clone() {
            let ok_msg = self
                .op_success
                .remove(&r.op)
                .unwrap_or_else(|| if r.ok { "Операция выполнена".to_string() } else { String::new() });
            let mut handled = false;
            let mut close_editor = false;
            if let Some(ed) = self.editor.as_mut() {
                if ed.pending_op == Some(r.op) {
                    ed.pending_op = None;
                    if r.ok {
                        close_editor = true;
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

        self.snap = s;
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
            let same = (n.rule_id, n.process.to_ascii_lowercase(), n.reason, n.kind == NotifKind::Ask) == key;
            if same {
                if !n.event_ids.contains(&ev.id) && n.event_ids.len() < NOTIF_MAX_ENTRIES * 4 {
                    n.event_ids.push(ev.id);
                }
                n.pid = ev.pid;
                n.user = ev.user_name.clone();
                n.user_sid = ev.user_sid.clone();
                n.timestamp_ms = ev.timestamp_ms;
                n.count = n.count.saturating_add(1);
                n.created = Instant::now();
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
                    self.notifs.remove(pos);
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
            kind: if ask { NotifKind::Ask } else { NotifKind::Denied },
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
            created: Instant::now(),
            leaving: None,
        });
        true
    }

    /// Applies an action chosen in the main window's pending list.
    fn handle_event_action(&mut self, ev: &EventRecord, action: NotifAction, rules: &[Rule]) {
        let mode = rules.iter().find(|r| r.id == ev.rule_id).map(|r| r.mode);
        let (allow_ok, deny_ok, _, _) =
            notif_button_flags(self.elevated, self.snap.connected, &ev.process, mode, true);
        match action {
            NotifAction::Allow if allow_ok => {
                // A prompt is answered per object: the requested object is
                // allowed and the confirmation is acknowledged. This works
                // for an unprivileged user on "ask user" rules; the service
                // checks that the path really was requested by this prompt.
                let op = self.begin_op("Доступ к выбранному объекту разрешён");
                self.send(Command::AllowPaths {
                    op,
                    rule_id: ev.rule_id,
                    process: ev.process.clone(),
                    paths: vec![ev.path.clone()],
                    ack_ids: vec![ev.id],
                });
            }
            NotifAction::Blacklist if deny_ok => {
                let op = self.begin_op("Приложение добавлено в чёрный список");
                self.send(Command::BlacklistProcess { op, rule_id: ev.rule_id, process: ev.process.clone() });
            }
            NotifAction::KeepBlocked => {
                let op = self.begin_op("Блокировка оставлена");
                self.send(Command::AckConfirmation { op, id: ev.id });
            }
            _ => {}
        }
    }

    /// Applies an action chosen in a notification card.
    fn apply_notif_action(&mut self, item: &NotifItem, action: NotifAction) {
        let ask = item.kind == NotifKind::Ask;
        let (allow_ok, deny_ok, _, _) =
            notif_button_flags(self.elevated, self.snap.connected, &item.process, item.rule_mode, ask);
        match action {
            NotifAction::AllowPaths if allow_ok => {
                let paths = item.checked_paths();
                if paths.is_empty() {
                    return;
                }
                let ack_ids = if item.kind == NotifKind::Ask { item.event_ids.clone() } else { Vec::new() };
                let unchecked = item.entries.len().saturating_sub(paths.len());
                let msg = if unchecked > 0 {
                    "Отмеченные объекты разрешены, остальные остаются заблокированы"
                } else if ack_ids.is_empty() {
                    "Доступ к выбранным объектам разрешён"
                } else {
                    "Доступ к отмеченным объектам разрешён"
                };
                let op = self.begin_op(msg);
                self.send(Command::AllowPaths {
                    op,
                    rule_id: item.rule_id,
                    process: item.process.clone(),
                    paths,
                    ack_ids,
                });
            }
            NotifAction::Blacklist if deny_ok => {
                let op = self.begin_op("Приложение добавлено в чёрный список");
                self.send(Command::BlacklistProcess { op, rule_id: item.rule_id, process: item.process.clone() });
            }
            NotifAction::KeepBlocked => {
                if item.kind == NotifKind::Ask {
                    for id in &item.event_ids {
                        let op = self.begin_op("Блокировка оставлена");
                        self.send(Command::AckConfirmation { op, id: *id });
                    }
                }
            }
            NotifAction::Close => {
                if item.kind == NotifKind::Ask {
                    for id in &item.event_ids {
                        self.muted_pending.insert(*id);
                    }
                }
            }
            _ => {}
        }
    }

    fn build_event_filter(&self) -> EventFilter {
        let proc = self.ev_proc.trim();
        let user = self.ev_user.trim();
        let path = self.ev_path.trim();
        EventFilter {
            from_ms: None,
            to_ms: None,
            process: if proc.is_empty() { None } else { Some(proc.to_string()) },
            path: if path.is_empty() { None } else { Some(path.to_string()) },
            user: if user.is_empty() { None } else { Some(user.to_string()) },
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

    fn open_editor_new(&mut self, initial: Option<(String, &str)>) {
        let mut rule = Rule::default();
        rule.mode = FG_MODE_DENY_ALL;
        rule.access_mask = FG_ACCESS_ALL;
        rule.recursive = true;
        rule.enabled = true;
        if let Some((raw, kind)) = initial {
            if let Ok(norm) = normalize_dos_path(&raw) {
                let kind = if is_drive_root(&norm) { "disk" } else { kind };
                rule.name = default_rule_name_for(&norm);
                rule.paths.push(PathEntry::new(norm, kind));
            }
        }
        self.editor = Some(RuleEditor {
            kind: EditorKind::New,
            rule,
            new_process: String::new(),
            manual_path: String::new(),
            manual_kind: "folder".to_string(),
            error: None,
            pending_op: None,
        });
    }

    fn open_editor_for_rule(&mut self, id: u32) -> bool {
        if let Some(rule) = self.snap.rules.iter().find(|r| r.id == id).cloned() {
            self.editor = Some(RuleEditor {
                kind: EditorKind::Edit(rule.id),
                rule,
                new_process: String::new(),
                manual_path: String::new(),
                manual_kind: "folder".to_string(),
                error: None,
                pending_op: None,
            });
            true
        } else {
            false
        }
    }

    // =======================================================================
    // Top bar / navigation / central area
    // =======================================================================

    fn top_bar(&mut self, root: &mut Ui) {
        let snap = self.snap.clone();
        egui::Panel::top("fg_top")
            .frame(Frame::NONE.fill(PANEL).inner_margin(Margin::symmetric(18, 10)))
            .show(root, |ui| {
                ui.horizontal(|ui| {
                    let (logo_rect, _) = ui.allocate_exact_size(egui::vec2(38.0, 38.0), Sense::hover());
                    ui.painter().rect_filled(logo_rect, CornerRadius::same(9), ACCENT);
                    ui.painter().text(
                        logo_rect.center(),
                        egui::Align2::CENTER_CENTER,
                        "FG",
                        FontId::proportional(16.0),
                        Color32::WHITE,
                    );
                    ui.add_space(2.0);
                    ui.vertical(|ui| {
                        ui.label(RichText::new("FileGuard").size(18.0).strong().color(TEXT));
                        ui.label(RichText::new("Защита файлов и контроль доступа").size(11.0).color(MUTED));
                    });
                    ui.add_space(18.0);

                    let connected = snap.connected;
                    status_dot(ui, if connected { GREEN } else { RED });
                    ui.label(
                        RichText::new(if connected { "Служба на связи" } else { "Нет связи со службой" })
                            .size(12.5)
                            .color(if connected { GREEN } else { RED }),
                    );
                    ui.add_space(8.0);

                    if snap.connected {
                        if snap.overview.protection_enabled {
                            badge(ui, "ЗАЩИТА ВКЛЮЧЕНА", GREEN, GREEN_DARK);
                        } else {
                            badge(ui, "ЗАЩИТА ОТКЛЮЧЕНА", RED, RED_DARK);
                        }
                    }
                    if snap.connected && snap.overview.driver.connected {
                        badge(ui, "ДРАЙВЕР АКТИВЕН", Color32::from_rgb(190, 225, 255), ACCENT_DARK);
                    } else if snap.connected {
                        badge(ui, "ДРАЙВЕР НЕ ПОДКЛЮЧЁН", RED, RED_DARK);
                    }
                    if !self.elevated {
                        badge(ui, "ОГРАНИЧЕННЫЙ РЕЖИМ", AMBER, AMBER_DARK);
                    }
                    let pending_n = snap.overview.pending.len();
                    if pending_n > 0 {
                        badge(ui, &format!("ЗАПРОСОВ: {pending_n}"), AMBER, AMBER_DARK);
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.add(accent_button("+ Добавить защиту")).clicked() {
                            self.add_chooser = true;
                        }
                        if let Some(t) = &snap.updated {
                            ui.label(RichText::new(format!("Обновлено {t}")).size(11.5).color(MUTED));
                        }
                    });
                });
            });
    }

    fn side_bar(&mut self, root: &mut Ui) {
        let snap = self.snap.clone();
        egui::Panel::left("fg_nav")
            .resizable(false)
            .exact_size(226.0)
            .frame(Frame::NONE.fill(PANEL).inner_margin(Margin::symmetric(12, 14)))
            .show(root, |ui| {
                ui.add_space(2.0);
                // Reserve a fixed strip for the footer so the navigation list
                // never overlaps it on short windows; the list scrolls if needed.
                let nav_h = (ui.available_height() - 74.0).max(120.0);
                egui::ScrollArea::vertical()
                    .id_salt("fg_nav_scroll")
                    .max_height(nav_h)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                for page in Page::ALL {
                    let selected = self.page == page;
                    let fill = if selected { ACCENT_DARK } else { Color32::TRANSPARENT };
                    let stroke = if selected { Stroke::new(1.0, ACCENT) } else { Stroke::NONE };
                    let resp = Frame::NONE
                        .fill(fill)
                        .stroke(stroke)
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(Margin::symmetric(12, 7))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.vertical(|ui| {
                                ui.label(
                                    RichText::new(page.title())
                                        .size(14.0)
                                        .strong()
                                        .color(if selected { Color32::WHITE } else { TEXT }),
                                );
                                ui.label(RichText::new(page.hint()).size(10.5).color(if selected {
                                    Color32::from_rgb(190, 212, 250)
                                } else {
                                    MUTED
                                }));
                            });
                        })
                        .response
                        .interact(Sense::click());
                    if resp.hovered() && !selected {
                        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                    }
                    if resp.clicked() {
                        self.page = page;
                    }
                    ui.add_space(2.0);
                }
                    });

                ui.with_layout(Layout::bottom_up(Align::LEFT), |ui| {
                    ui.add_space(2.0);
                    ui.label(RichText::new("Хранилище защищено").size(11.5).color(GREEN));
                    ui.label(RichText::new("(SYSTEM, Администраторы)").size(10.5).color(MUTED));
                    ui.add_space(8.0);
                    let ver = if snap.info.version.is_empty() {
                        env!("CARGO_PKG_VERSION").to_string()
                    } else {
                        snap.info.version.clone()
                    };
                    ui.label(RichText::new(format!("FileGuard {ver}")).size(11.5).color(MUTED));
                });
            });
    }

    fn central(&mut self, root: &mut Ui) {
        let snap = self.snap.clone();
        egui::CentralPanel::default()
            .frame(Frame::NONE.fill(BG).inner_margin(Margin::same(18)))
            .show(root, |ui| {
                if !self.elevated {
                    ui.horizontal(|ui| {
                        let w = ui.available_width();
                        Frame::NONE
                            .fill(AMBER_DARK)
                            .stroke(Stroke::new(1.0, Color32::from_rgb(146, 108, 26)))
                            .corner_radius(CornerRadius::same(10))
                            .inner_margin(Margin::symmetric(12, 8))
                            .show(ui, |ui| {
                                ui.set_width(w - 26.0);
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(
                                        RichText::new("Запущено без прав администратора: доступны просмотр и ответы на запросы «Спрашивать пользователя». Изменение правил, настроек и разрешение блокировок выполняются от имени администратора.")
                                            .size(12.0)
                                            .color(Color32::from_rgb(253, 230, 138)),
                                    );
                                    let shield = shield_texture(&mut self.exe_icons, ui.ctx());
                                    let relaunch = match shield {
                                        Some(tex) => {
                                            let img = egui::Image::new(egui::load::SizedTexture::new(
                                                tex.id(),
                                                egui::vec2(16.0, 16.0),
                                            ));
                                            egui::Button::new((img, RichText::new("Запустить от имени администратора")))
                                        }
                                        None => egui::Button::new("Запустить от имени администратора"),
                                    };
                                    if ui.add(relaunch).clicked() {
                                        // Remove the notification-area icon
                                        // before this process exits; the
                                        // elevated instance starts its own.
                                        self.tray = None;
                                        relaunch_elevated();
                                    }
                                });
                            });
                    });
                    ui.add_space(8.0);
                }
                if !snap.connected {
                    self.banner(
                        ui,
                        &format!(
                            "Нет связи со службой FileGuard. Проверьте, что служба запущена и драйвер FileGuardFilter загружен. {}",
                            snap.error.clone().unwrap_or_default()
                        ),
                        RED_DARK,
                        RED,
                    );
                } else if let Some(err) = snap.error.as_ref().filter(|e| !e.is_empty()) {
                    self.banner(ui, &format!("Часть данных не обновлена: {err}"), AMBER_DARK, AMBER);
                }
                if let Some((ok, text, at)) = self.action_msg.clone() {
                    if at.elapsed() < Duration::from_secs(6) {
                        self.banner(
                            ui,
                            &text,
                            if ok { GREEN_DARK } else { RED_DARK },
                            if ok { GREEN } else { RED },
                        );
                    } else {
                        self.action_msg = None;
                    }
                }
                ScrollArea::vertical()
                    .id_salt("fg_page_scroll")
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
                            Page::Settings => self.page_settings(ui),
                        }
                        ui.add_space(18.0);
                    });
            });
    }

    fn banner(&mut self, ui: &mut Ui, text: &str, bg: Color32, fg: Color32) {
        Frame::NONE
            .fill(bg)
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::symmetric(12, 8))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.label(RichText::new(text).size(12.5).color(fg));
            });
        ui.add_space(8.0);
    }

    // =======================================================================
    // Page: Обзор
    // =======================================================================

    fn page_overview(&mut self, ui: &mut Ui) {
        let snap = self.snap.clone();
        let ov = &snap.overview;
        page_header(ui, "Обзор", "Состояние защиты, драйвера и последние события журнала");

        if !ov.pending.is_empty() {
            self.pending_card(ui);
            ui.add_space(10.0);
        }

        ui.columns(4, |cols| {
            stat_card(&mut cols[0], "Правил защиты", &format!("{} / {}", ov.enabled_rules, ov.total_rules), "включено / всего", ACCENT);
            stat_card(&mut cols[1], "Защищённых объектов", &ov.protected_paths.to_string(), "файлов, папок и дисков", CYAN);
            stat_card(&mut cols[2], "Заблокировано", &fmt_num(ov.events_blocked), "событий в журнале", RED);
            stat_card(&mut cols[3], "Разрешено", &fmt_num(ov.events_allowed), "событий в журнале", GREEN);
        });
        ui.add_space(12.0);

        ui.columns(2, |cols| {
            // ---- driver card
            card(&mut cols[0], |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    card_title(ui, "Драйвер FileGuardFilter");
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ov.driver.connected {
                            badge(ui, "ПОДКЛЮЧЁН", GREEN, GREEN_DARK);
                        } else {
                            badge(ui, "НЕТ СВЯЗИ", RED, RED_DARK);
                        }
                    });
                });
                ui.add_space(4.0);
                egui::Grid::new("ov_driver_grid").num_columns(2).spacing([18.0, 6.0]).show(ui, |ui| {
                    kv_row(ui, "ABI протокола", &ov.driver.abi_version.to_string());
                    kv_row(ui, "Правил в драйвере", &ov.driver.rule_count.to_string());
                    kv_row(ui, "Записей процессов", &ov.driver.proc_count.to_string());
                    kv_row(ui, "Событий в кольцевом буфере", &ov.driver.events_pending.to_string());
                    kv_row(ui, "Потеряно событий (переполнение)", &ov.driver.dropped_events.to_string());
                    kv_row(ui, "Счётчик драйвера: заблокировано", &fmt_num(ov.driver.total_blocked as i64));
                    kv_row(ui, "Счётчик драйвера: разрешено", &fmt_num(ov.driver.total_allowed as i64));
                });
            });

            // ---- protection card
            card(&mut cols[1], |ui| {
                ui.set_min_width(ui.available_width());
                card_title(ui, "Защита");
                ui.horizontal(|ui| {
                    status_dot(ui, if ov.protection_enabled { GREEN } else { RED });
                    ui.label(
                        RichText::new(if ov.protection_enabled { "Защита включена" } else { "Защита отключена" })
                            .size(18.0)
                            .strong()
                            .color(if ov.protection_enabled { GREEN } else { RED }),
                    );
                });
                ui.add_space(6.0);
                ui.label(
                    RichText::new(if ov.protection_enabled {
                        "Драйвер применяет правила доступа ко всем защищённым объектам."
                    } else {
                        "Правила сохранены, но не применяются: доступ ко всем файлам разрешён."
                    })
                    .size(12.5)
                    .color(MUTED),
                );
                ui.add_space(10.0);
                let can = self.elevated && snap.connected;
                let label = if ov.protection_enabled { "Отключить защиту" } else { "Включить защиту" };
                let btn = if ov.protection_enabled { danger_button(label) } else { accent_button(label) };
                if ui.add_enabled(can, btn).clicked() {
                    let op = self.begin_op(if ov.protection_enabled { "Защита отключена" } else { "Защита включена" });
                    self.send(Command::SetProtection { op, enabled: !ov.protection_enabled });
                }
                if !self.elevated {
                    ui.label(RichText::new("Требуются права администратора").size(11.5).color(AMBER));
                }
                ui.add_space(8.0);
                ui.label(
                    RichText::new("Журнал событий и статистика ведутся службой в защищённом хранилище (SQLite, ACL: SYSTEM и Администраторы).")
                        .size(11.5)
                        .color(MUTED),
                );
            });
        });
        ui.add_space(12.0);

        card(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                card_title(ui, "Последние события");
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.button("Весь журнал").clicked() {
                        self.page = Page::Monitoring;
                    }
                });
            });
            draw_events_table(ui, &ov.recent);
        });
    }

    // =======================================================================
    // Page: Защищённые файлы
    // =======================================================================

    fn page_files(&mut self, ui: &mut Ui) {
        let snap = self.snap.clone();
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                page_header(ui, "Защищённые файлы", "Все объекты, включённые в правила защиты: файлы, папки и целые диски");
            });
            ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                if ui.add(accent_button("+ Добавить защиту")).clicked() {
                    self.add_chooser = true;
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
            badge(ui, &format!("ФАЙЛЫ: {files}"), CYAN, Color32::from_rgb(14, 62, 86));
            badge(ui, &format!("ПАПКИ: {folders}"), AMBER, AMBER_DARK);
            badge(ui, &format!("ДИСКИ: {disks}"), VIOLET, Color32::from_rgb(55, 42, 100));
            badge(ui, &format!("ПРАВИЛ: {}", snap.rules.len()), Color32::from_rgb(190, 212, 250), ACCENT_DARK);
        });
        ui.add_space(10.0);

        if rows.is_empty() {
            empty_state(ui, "Под защитой пока ничего нет", "Нажмите «+ Добавить защиту», чтобы защитить файл, папку или целый диск.");
            return;
        }

        for (idx, (kind, path, rule)) in rows.iter().enumerate() {
            let (kfg, kbg) = kind_color(kind);
            card(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    badge(ui, kind_name(kind), kfg, kbg);
                    let r = ui.add(
                        egui::Label::new(RichText::new(path).size(15.0).strong().color(TEXT)).truncate(),
                    );
                    let _ = r.on_hover_text(path);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let can_edit = self.elevated && snap.connected;
                        if ui.add_enabled(can_edit, ghost_button("Изменить правило")).clicked() {
                            self.open_editor_for_rule(rule.id);
                        }
                        if ui.add_enabled(can_edit, ghost_button("Открыть список")).clicked() {
                            self.rules_search = rule.name.clone();
                            self.page = Page::Rules;
                        }
                    });
                });
                ui.add_space(4.0);
                let (mfg, mbg) = mode_color(rule.mode);
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(format!("Правило: {}", rule.name)).size(12.5).color(TEXT));
                    badge(ui, mode_name(rule.mode), mfg, mbg);
                    if rule.enabled {
                        badge(ui, "ВКЛЮЧЕНО", GREEN, GREEN_DARK);
                    } else {
                        badge(ui, "ОТКЛЮЧЕНО", MUTED, Color32::from_rgb(45, 55, 72));
                    }
                    if rule.recursive {
                        badge(ui, "РЕКУРСИВНО", Color32::from_rgb(190, 212, 250), ACCENT_DARK);
                    } else {
                        badge(ui, "БЕЗ ВЛОЖЕННОСТИ", MUTED, Color32::from_rgb(45, 55, 72));
                    }
                });
                ui.add_space(3.0);
                ui.label(
                    RichText::new(format!("Операции: {}", access_mask_names(rule.access_mask)))
                        .size(12.0)
                        .color(MUTED),
                );
                if rule.mode != FG_MODE_DENY_ALL {
                    let procs = if rule.processes.is_empty() {
                        "список процессов не задан".to_string()
                    } else {
                        rule.processes.join("; ")
                    };
                    ui.label(RichText::new(format!("Процессы: {procs}")).size(12.0).color(MUTED));
                }
                if !rule.processes_deny.is_empty() {
                    ui.label(
                        RichText::new(format!("Чёрный список: {}", rule.processes_deny.join("; ")))
                            .size(12.0)
                            .color(RED),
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
                page_header(ui, "Правила доступа", "Режимы доступа, операции и списки приложений для защищённых объектов");
            });
            ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                if ui.add_enabled(self.elevated && snap.connected, accent_button("+ Добавить правило")).clicked() {
                    self.open_editor_new(None);
                }
            });
        });

        ui.horizontal(|ui| {
            ui.label(RichText::new("Поиск:").size(12.5).color(MUTED));
            ui.add(egui::TextEdit::singleline(&mut self.rules_search).hint_text("название правила или путь").desired_width(320.0));
            if !self.rules_search.is_empty() && ui.button("Сбросить").clicked() {
                self.rules_search.clear();
            }
        });
        ui.add_space(10.0);

        if snap.rules.is_empty() {
            empty_state(ui, "Правил защиты нет", "Добавьте правило доступа или нажмите «+ Добавить защиту» вверху окна.");
            return;
        }

        let query = self.rules_search.trim().to_lowercase();
        let mut shown = 0;
        for rule in &snap.rules {
            if !query.is_empty() {
                let hay = format!(
                    "{} {} {} {}",
                    rule.name.to_lowercase(),
                    rule.paths.iter().map(|p| p.path.to_lowercase()).collect::<Vec<_>>().join(" "),
                    rule.processes.join(" ").to_lowercase(),
                    rule.processes_deny.join(" ").to_lowercase()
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
                        .add_enabled(self.elevated && snap.connected, egui::Checkbox::without_text(&mut enabled))
                        .on_hover_text("Включить / отключить правило")
                        .changed()
                    {
                        let op = self.begin_op(if enabled { "Правило включено" } else { "Правило отключено" });
                        self.send(Command::SetRuleEnabled { op, id: rule.id, enabled });
                    }
                    ui.label(RichText::new(&rule.name).size(16.0).strong().color(TEXT));
                    badge(ui, mode_name(rule.mode), mfg, mbg);
                    if !rule.enabled {
                        badge(ui, "ОТКЛЮЧЕНО", MUTED, Color32::from_rgb(45, 55, 72));
                    }
                    badge(ui, &format!("ID {}", rule.id), MUTED, Color32::from_rgb(38, 48, 66));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let can = self.elevated && snap.connected;
                        if ui.add_enabled(can, danger_button("Удалить")).clicked() {
                            self.delete_confirm = Some(rule.clone());
                        }
                        if ui.add_enabled(can, ghost_button("Изменить")).clicked() {
                            self.open_editor_for_rule(rule.id);
                        }
                    });
                });
                ui.add_space(6.0);

                ui.label(RichText::new(mode_description(rule.mode)).size(12.0).color(MUTED));
                ui.add_space(6.0);

                egui::Grid::new(("rule_grid", rule.id)).num_columns(2).spacing([14.0, 5.0]).show(ui, |ui| {
                    ui.label(RichText::new("Операции").size(12.5).color(MUTED));
                    ui.horizontal_wrapped(|ui| {
                        for (bit, name) in ACCESS_ITEMS {
                            let on = rule.access_mask & bit != 0;
                            if on {
                                badge(ui, name, Color32::from_rgb(205, 225, 255), ACCENT_DARK);
                            }
                        }
                        if rule.access_mask == 0 {
                            ui.label(RichText::new("—").color(MUTED));
                        }
                    });
                    ui.end_row();

                    ui.label(RichText::new("Объекты").size(12.5).color(MUTED));
                    ui.horizontal_wrapped(|ui| {
                        for p in &rule.paths {
                            let (kfg, kbg) = kind_color(&p.kind);
                            badge(ui, kind_name(&p.kind), kfg, kbg);
                            ui.label(RichText::new(&p.path).size(12.5).color(TEXT));
                            ui.add_space(6.0);
                        }
                    });
                    ui.end_row();

                    if rule.mode != FG_MODE_DENY_ALL {
                        ui.label(RichText::new("Процессы").size(12.5).color(MUTED));
                        if rule.processes.is_empty() {
                            ui.label(RichText::new("список не задан").size(12.5).color(MUTED));
                        } else {
                            ui.horizontal_wrapped(|ui| {
                                for p in &rule.processes {
                                    badge(ui, p, TEXT, Color32::from_rgb(40, 52, 72));
                                }
                            });
                        }
                        ui.end_row();
                    }

                    if !rule.processes_deny.is_empty() {
                        ui.label(RichText::new("Чёрный список").size(12.5).color(MUTED));
                        ui.horizontal_wrapped(|ui| {
                            for p in &rule.processes_deny {
                                badge(ui, p, Color32::from_rgb(254, 202, 202), Color32::from_rgb(127, 29, 29));
                            }
                        });
                        ui.end_row();
                    }

                    ui.label(RichText::new("Область").size(12.5).color(MUTED));
                    ui.label(
                        RichText::new(if rule.recursive {
                            "рекурсивно: сама папка и все вложенные объекты"
                        } else {
                            "без вложенности: только указанный объект"
                        })
                        .size(12.5)
                        .color(TEXT),
                    );
                    ui.end_row();
                });
            });
            ui.add_space(8.0);
        }
        if shown == 0 {
            ui.label(RichText::new("Правила по запросу не найдены").size(13.0).color(MUTED));
        }
    }

    // =======================================================================
    // Page: Мониторинг
    // =======================================================================

    fn page_monitoring(&mut self, ui: &mut Ui) {
        let snap = self.snap.clone();
        page_header(ui, "Мониторинг", "Журнал обращений к защищённым объектам: кто, что и когда запрашивал");

        if snap.connected && !snap.overview.pending.is_empty() {
            self.pending_card(ui);
            ui.add_space(10.0);
        }

        card(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Приложение:").size(12.5).color(MUTED));
                ui.add(egui::TextEdit::singleline(&mut self.ev_proc).hint_text("cmd.exe или часть пути").desired_width(160.0));
                ui.add_space(6.0);
                ui.label(RichText::new("Пользователь:").size(12.5).color(MUTED));
                ui.add(egui::TextEdit::singleline(&mut self.ev_user).hint_text("user, SYSTEM").desired_width(130.0));
                ui.add_space(6.0);
                ui.label(RichText::new("Объект:").size(12.5).color(MUTED));
                ui.add(egui::TextEdit::singleline(&mut self.ev_path).hint_text("часть пути").desired_width(180.0));
                ui.add_space(6.0);
                ui.label(RichText::new("Решение:").size(12.5).color(MUTED));
                egui::ComboBox::from_id_salt("ev_decision")
                    .width(135.0)
                    .selected_text(match self.ev_decision {
                        None => "Все".to_string(),
                        Some(0) => "Разрешено".to_string(),
                        Some(_) => "Заблокировано".to_string(),
                    })
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.ev_decision, None, "Все");
                        ui.selectable_value(&mut self.ev_decision, Some(FG_DECISION_ALLOW), "Разрешено");
                        ui.selectable_value(&mut self.ev_decision, Some(FG_DECISION_DENY), "Заблокировано");
                    });
            });
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Операция:").size(12.5).color(MUTED));
                let op_text = |op: Option<u32>| match op {
                    None => "Все".to_string(),
                    Some(o) => operation_name(o).to_string(),
                };
                egui::ComboBox::from_id_salt("ev_operation")
                    .width(170.0)
                    .selected_text(op_text(self.ev_op))
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.ev_op, None, "Все");
                        for op in [FG_OP_CREATE, FG_OP_READ, FG_OP_WRITE, FG_OP_SET_INFO, FG_OP_DIR_CTRL] {
                            ui.selectable_value(&mut self.ev_op, Some(op), operation_name(op));
                        }
                    });
                ui.add_space(6.0);
                ui.label(RichText::new("Правило:").size(12.5).color(MUTED));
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
                            ui.selectable_value(&mut self.ev_rule, Some(r.id), format!("#{} {}", r.id, r.name));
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
                .color(MUTED),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(RichText::new("Обновляется автоматически").size(11.5).color(MUTED));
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
        page_header(ui, "Статистика", "Сводные показатели по журналу мониторинга за выбранный период");

        card(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Период:").size(12.5).color(MUTED));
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
                ui.label(RichText::new("Правило:").size(12.5).color(MUTED));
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
                            ui.selectable_value(&mut self.stats_rule, Some(r.id), format!("#{} {}", r.id, r.name));
                        }
                    });
                ui.add_space(6.0);
                ui.label(RichText::new("Решение:").size(12.5).color(MUTED));
                egui::ComboBox::from_id_salt("stats_decision")
                    .width(135.0)
                    .selected_text(match self.stats_decision {
                        None => "Все".to_string(),
                        Some(0) => "Разрешено".to_string(),
                        Some(_) => "Заблокировано".to_string(),
                    })
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.stats_decision, None, "Все");
                        ui.selectable_value(&mut self.stats_decision, Some(FG_DECISION_ALLOW), "Разрешено");
                        ui.selectable_value(&mut self.stats_decision, Some(FG_DECISION_DENY), "Заблокировано");
                    });
                ui.add_space(6.0);
                ui.label(RichText::new("Операция:").size(12.5).color(MUTED));
                let op_text = match self.stats_op {
                    None => "Все".to_string(),
                    Some(o) => operation_name(o).to_string(),
                };
                egui::ComboBox::from_id_salt("stats_operation")
                    .width(165.0)
                    .selected_text(op_text)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.stats_op, None, "Все");
                        for op in [FG_OP_CREATE, FG_OP_READ, FG_OP_WRITE, FG_OP_SET_INFO, FG_OP_DIR_CTRL] {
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
            if total > 0 { format!("{:.1}%", v as f64 * 100.0 / total as f64) } else { "0%".to_string() }
        };
        ui.columns(3, |cols| {
            stat_card(&mut cols[0], "Всего событий", &fmt_num(st.total), "по выбранному фильтру", ACCENT);
            stat_card(&mut cols[1], "Разрешено", &fmt_num(st.allowed), &format!("доля: {}", pct(st.allowed)), GREEN);
            stat_card(&mut cols[2], "Заблокировано", &fmt_num(st.blocked), &format!("доля: {}", pct(st.blocked)), RED);
        });
        ui.add_space(12.0);

        // ---- operations + reasons
        ui.columns(2, |cols| {
            card(&mut cols[0], |ui| {
                ui.set_min_width(ui.available_width());
                card_title(ui, "По типам операций");
                let max = st.by_operation.iter().map(|n| n.count).max().unwrap_or(0);
                if st.by_operation.is_empty() {
                    ui.label(RichText::new("Нет данных").size(12.5).color(MUTED));
                }
                for n in &st.by_operation {
                    let code = n.name.parse::<u32>().unwrap_or(0);
                    bar_row(ui, operation_name(code), n.count, max, ACCENT, "", "");
                }
            });
            card(&mut cols[1], |ui| {
                ui.set_min_width(ui.available_width());
                card_title(ui, "По причинам решения");
                let max = st.by_reason.iter().map(|n| n.count).max().unwrap_or(0);
                if st.by_reason.is_empty() {
                    ui.label(RichText::new("Нет данных").size(12.5).color(MUTED));
                }
                for n in &st.by_reason {
                    let code = n.name.parse::<u32>().unwrap_or(0);
                    let color = if code == FG_REASON_NONE { GREEN } else { RED };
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
                    ui.label(RichText::new("Нет данных").size(12.5).color(MUTED));
                }
                for n in &st.by_rule {
                    bar_row(ui, &n.name, n.count, max, VIOLET, "", &n.name);
                }
            });
            card(&mut cols[1], |ui| {
                ui.set_min_width(ui.available_width());
                card_title(ui, "По приложениям");
                let max = st.by_process.iter().map(|n| n.count).max().unwrap_or(0);
                if st.by_process.is_empty() {
                    ui.label(RichText::new("Нет данных").size(12.5).color(MUTED));
                }
                for n in &st.by_process {
                    bar_row(ui, &proc_short(&n.name), n.count, max, CYAN, "", &n.name);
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
                    ui.label(RichText::new("Нет данных").size(12.5).color(MUTED));
                }
                for n in &st.by_user {
                    let color = if n.name == "(не определён)" { MUTED } else { GREEN };
                    bar_row(ui, &n.name, n.count, max, color, "", &n.name);
                }
            });
            card(&mut cols[1], |ui| {
                ui.set_min_width(ui.available_width());
                card_title(ui, "По защищённым объектам (путям)");
                let max = st.by_path.iter().map(|n| n.count).max().unwrap_or(0);
                if st.by_path.is_empty() {
                    ui.label(RichText::new("Нет данных").size(12.5).color(MUTED));
                }
                for n in &st.by_path {
                    bar_row(ui, &n.name, n.count, max, AMBER, "", &n.name);
                }
            });
        });
        ui.add_space(10.0);

        // ---- days
        card(ui, |ui| {
            ui.set_min_width(ui.available_width());
            card_title(ui, "По дням");
            if st.by_day.is_empty() {
                ui.label(RichText::new("Нет данных").size(12.5).color(MUTED));
                return;
            }
            let max_total = st.by_day.iter().map(|d| d.allowed + d.blocked).max().unwrap_or(1).max(1);
            let max_side = st.by_day.iter().map(|d| d.allowed.max(d.blocked)).max().unwrap_or(1).max(1);
            ui.horizontal(|ui| {
                ui.label(RichText::new("день").size(11.5).color(MUTED));
                ui.add_space(74.0);
                badge(ui, "РАЗРЕШЕНО", GREEN, GREEN_DARK);
                ui.add_space(6.0);
                badge(ui, "ЗАБЛОКИРОВАНО", RED, RED_DARK);
            });
            for d in &st.by_day {
                ui.horizontal(|ui| {
                    ui.add_sized([84.0, 18.0], egui::Label::new(RichText::new(&d.day).size(12.5).color(TEXT)));
                    let fa = (d.allowed as f32 / max_side as f32).clamp(0.0, 1.0);
                    let fb = (d.blocked as f32 / max_side as f32).clamp(0.0, 1.0);
                    ui.add(
                        egui::ProgressBar::new(fa)
                            .desired_width(250.0)
                            .fill(GREEN)
                            .corner_radius(CornerRadius::same(4))
                            .text(RichText::new(format!("{}", fmt_num(d.allowed))).size(12.0)),
                    );
                    ui.add(
                        egui::ProgressBar::new(fb)
                            .desired_width(250.0)
                            .fill(RED)
                            .corner_radius(CornerRadius::same(4))
                            .text(RichText::new(format!("{}", fmt_num(d.blocked))).size(12.0)),
                    );
                    ui.label(
                        RichText::new(format!("всего {}", fmt_num(d.allowed + d.blocked)))
                            .size(11.5)
                            .color(MUTED),
                    )
                    .on_hover_text(format!("Доля от максимума за день; максимум за период: {}", fmt_num(max_total)));
                });
            }
        });
    }

    // =======================================================================
    // Page: История событий (аудит изменений)
    // =======================================================================

    fn page_audit(&mut self, ui: &mut Ui) {
        let snap = self.snap.clone();
        page_header(ui, "История событий", "Аудит изменений: правила защиты, настройки службы и действия администраторов");

        ui.horizontal(|ui| {
            ui.label(RichText::new("Поиск:").size(12.5).color(MUTED));
            ui.add(egui::TextEdit::singleline(&mut self.audit_search).hint_text("действие, пользователь или описание").desired_width(340.0));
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
            RichText::new(format!("Показано {} из {} записей журнала изменений", filtered.len(), snap.audit.len()))
                .size(12.5)
                .color(MUTED),
        );
        ui.add_space(6.0);

        if filtered.is_empty() {
            empty_state(ui, "Записей нет", "Изменения правил и настроек будут появляться здесь.");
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
                                egui::Label::new(RichText::new(time_full(a.timestamp_ms)).size(12.0).color(MUTED)),
                            );
                            badge(ui, &a.action, ACCENT, ACCENT_DARK);
                            ui.label(RichText::new(&a.user).size(12.0).color(MUTED));
                        });
                        ui.horizontal(|ui| {
                            ui.add_space(4.0);
                            ui.add(
                                egui::Label::new(RichText::new(&a.details).size(12.5).color(TEXT)).wrap(),
                            );
                        });
                        if i + 1 < filtered.len() {
                            ui.separator();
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
        page_header(ui, "Настройки", "Параметры защиты, срок хранения журнала и сведения о службе");

        let can = self.elevated && snap.connected;

        ui.columns(2, |cols| {
            card(&mut cols[0], |ui| {
                ui.set_min_width(ui.available_width());
                card_title(ui, "Защита");
                ui.horizontal(|ui| {
                    status_dot(ui, if snap.settings.protection_enabled { GREEN } else { RED });
                    ui.label(
                        RichText::new(if snap.settings.protection_enabled {
                            "Глобальная защита включена"
                        } else {
                            "Глобальная защита отключена"
                        })
                        .size(15.0)
                        .strong()
                        .color(if snap.settings.protection_enabled { GREEN } else { RED }),
                    );
                });
                ui.add_space(8.0);
                let label = if snap.settings.protection_enabled { "Отключить защиту" } else { "Включить защиту" };
                let btn = if snap.settings.protection_enabled { danger_button(label) } else { accent_button(label) };
                if ui.add_enabled(can, btn).clicked() {
                    let op = self.begin_op(if snap.settings.protection_enabled { "Защита отключена" } else { "Защита включена" });
                    self.send(Command::SetProtection { op, enabled: !snap.settings.protection_enabled });
                }
            });

            card(&mut cols[1], |ui| {
                ui.set_min_width(ui.available_width());
                card_title(ui, "Журнал событий");
                ui.label(RichText::new("Срок хранения записей журнала (дней):").size(12.5).color(MUTED));
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.add_enabled(can, egui::DragValue::new(&mut self.settings_retention).range(1..=3650).speed(1));
                    if ui.add_enabled(can, accent_button("Сохранить настройки")).clicked() {
                        let settings = Settings {
                            protection_enabled: snap.settings.protection_enabled,
                            retention_days: self.settings_retention.clamp(1, 3650),
                        };
                        let op = self.begin_op("Настройки сохранены");
                        self.send(Command::UpdateSettings { op, settings });
                    }
                });
                ui.add_space(6.0);
                ui.label(
                    RichText::new("Записи журнала старше указанного срока автоматически удаляются службой (проверка каждые 5 минут).")
                        .size(11.5)
                        .color(MUTED),
                );
            });
        });
        ui.add_space(12.0);

        card(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                card_title(ui, "Служба и драйвер");
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.button("Обновить сейчас").clicked() {
                        self.send(Command::Refresh);
                    }
                });
            });
            egui::Grid::new("settings_service_grid").num_columns(2).spacing([18.0, 6.0]).show(ui, |ui| {
                kv_row(ui, "Версия службы", if snap.info.version.is_empty() { "—" } else { &snap.info.version });
                kv_row(ui, "База данных", if snap.info.db_path.is_empty() { "—" } else { &snap.info.db_path });
                kv_row(ui, "Каталог данных", if snap.info.data_dir.is_empty() { "—" } else { &snap.info.data_dir });
                kv_row(ui, "Драйвер", if snap.info.driver_path.is_empty() { "—" } else { &snap.info.driver_path });
                kv_row(ui, "Каталог установки", if snap.info.install_dir.is_empty() { "—" } else { &snap.info.install_dir });
                kv_row(ui, "Драйвер подключён", if snap.overview.driver.connected { "да" } else { "нет" });
                kv_row(ui, "ABI протокола", &snap.overview.driver.abi_version.to_string());
                kv_row(ui, "Потеряно событий", &snap.overview.driver.dropped_events.to_string());
                kv_row(ui, "Счётчик заблокировано", &fmt_num(snap.overview.driver.total_blocked as i64));
                kv_row(ui, "Счётчик разрешено", &fmt_num(snap.overview.driver.total_allowed as i64));
            });
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                status_dot(ui, GREEN);
                ui.label(RichText::new("Хранилище защищено (SYSTEM, Администраторы)").size(12.5).color(GREEN));
            });
            ui.label(
                RichText::new("Каталог C:\\ProgramData\\FileGuard и файлы базы данных и журнала службы доступны только SYSTEM и группе Администраторы (защищённый DACL без наследования).")
                    .size(11.5)
                    .color(MUTED),
            );
        });
    }

    // =======================================================================
    // Modals (pending confirmations, add chooser, rule editor, delete confirm)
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
        Frame::NONE
            .fill(Color32::from_rgb(34, 29, 16))
            .stroke(Stroke::new(1.0, Color32::from_rgb(146, 108, 26)))
            .corner_radius(CornerRadius::same(12))
            .inner_margin(Margin::same(14))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    badge(ui, "ТРЕБУЕТСЯ РЕШЕНИЕ", Color32::from_rgb(30, 20, 0), AMBER);
                    ui.label(
                        RichText::new(format!("Запросы доступа: {}", pending.len()))
                            .size(15.0)
                            .strong()
                            .color(AMBER),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.button("Открыть правила").clicked() {
                            self.page = Page::Rules;
                        }
                        ui.label(
                            RichText::new("Доступ заблокирован до вашего решения")
                                .size(11.0)
                                .color(MUTED),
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
                            .color(MUTED),
                    );
                }
                if let Some((ev, act)) = chosen {
                    self.handle_event_action(&ev, act, &rules);
                }
            });
    }

    fn pending_row(&mut self, ui: &mut Ui, ev: &EventRecord, rules: &[Rule]) -> Option<NotifAction> {
        let rule = rules.iter().find(|r| r.id == ev.rule_id);
        let mode = rule.map(|r| r.mode);
        let (allow_ok, deny_ok, allow_tip, deny_tip) =
            notif_button_flags(self.elevated, self.snap.connected, &ev.process, mode, true);
        let mut action: Option<NotifAction> = None;
        Frame::NONE
            .fill(Color32::from_rgb(25, 33, 48))
            .stroke(Stroke::new(1.0, Color32::from_rgb(70, 58, 28)))
            .corner_radius(CornerRadius::same(9))
            .inner_margin(Margin::symmetric(12, 10))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.spacing_mut().item_spacing.y = 3.0;
                ui.horizontal(|ui| {
                    let app_name = if ev.process.trim().is_empty() {
                        "Системный запрос".to_string()
                    } else {
                        proc_short(&ev.process)
                    };
                    ui.label(RichText::new(app_name).size(14.5).strong().color(TEXT));
                    badge(
                        ui,
                        "СПРАШИВАТЬ ПОЛЬЗОВАТЕЛЯ",
                        Color32::from_rgb(14, 48, 66),
                        Color32::from_rgb(165, 230, 255),
                    );
                    ui.label(RichText::new(format!("PID {}", ev.pid)).size(11.0).color(MUTED));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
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
                        let allow = ui.add_enabled(allow_ok, success_button("Разрешить"));
                        if allow.clicked() {
                            action = Some(NotifAction::Allow);
                        }
                        if !allow_ok && !allow_tip.is_empty() {
                            allow.on_disabled_hover_text(allow_tip);
                        }
                    });
                });
                ui.add_space(2.0);
                ui.horizontal(|ui| {
                    draw_exe_icon(ui, &mut self.exe_icons, &ev.process, 38.0);
                    ui.add_space(2.0);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 2.0;
                        let w = ui.available_width().max(120.0);
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("Объект:").size(11.0).color(MUTED));
                            let r = ui.add_sized(
                                [(w - 58.0).max(100.0), 18.0],
                                egui::Label::new(RichText::new(&ev.path).size(12.5).strong().color(TEXT))
                                    .truncate(),
                            );
                            let _ = r.on_hover_text(&ev.path);
                        });
                        let app_line = if ev.process.trim().is_empty() {
                            "Приложение: процесс не определён (системный или сетевой запрос)".to_string()
                        } else {
                            format!("Приложение: {}", ev.process)
                        };
                        let r = ui.add_sized(
                            [w, 15.0],
                            egui::Label::new(RichText::new(&app_line).size(11.0).color(MUTED)).truncate(),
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
                            egui::Label::new(RichText::new(&meta).size(11.0).color(MUTED)).truncate(),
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

    /// Frameless, always-on-top notification window at the bottom-right of
    /// the work area. It shows a stack (bottom-to-top) of cards: each card is
    /// one application/rule decision with a checkbox list of the protected
    /// objects it requested. Up to `NOTIF_MAX_VISIBLE` cards that fit the
    /// work area are visible; the rest wait in the queue. Repeated events and
    /// new objects are merged into the existing card in place, so the window
    /// never flickers or re-animates while a program opens several files.
    ///
    /// The window is a deferred egui viewport: it is painted on its own
    /// render pass, so the main window's font atlas and textures are never
    /// touched re-entrantly (an immediate viewport corrupted them).
    fn show_notification_window(&mut self, ctx: &egui::Context) {
        let now = Instant::now();
        let vp_id = egui::ViewportId::from_hash_of("fg_notification");

        // 1. Drain checkbox toggles and button actions posted by the window.
        let (toggles, queued): (Vec<(u64, Option<String>, bool)>, Vec<(u64, NotifAction)>) = {
            let mut v = self.notif_view.lock().unwrap_or_else(|e| e.into_inner());
            (std::mem::take(&mut v.toggles), std::mem::take(&mut v.actions))
        };
        for (uid, path, checked) in toggles {
            if let Some(n) = self.notifs.iter_mut().find(|n| n.uid == uid && n.leaving.is_none()) {
                match path {
                    Some(p) => {
                        if let Some(e) = n.entries.iter_mut().find(|e| e.path.eq_ignore_ascii_case(&p)) {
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
            if let Some(pos) = self.notifs.iter().position(|n| n.uid == uid && n.leaving.is_none()) {
                let item = self.notifs[pos].clone();
                self.apply_notif_action(&item, act);
                self.notifs[pos].leaving = Some(now);
                ctx.request_repaint();
            }
        }

        // 2. Finish card slide-out animations.
        self.notifs.retain(|n| {
            !matches!(n.leaving, Some(t) if now.saturating_duration_since(t) >= Duration::from_secs_f32(LEAVE_SECS))
        });

        // 3. Plain denials are informational and close automatically after
        //    `NOTIF_AUTO_CLOSE_SECS`: once their lifetime is over they start
        //    the same short slide-out as a clicked card and are removed below
        //    after `LEAVE_SECS`.
        for n in self.notifs.iter_mut() {
            if n.kind == NotifKind::Denied
                && n.leaving.is_none()
                && now.saturating_duration_since(n.created) >= Duration::from_secs(NOTIF_AUTO_CLOSE_SECS)
            {
                n.leaving = Some(now);
            }
        }
        // Ask cards never expire on their own: they stay until the user
        // decides or the prompt is resolved elsewhere (drained in step 2).

        // 4. Work area and visible stack. Cards are bottom-anchored: the first
        //    queue item sits in the bottom-right corner, additional cards are
        //    added upward until the work area (or 3 cards) is full. The rest
        //    waits in the queue.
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
                let m = ctx.input(|i| i.viewport().monitor_size).unwrap_or(egui::vec2(1280.0, 720.0));
                (0.0, 0.0, m.x, m.y)
            }
        };
        let available_h = (wb - wt - NOTIF_MARGIN * 2.0).max(120.0);
        let mut visible_count = 0usize;
        let mut total_h = 0.0f32;
        for n in &self.notifs {
            if visible_count >= NOTIF_MAX_VISIBLE {
                break;
            }
            let h = notif_card_height(n);
            let add = if visible_count == 0 { h } else { NOTIF_GAP + h };
            if visible_count > 0 && total_h + add > available_h {
                break;
            }
            total_h += add;
            visible_count += 1;
        }
        if visible_count == 0 {
            if let Some(n) = self.notifs.first() {
                total_h = notif_card_height(n);
                visible_count = 1;
            }
        }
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
        let t = (now.saturating_duration_since(enter_start).as_secs_f32() / ENTER_SECS).clamp(0.0, 1.0);
        let animating = t < 1.0;
        let final_x = (wr - NOTIF_W - NOTIF_MARGIN).max(wl + 4.0);
        let final_top = (wb - total_h - NOTIF_MARGIN).max(wt + 4.0);
        let hidden_x = wr + 16.0;
        let ease_out = 1.0 - (1.0 - t).powi(3);
        let x = hidden_x + (final_x - hidden_x) * ease_out;
        let has_leaving = self.notifs.iter().any(|n| n.leaving.is_some());

        // 6. Publish the stack to the deferred viewport only when it changed.
        let (elevated, connected) = (self.elevated, self.snap.connected);
        let published_changed = {
            let mut v = self.notif_view.lock().unwrap_or_else(|e| e.into_inner());
            let sh = &mut v.shared;
            let changed = sh.cards != visible_cards
                || sh.waiting != waiting
                || (sh.total_h - total_h).abs() > 0.01
                || sh.elevated != elevated
                || sh.connected != connected;
            if changed {
                sh.cards = visible_cards;
                sh.waiting = waiting;
                sh.total_h = total_h;
                sh.elevated = elevated;
                sh.connected = connected;
            }
            changed
        };

        // 7. Position / resize the native window when needed.
        let size_changed = self.notif_last_h.map(|h| (h - total_h).abs() > 0.5).unwrap_or(true);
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
            ctx.send_viewport_cmd_to(vp_id, ViewportCommand::InnerSize(egui::vec2(NOTIF_W, total_h)));
        }
        if pos_changed {
            ctx.send_viewport_cmd_to(vp_id, ViewportCommand::OuterPosition(egui::pos2(x, final_top)));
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
                drop(view);
                return;
            }
            // Hovering the window does not pause auto-close (the countdown
            // below always runs), but leave the root in charge of click and
            // checkbox feedback.
            let mut root_dirty = false;
            let NotifView { shared, icons, actions, toggles } = &mut *view;
            let total_h = shared.total_h;
            let waiting = shared.waiting;
            let elevated = shared.elevated;
            let connected = shared.connected;
            let cards = &mut shared.cards;
            let now_cb = Instant::now();
            let clip = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(NOTIF_W, total_h));
            egui::CentralPanel::default()
                .frame(Frame::NONE.fill(Color32::TRANSPARENT).inner_margin(Margin::same(0)))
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
                                (now_cb.saturating_duration_since(s).as_secs_f32() / LEAVE_SECS).clamp(0.0, 1.0)
                            });
                            if (pass == 0 && leaving_p.is_some()) || (pass == 1 && leaving_p.is_none()) {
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
                                        ui, card, 0, false, false, elevated, connected, icons, &mut dummy,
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
                                        elevated,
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
        //    Plain denials also need a repaint about once a second so their
        //    visible countdown ticks and the card closes on time.
        let countdown_running = self
            .notifs
            .iter()
            .take(visible_count)
            .any(|n| n.kind == NotifKind::Denied && n.leaving.is_none());
        if published_changed || animating || has_leaving || size_changed || pos_changed || countdown_running {
            ctx.request_repaint_of(vp_id);
        }
        if animating || has_leaving || countdown_running {
            ctx.request_repaint();
        }
    }

    fn show_add_chooser(&mut self, ctx: &egui::Context) {
        if !self.add_chooser {
            return;
        }
        let mut chosen: Option<Option<(String, &'static str)>> = None;
        let mut cancel = false;
        let modal = egui::Modal::new(egui::Id::unique("fg_add_chooser"))
            .frame(
                Frame::NONE
                    .fill(PANEL)
                    .stroke(Stroke::new(1.0, BORDER))
                    .corner_radius(CornerRadius::same(12))
                    .inner_margin(Margin::same(20)),
            )
            .show(ctx, |ui| {
                ui.set_width(520.0);
                ui.label(RichText::new("Что защитить?").size(19.0).strong().color(TEXT));
                ui.label(
                    RichText::new("Выберите тип объекта. После выбора откроется окно настройки правила доступа.")
                        .size(12.5)
                        .color(MUTED),
                );
                ui.add_space(14.0);

                ui.columns(3, |cols| {
                    if cols[0].add(accent_button("Файл...")).clicked() {
                        if let Some(p) = rfd::FileDialog::new().set_title("Выберите файл для защиты").pick_file() {
                            chosen = Some(Some((p.to_string_lossy().to_string(), "file")));
                        }
                    }
                    cols[0].label(RichText::new("Один конкретный файл").size(11.5).color(MUTED));
                    if cols[1].add(accent_button("Папка...")).clicked() {
                        if let Some(p) = rfd::FileDialog::new().set_title("Выберите папку для защиты").pick_folder() {
                            chosen = Some(Some((p.to_string_lossy().to_string(), "folder")));
                        }
                    }
                    cols[1].label(RichText::new("Папка (с вложенными файлами)").size(11.5).color(MUTED));
                    let disk_clicked = cols[2].add(accent_button("Указать вручную")).clicked();
                    cols[2].label(RichText::new("любой путь или корень диска").size(11.5).color(MUTED));
                    if disk_clicked {
                        chosen = Some(None);
                    }
                });
                ui.add_space(14.0);
                ui.label(RichText::new("Целый диск:").size(12.5).color(MUTED));
                ui.add_space(4.0);
                let drives = drives();
                ui.horizontal_wrapped(|ui| {
                    for d in &drives {
                        if ui.add(ghost_button(d)).clicked() {
                            chosen = Some(Some((d.clone(), "disk")));
                        }
                    }
                });
                ui.add_space(14.0);
                ui.separator();
                ui.horizontal(|ui| {
                    if ui.add(ghost_button("Отмена")).clicked() {
                        cancel = true;
                    }
                });
            });
        if modal.should_close() {
            cancel = true;
        }
        if let Some(initial) = chosen {
            self.add_chooser = false;
            self.open_editor_new(initial);
        } else if cancel {
            self.add_chooser = false;
        }
    }

    fn show_editor(&mut self, ctx: &egui::Context) {
        let Some(mut ed) = self.editor.take() else {
            return;
        };
        let can_save = self.elevated && self.snap.connected && ed.pending_op.is_none();
        let is_new = matches!(ed.kind, EditorKind::New);
        let mut save = false;
        let mut cancel = false;

        let modal = egui::Modal::new(egui::Id::unique("fg_rule_editor"))
            .frame(
                Frame::NONE
                    .fill(PANEL)
                    .stroke(Stroke::new(1.0, BORDER))
                    .corner_radius(CornerRadius::same(12))
                    .inner_margin(Margin::same(20)),
            )
            .show(ctx, |ui| {
                ui.set_width(700.0);
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(if is_new { "Новое правило защиты" } else { "Редактирование правила защиты" })
                            .size(19.0)
                            .strong()
                            .color(TEXT),
                    );
                    if !is_new {
                        if let EditorKind::Edit(id) = ed.kind {
                            badge(ui, &format!("ID {id}"), MUTED, Color32::from_rgb(38, 48, 66));
                        }
                    }
                });
                ui.add_space(10.0);

                ScrollArea::vertical()
                    .id_salt("fg_editor_scroll")
                    .max_height(520.0)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width() - 12.0);

                        // ---- name
                        ui.label(RichText::new("Название правила").size(12.5).color(MUTED));
                        ui.add(egui::TextEdit::singleline(&mut ed.rule.name).hint_text("например, «Секретные документы»").desired_width(f32::INFINITY));
                        ui.add_space(8.0);

                        // ---- mode
                        ui.label(RichText::new("Режим доступа").size(12.5).color(MUTED));
                        egui::ComboBox::from_id_salt("editor_mode")
                            .width(360.0)
                            .selected_text(mode_name(ed.rule.mode))
                            .show_ui(ui, |ui| {
                                for m in [FG_MODE_DENY_ALL, FG_MODE_ALLOW_LISTED, FG_MODE_DENY_LISTED, FG_MODE_ASK, FG_MODE_TRUSTED_ONLY] {
                                    ui.selectable_value(&mut ed.rule.mode, m, mode_name(m));
                                }
                            });
                        ui.label(RichText::new(mode_description(ed.rule.mode)).size(12.0).color(MUTED));
                        ui.add_space(8.0);

                        // ---- operations
                        ui.label(RichText::new("Операции, на которые действует правило").size(12.5).color(MUTED));
                        ui.add_space(2.0);
                        ui.horizontal_wrapped(|ui| {
                            for (bit, name) in ACCESS_ITEMS {
                                let mut on = ed.rule.access_mask & bit != 0;
                                if ui.checkbox(&mut on, name).changed() {
                                    if on {
                                        ed.rule.access_mask |= bit;
                                    } else {
                                        ed.rule.access_mask &= !bit;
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
                            ui.label(RichText::new(format!("маска: {} (0x{:X})", access_mask_names(ed.rule.access_mask), mask_for_editor(ed.rule.access_mask))).size(11.5).color(MUTED));
                        });
                        ui.add_space(8.0);

                        // ---- scope flags
                        ui.horizontal(|ui| {
                            ui.checkbox(&mut ed.rule.recursive, "Рекурсивно (папка и всё вложенное)");
                            ui.add_space(14.0);
                            ui.checkbox(&mut ed.rule.enabled, "Правило включено");
                        });
                        ui.add_space(8.0);
                        ui.separator();
                        ui.add_space(6.0);

                        // ---- paths
                        ui.label(RichText::new("Защищаемые объекты").size(13.5).strong().color(TEXT));
                        ui.add_space(4.0);
                        if ed.rule.paths.is_empty() {
                            ui.label(RichText::new("Пути пока не добавлены — добавьте хотя бы один файл, папку или диск.").size(12.0).color(AMBER));
                        }
                        let mut remove_path: Option<usize> = None;
                        for (i, p) in ed.rule.paths.iter().enumerate() {
                            let (kfg, kbg) = kind_color(&p.kind);
                            Frame::NONE
                                .fill(CARD)
                                .corner_radius(CornerRadius::same(6))
                                .inner_margin(Margin::symmetric(10, 6))
                                .show(ui, |ui| {
                                    ui.set_min_width(ui.available_width());
                                    ui.horizontal(|ui| {
                                        badge(ui, kind_name(&p.kind), kfg, kbg);
                                        let r = ui.add(egui::Label::new(RichText::new(&p.path).size(12.5).color(TEXT)).truncate());
                                        let _ = r.on_hover_text(&p.path);
                                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                            if ui.small_button("Удалить").clicked() {
                                                remove_path = Some(i);
                                            }
                                        });
                                    });
                                });
                            ui.add_space(3.0);
                        }
                        if let Some(i) = remove_path {
                            ed.rule.paths.remove(i);
                        }
                        ui.add_space(4.0);
                        ui.horizontal_wrapped(|ui| {
                            if ui.add(ghost_button("Выбрать файл...")).clicked() {
                                if let Some(p) = rfd::FileDialog::new().set_title("Выберите файл для защиты").pick_file() {
                                    editor_add_path(&mut ed, &p.to_string_lossy(), "file");
                                }
                            }
                            if ui.add(ghost_button("Выбрать папку...")).clicked() {
                                if let Some(p) = rfd::FileDialog::new().set_title("Выберите папку для защиты").pick_folder() {
                                    editor_add_path(&mut ed, &p.to_string_lossy(), "folder");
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
                                    .desired_width(360.0),
                            );
                            if ui.button("Добавить путь").clicked() {
                                let raw = ed.manual_path.clone();
                                let kind = ed.manual_kind.clone();
                                if editor_add_path(&mut ed, &raw, &kind) {
                                    ed.manual_path.clear();
                                }
                            }
                        });
                        ui.add_space(8.0);
                        ui.separator();
                        ui.add_space(6.0);

                        // ---- processes
                        if ed.rule.mode != FG_MODE_DENY_ALL {
                            let (list_title, hint) = match ed.rule.mode {
                                FG_MODE_ALLOW_LISTED => ("Разрешённые приложения", "Доступ разрешён только приложениям из списка; остальные блокируются."),
                                FG_MODE_DENY_LISTED => ("Запрещённые приложения", "Приложениям из списка доступ запрещён; остальные могут работать с объектом."),
                                FG_MODE_ASK => ("Приложения с постоянным разрешением", "Приложения из списка работают без запроса; для остальных показывается уведомление."),
                                _ => ("Доверенные приложения", "Доступ разрешён только доверенным приложениям из списка; остальные блокируются."),
                            };
                            ui.label(RichText::new(list_title).size(13.5).strong().color(TEXT));
                            ui.label(RichText::new(hint).size(11.5).color(MUTED));
                            ui.add_space(4.0);
                            let mut remove_proc: Option<usize> = None;
                            ui.horizontal_wrapped(|ui| {
                                if ed.rule.processes.is_empty() {
                                    ui.label(RichText::new("Список пуст").size(12.0).color(MUTED));
                                }
                                for (i, p) in ed.rule.processes.iter().enumerate() {
                                    Frame::NONE
                                        .fill(CARD)
                                        .corner_radius(CornerRadius::same(6))
                                        .inner_margin(Margin::symmetric(8, 3))
                                        .show(ui, |ui| {
                                            ui.horizontal(|ui| {
                                                ui.label(RichText::new(p).size(12.5).color(TEXT));
                                                if ui.small_button("×").clicked() {
                                                    remove_proc = Some(i);
                                                }
                                            });
                                        });
                                }
                            });
                            if let Some(i) = remove_proc {
                                ed.rule.processes.remove(i);
                            }
                            ui.add_space(4.0);
                            ui.horizontal(|ui| {
                                ui.add(
                                    egui::TextEdit::singleline(&mut ed.new_process)
                                        .hint_text("cmd.exe или C:\\Program Files\\App\\app.exe")
                                        .desired_width(360.0),
                                );
                                if ui.button("Добавить приложение").clicked() {
                                    let p = ed.new_process.trim().trim_matches('"').to_string();
                                    if p.is_empty() {
                                        ed.error = Some("Укажите имя или полный путь приложения".into());
                                    } else if ed.rule.processes.len() >= 16 {
                                        ed.error = Some("В списке приложения не может быть больше 16 записей".into());
                                    } else if ed.rule.processes.iter().any(|x| x.eq_ignore_ascii_case(&p)) {
                                        ed.error = Some("Такое приложение уже есть в списке".into());
                                    } else {
                                        ed.rule.processes.push(p);
                                        ed.new_process.clear();
                                        ed.error = None;
                                    }
                                }
                            });
                            ui.add_space(6.0);
                        } else {
                            ui.label(
                                RichText::new("Режим «Запретить всем»: доступ запрещён всем приложениям, список процессов не используется.")
                                    .size(12.0)
                                    .color(MUTED),
                            );
                        }
                    });

                if let Some(err) = ed.error.clone() {
                    ui.add_space(8.0);
                    Frame::NONE
                        .fill(RED_DARK)
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(Margin::symmetric(10, 6))
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.label(RichText::new(err).size(12.5).color(RED));
                        });
                }
                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    let save_btn = if is_new { accent_button("Создать правило") } else { accent_button("Сохранить изменения") };
                    if ui.add_enabled(can_save, save_btn).clicked() {
                        save = true;
                    }
                    if ui.add(ghost_button("Отмена")).clicked() {
                        cancel = true;
                    }
                    if !self.elevated {
                        ui.label(RichText::new("Требуются права администратора").size(12.0).color(AMBER));
                    } else if ed.pending_op.is_some() {
                        ui.label(RichText::new("Сохранение...").size(12.0).color(MUTED));
                    }
                });
            });
        if modal.should_close() {
            cancel = true;
        }

        if cancel {
            return; // editor remains None
        }
        if save {
            if ed.rule.access_mask == 0 {
                ed.error = Some("Выберите хотя бы одну операцию, на которую действует правило".into());
            } else if ed.rule.paths.is_empty() {
                ed.error = Some("Добавьте хотя бы один защищаемый путь".into());
            } else {
                let success = if is_new { "Правило защиты создано" } else { "Правило защиты сохранено" };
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
            }
        }
        self.editor = Some(ed);
    }

    fn show_delete_confirm(&mut self, ctx: &egui::Context) {
        let Some(rule) = self.delete_confirm.clone() else {
            return;
        };
        let mut confirm = false;
        let mut cancel = false;
        let modal = egui::Modal::new(egui::Id::unique("fg_delete_confirm"))
            .frame(
                Frame::NONE
                    .fill(PANEL)
                    .stroke(Stroke::new(1.0, RED))
                    .corner_radius(CornerRadius::same(12))
                    .inner_margin(Margin::same(20)),
            )
            .show(ctx, |ui| {
                ui.set_width(480.0);
                ui.label(RichText::new("Удалить правило защиты?").size(18.0).strong().color(TEXT));
                ui.add_space(6.0);
                ui.label(
                    RichText::new(format!(
                        "Правило #{} «{}» будет удалено. Объекты перестанут быть защищёнными, если на них не действуют другие правила.",
                        rule.id, rule.name
                    ))
                    .size(13.0)
                    .color(MUTED),
                );
                ui.label(
                    RichText::new(format!("Объекты: {}", rule.paths.iter().map(|p| p.path.clone()).collect::<Vec<_>>().join("; ")))
                        .size(12.0)
                        .color(MUTED),
                );
                ui.add_space(14.0);
                ui.horizontal(|ui| {
                    if ui.add(danger_button("Удалить правило")).clicked() {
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
        if confirm {
            let op = self.begin_op("Правило защиты удалено");
            self.send(Command::DeleteRule { op, id: rule.id });
            self.delete_confirm = None;
        } else if cancel {
            self.delete_confirm = None;
        }
    }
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
            if ed.rule.paths.iter().any(|p| p.path.eq_ignore_ascii_case(&norm)) {
                ed.error = Some("Такой путь уже добавлен в правило".into());
                return false;
            }
            if ed.rule.paths.len() >= 16 {
                ed.error = Some("В одном правиле допустимо не более 16 путей".into());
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

// ---------------------------------------------------------------------------
// Fonts and style
// ---------------------------------------------------------------------------

fn setup_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let mut inserted = false;
    for (name, candidates) in [
        ("segoeui", ["C:\\Windows\\Fonts\\segoeui.ttf", "C:\\Windows\\Fonts\\arial.ttf"]),
        ("segoeuib", ["C:\\Windows\\Fonts\\segoeuib.ttf", "C:\\Windows\\Fonts\\arialbd.ttf"]),
        ("consola", ["C:\\Windows\\Fonts\\consola.ttf", "C:\\Windows\\Fonts\\cour.ttf"]),
        ("seguisym", ["C:\\Windows\\Fonts\\seguisym.ttf", "C:\\Windows\\Fonts\\seguisym.ttf"]),
    ] {
        for path in candidates {
            if let Ok(bytes) = std::fs::read(path) {
                fonts.font_data.insert(name.to_string(), std::sync::Arc::new(FontData::from_owned(bytes)));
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
    ctx.set_fonts(fonts);
}

fn setup_style(ctx: &egui::Context) {
    ctx.all_styles_mut(|style| {
        style.spacing.item_spacing = egui::vec2(8.0, 6.0);
        style.spacing.button_padding = egui::vec2(11.0, 6.0);
        style.spacing.window_margin = Margin::same(0);
        style.spacing.scroll.bar_width = 10.0;
        style.spacing.scroll.floating = false;
        style.visuals = egui::Visuals::dark();
        let v = &mut style.visuals;
        v.panel_fill = BG;
        v.window_fill = PANEL;
        v.window_stroke = Stroke::new(1.0, BORDER);
        v.window_corner_radius = CornerRadius::same(12);
        v.extreme_bg_color = Color32::from_rgb(11, 15, 23);
        v.faint_bg_color = Color32::from_rgb(21, 29, 43);
        v.override_text_color = Some(TEXT);
        v.selection.bg_fill = Color32::from_rgb(37, 78, 145);
        v.selection.stroke = Stroke::new(1.0, Color32::from_rgb(147, 197, 253));
        v.hyperlink_color = CYAN;
        v.widgets.noninteractive.bg_fill = CARD;
        v.widgets.noninteractive.weak_bg_fill = CARD;
        v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDER);
        v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, TEXT);
        v.widgets.noninteractive.corner_radius = CornerRadius::same(8);
        v.widgets.inactive.bg_fill = Color32::from_rgb(35, 46, 66);
        v.widgets.inactive.weak_bg_fill = Color32::from_rgb(35, 46, 66);
        v.widgets.inactive.bg_stroke = Stroke::new(1.0, Color32::from_rgb(55, 72, 100));
        v.widgets.inactive.fg_stroke = Stroke::new(1.0, TEXT);
        v.widgets.inactive.corner_radius = CornerRadius::same(7);
        v.widgets.hovered.bg_fill = Color32::from_rgb(46, 62, 89);
        v.widgets.hovered.weak_bg_fill = Color32::from_rgb(46, 62, 89);
        v.widgets.hovered.bg_stroke = Stroke::new(1.0, Color32::from_rgb(96, 130, 180));
        v.widgets.hovered.fg_stroke = Stroke::new(1.0, Color32::WHITE);
        v.widgets.hovered.corner_radius = CornerRadius::same(7);
        v.widgets.active.bg_fill = Color32::from_rgb(59, 130, 246);
        v.widgets.active.weak_bg_fill = Color32::from_rgb(59, 130, 246);
        v.widgets.active.bg_stroke = Stroke::new(1.0, Color32::from_rgb(147, 197, 253));
        v.widgets.active.fg_stroke = Stroke::new(1.0, Color32::WHITE);
        v.widgets.active.corner_radius = CornerRadius::same(7);
        v.widgets.open.bg_fill = Color32::from_rgb(46, 62, 89);
        v.widgets.open.weak_bg_fill = Color32::from_rgb(46, 62, 89);
        v.widgets.open.corner_radius = CornerRadius::same(7);

        style.text_styles.insert(TextStyle::Heading, FontId::new(22.0, FontFamily::Proportional));
        style.text_styles.insert(TextStyle::Body, FontId::new(13.5, FontFamily::Proportional));
        style.text_styles.insert(TextStyle::Button, FontId::new(13.0, FontFamily::Proportional));
        style.text_styles.insert(TextStyle::Small, FontId::new(11.0, FontFamily::Proportional));
        style.text_styles.insert(TextStyle::Monospace, FontId::new(12.0, FontFamily::Monospace));
    });
}

// ---------------------------------------------------------------------------
// eframe entry point
// ---------------------------------------------------------------------------

impl eframe::App for FileGuardApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        while let Ok(s) = self.rx.try_recv() {
            self.apply_snapshot(s);
        }

        // Tray requests (restore, journal, exit) and the live tooltip/menu
        // content built from the latest snapshot.
        let ctx = ui.ctx().clone();
        self.handle_tray(&ctx);

        // With the tray icon present, closing the main window hides it to the
        // notification area instead of quitting; "Выход" lives in the tray menu.
        if ctx.input(|i| i.viewport().close_requested())
            && self.tray.is_some()
            && !self.tray_exit
        {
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

        self.top_bar(ui);
        self.side_bar(ui);
        self.central(ui);
        let ctx = ui.ctx().clone();
        self.show_notification_window(&ctx);
        self.show_add_chooser(&ctx);
        self.show_editor(&ctx);
        self.show_delete_confirm(&ctx);

        // Background worker sends new snapshots; repaint periodically even
        // without user input so the data stays fresh.
        ctx.request_repaint_after(Duration::from_millis(350));
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        // Removes the notification-area icon (NIM_DELETE) before the process ends.
        self.tray = None;
    }
}

/// Application icon for the title bar / taskbar (64x64 RGBA generated from
/// the emblem PNG by tools\make_icon.py).
fn app_icon() -> std::sync::Arc<egui::IconData> {
    std::sync::Arc::new(egui::IconData {
        rgba: include_bytes!("../assets/icon_64.rgba").to_vec(),
        width: 64,
        height: 64,
    })
}

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("FileGuard — защита файлов")
            .with_app_id("FileGuard")
            .with_icon(app_icon())
            .with_inner_size([1180.0, 600.0])
            .with_min_inner_size([960.0, 540.0]),
        ..Default::default()
    };
    eframe::run_native(
        "FileGuard",
        options,
        Box::new(|cc| Ok(Box::new(FileGuardApp::new(cc)))),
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
        let (status, _, events) = tray_content(&s);
        assert_eq!(status, "FileGuard — служба недоступна");
        assert!(events.is_empty());

        s.connected = true;
        s.overview.protection_enabled = false;
        s.overview.pending = vec![EventRecord::default()];
        let (status, tip, _) = tray_content(&s);
        assert_eq!(status, "FileGuard — защита отключена · запросов: 1");
        assert!(tip.starts_with("FileGuard — защита отключена"));
        s.overview.pending.clear();
        let (status, _, _) = tray_content(&s);
        assert_eq!(status, "FileGuard — защита отключена");

        s.overview.protection_enabled = true;
        s.overview.pending = vec![EventRecord::default(), EventRecord::default()];
        let (status, _, _) = tray_content(&s);
        assert_eq!(status, "FileGuard — файлы защищены · запросов: 2");

        s.overview.pending.clear();
        let (status, _, _) = tray_content(&s);
        assert_eq!(status, "FileGuard — файлы защищены");
    }

    #[test]
    fn tray_events_describe_decisions_and_queries() {
        let mut s = Snapshot::default();
        s.connected = true;
        s.overview.protection_enabled = true;
        let deny = ev("C:\\Program Files\\nodejs\\node.exe", "C:\\Users\\user\\Cookies", FG_DECISION_DENY);
        let allow = ev("python.exe", "C:\\FGTest\\Secret.txt", FG_DECISION_ALLOW);
        let mut ask = ev("powershell.exe", "C:\\FGTest\\dump.log", FG_DECISION_DENY);
        ask.flags = FG_EVENT_FLAG_NEEDS_CONFIRMATION;
        let mut answered = ask.clone();
        answered.acknowledged = 1;
        s.overview.recent = vec![deny, allow, ask, answered];

        let (_, tooltip, events) = tray_content(&s);
        assert_eq!(events.len(), 4);
        assert!(events[0].contains("Доступ запрещён: node.exe → Cookies"));
        assert!(events[1].contains("Доступ разрешён: python.exe → Secret.txt"));
        assert!(events[2].contains("Запрос доступа: powershell.exe → dump.log"));
        assert!(events[3].contains("Доступ запрещён: powershell.exe → dump.log"));
        assert!(tooltip.starts_with("FileGuard — файлы защищены\n"));
        assert!(tooltip.contains("Доступ запрещён: node.exe → Cookies"));
        assert!(tooltip.encode_utf16().count() <= 127);
        // Status plus as many journal lines (possibly the last one truncated)
        // as fit into the 127-unit shell tooltip limit.
        assert!(tooltip.lines().count() >= 2 && tooltip.lines().count() <= 5);
    }

    #[test]
    fn tray_menu_lists_at_most_eight_recent_events() {
        let mut s = Snapshot::default();
        s.connected = true;
        s.overview.protection_enabled = true;
        s.overview.recent = (0..12)
            .map(|i| ev("cmd.exe", &format!("C:\\FGTest\\file{i}.txt"), FG_DECISION_DENY))
            .collect();
        let (_, _, events) = tray_content(&s);
        assert_eq!(events.len(), 8);
        assert!(events[7].contains("file7.txt"));
        assert!(!events.iter().any(|e| e.contains("file8.txt")));
    }
}