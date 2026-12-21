//! Structured Windows Event Log output for FileGuard.
//!
//! Events are written with `ReportEventW` to a dedicated classic event log
//! named `FileGuard` (source `FileGuardService`) registered on demand under
//! `HKLM\SYSTEM\CurrentControlSet\Services\EventLog\FileGuard`. A dedicated
//! log is used because Windows offers no API to delete individual records
//! from a shared channel such as `Application`: clearing `Application` would
//! destroy events of other applications. The dedicated log can be pruned
//! without touching any other provider.
//!
//! The source uses `EventCreate.exe` as its message file: IDs 1..=1001 render
//! the single insertion string as the event text, so no manifest or resource
//! DLL is needed and Event Viewer / `Get-WinEvent` show real messages.
//!
//! Every message starts with an RFC 3339 timestamp embedded in the text. It
//! is used for retention pruning because re-injected retained events get a
//! new native `TimeCreated` value after the dedicated log is cleared.
//!
//! If registration or writing fails, events are appended to `service.log`
//! instead; logging never panics or blocks the caller beyond normal locking.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, OnceLock};

use chrono::{DateTime, Local, TimeZone};
use fileguard_core::*;
use fileguard_protocol::*;

use windows_sys::Win32::Foundation::{
    ERROR_EVT_CHANNEL_NOT_FOUND, ERROR_EVT_INVALID_CHANNEL_PATH, ERROR_FILE_NOT_FOUND,
    ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, HANDLE,
};
use windows_sys::Win32::System::EventLog::{
    DeregisterEventSource, EvtClearLog, EvtClose, EvtNext, EvtQuery, EvtRender,
    RegisterEventSourceW, ReportEventW, EVT_HANDLE, EVENTLOG_ERROR_TYPE,
    EVENTLOG_INFORMATION_TYPE, EVENTLOG_WARNING_TYPE, EvtQueryChannelPath, EvtRenderEventXml,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegQueryValueExW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE,
    KEY_QUERY_VALUE, KEY_WOW64_64KEY, KEY_WRITE, REG_CREATED_NEW_KEY, REG_DWORD, REG_EXPAND_SZ,
    REG_MULTI_SZ, REG_OPTION_NON_VOLATILE,
};
use windows_sys::Win32::System::Threading::INFINITE;

/// Name of the dedicated classic event log (shown in Event Viewer and used
/// with `Get-WinEvent -LogName FileGuard`).
pub const EVENT_LOG_NAME: &str = "FileGuard";
/// Event source registered in that log.
pub const EVENT_LOG_SOURCE: &str = "FileGuardService";
/// Message resource: renders `%1` (the insertion string) for IDs 1..=1001.
const MESSAGE_FILE: &str = r"%SystemRoot%\System32\EventCreate.exe";
const EVENTLOG_ROOT: &str = r"SYSTEM\CurrentControlSet\Services\EventLog";
const EVENT_LOG_MAX_BYTES: u32 = 20 * 1024 * 1024;
/// Maximum length of the text stored in one event (in Unicode characters).
const MAX_MESSAGE_CHARS: usize = 8000;

// ---- Event IDs (all within the 1..=1001 range of EventCreate.exe) ---------

pub const EVT_SERVICE_STARTED: u32 = 100;
pub const EVT_SERVICE_STOPPED: u32 = 101;
pub const EVT_RULE_CREATED: u32 = 110;
pub const EVT_RULE_UPDATED: u32 = 111;
pub const EVT_RULE_DELETED: u32 = 112;
pub const EVT_RULE_ENABLED: u32 = 113;
pub const EVT_RULE_DISABLED: u32 = 114;
pub const EVT_PROCESS_ALLOWED: u32 = 120;
pub const EVT_PROCESS_BLACKLISTED: u32 = 121;
pub const EVT_PATHS_ALLOWED: u32 = 122;
pub const EVT_CONFIRMATION_ACKNOWLEDGED: u32 = 123;
pub const EVT_PROTECTION_ENABLED: u32 = 130;
pub const EVT_PROTECTION_DISABLED: u32 = 131;
pub const EVT_SETTINGS_CHANGED: u32 = 140;
pub const EVT_ACCESS_BLOCKED: u32 = 200;
pub const EVT_ACCESS_ALLOWED: u32 = 201;
pub const EVT_ACCESS_ASK: u32 = 202;
pub const EVT_ACCESS_SUMMARY: u32 = 203;

/// Flood-control window for access decisions from `poll_events`.
pub const ACCESS_WINDOW_MS: i64 = 60_000;
/// Maximum number of access events written per window.
pub const MAX_ACCESS_EVENTS_PER_WINDOW: u32 = 60;
/// Identical access decisions are coalesced for this long.
pub const DEDUPE_WINDOW_MS: i64 = 5_000;
/// Distinct object paths quoted in one coalesced access event.
const MAX_SAMPLE_PATHS: usize = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Information,
    Warning,
    Error,
}

impl Level {
    fn report_type(self) -> u16 {
        match self {
            Level::Information => EVENTLOG_INFORMATION_TYPE,
            Level::Warning => EVENTLOG_WARNING_TYPE,
            Level::Error => EVENTLOG_ERROR_TYPE,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventLogRecord {
    pub timestamp_ms: i64,
    pub event_id: u32,
    pub level: Level,
    /// Message body without the `[timestamp]` prefix.
    pub text: String,
}

impl EventLogRecord {
    pub fn formatted(&self) -> String {
        format_message(self.timestamp_ms, &self.text)
    }
}

fn rec(timestamp_ms: i64, event_id: u32, level: Level, text: String) -> EventLogRecord {
    EventLogRecord { timestamp_ms, event_id, level, text }
}

// ---- Pure message formatting / classification ------------------------------

fn clip_message(text: &str) -> String {
    let mut cleaned = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '\r' | '\n' => cleaned.push(' '),
            _ => cleaned.push(ch),
        }
    }
    if cleaned.chars().count() > MAX_MESSAGE_CHARS {
        let mut out: String = cleaned.chars().take(MAX_MESSAGE_CHARS - 1).collect();
        out.push('…');
        out
    } else {
        cleaned
    }
}

fn format_timestamp(timestamp_ms: i64) -> String {
    match Local.timestamp_millis_opt(timestamp_ms).single() {
        Some(dt) => dt.format("%Y-%m-%dT%H:%M:%S%.3f%:z").to_string(),
        None => "1970-01-01T00:00:00.000+00:00".to_string(),
    }
}

/// Builds the insertion string stored in the event: `[RFC3339] text`.
pub fn format_message(timestamp_ms: i64, text: &str) -> String {
    format!("[{}] {}", format_timestamp(timestamp_ms), clip_message(text))
}

/// Returns the Unix milliseconds encoded in the leading `[timestamp]` prefix.
pub fn parse_embedded_timestamp(message: &str) -> Option<i64> {
    let rest = message.strip_prefix('[')?;
    let end = rest.find(']')?;
    let stamp = rest[..end].trim();
    DateTime::parse_from_rfc3339(stamp).ok().map(|dt| dt.timestamp_millis())
}

fn display_user(user: &str) -> String {
    let u = user.trim();
    if u.is_empty() {
        "(не указан)".to_string()
    } else {
        u.to_string()
    }
}

fn rule_ref(id: u32, name: &str) -> String {
    let n = name.trim();
    if n.is_empty() {
        format!("#{id}")
    } else {
        format!("#{id} «{n}»")
    }
}

fn text_label(value: &str) -> String {
    let t = value.trim();
    if t.is_empty() {
        "(не указан)".to_string()
    } else {
        t.to_string()
    }
}

fn access_kind_from_event(ev: &EventRecord) -> AccessKind {
    if ev.flags & FG_EVENT_FLAG_NEEDS_CONFIRMATION != 0 || ev.reason == FG_REASON_ASK {
        AccessKind::Ask
    } else if ev.decision == FG_DECISION_DENY {
        AccessKind::Blocked
    } else {
        AccessKind::Allowed
    }
}

fn acting_user(ev: &EventRecord) -> String {
    if !ev.user_name.trim().is_empty() {
        ev.user_name.trim().to_string()
    } else if !ev.user_sid.trim().is_empty() {
        ev.user_sid.trim().to_string()
    } else {
        "(не определён)".to_string()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AccessKind {
    Ask,
    Blocked,
    Allowed,
}

impl AccessKind {
    fn event_id(self) -> u32 {
        match self {
            AccessKind::Ask => EVT_ACCESS_ASK,
            AccessKind::Blocked => EVT_ACCESS_BLOCKED,
            AccessKind::Allowed => EVT_ACCESS_ALLOWED,
        }
    }

    fn level(self) -> Level {
        match self {
            AccessKind::Ask | AccessKind::Blocked => Level::Warning,
            AccessKind::Allowed => Level::Information,
        }
    }

    fn priority(self) -> u8 {
        match self {
            AccessKind::Ask => 0,
            AccessKind::Blocked => 1,
            AccessKind::Allowed => 2,
        }
    }

    fn is_blocked(self) -> bool {
        !matches!(self, AccessKind::Allowed)
    }
}

// ---- Mapped builders for administrative / lifecycle events ----------------

pub fn service_started(timestamp_ms: i64, version: &str, pid: u32, db_path: &str) -> EventLogRecord {
    rec(
        timestamp_ms,
        EVT_SERVICE_STARTED,
        Level::Information,
        format!("Служба FileGuard запущена: версия {version}, PID {pid}, БД: {db_path}"),
    )
}

pub fn service_stopped(timestamp_ms: i64) -> EventLogRecord {
    rec(
        timestamp_ms,
        EVT_SERVICE_STOPPED,
        Level::Information,
        "Служба FileGuard остановлена".to_string(),
    )
}

pub fn rule_created(timestamp_ms: i64, rule: &Rule, user: &str) -> EventLogRecord {
    rec(
        timestamp_ms,
        EVT_RULE_CREATED,
        Level::Information,
        format!(
            "Создано правило защиты {}: {}; пользователь: {}",
            rule_ref(rule.id, &rule.name),
            crate::state::rule_summary(rule),
            display_user(user)
        ),
    )
}

pub fn rule_updated(timestamp_ms: i64, rule: &Rule, user: &str) -> EventLogRecord {
    rec(
        timestamp_ms,
        EVT_RULE_UPDATED,
        Level::Information,
        format!(
            "Изменено правило защиты {}: {}; пользователь: {}",
            rule_ref(rule.id, &rule.name),
            crate::state::rule_summary(rule),
            display_user(user)
        ),
    )
}

pub fn rule_deleted(timestamp_ms: i64, rule: &Rule, user: &str) -> EventLogRecord {
    rec(
        timestamp_ms,
        EVT_RULE_DELETED,
        Level::Information,
        format!(
            "Удалено правило защиты {}: {}; пользователь: {}",
            rule_ref(rule.id, &rule.name),
            crate::state::rule_summary(rule),
            display_user(user)
        ),
    )
}

pub fn rule_enabled_changed(timestamp_ms: i64, rule: &Rule, enabled: bool, user: &str) -> EventLogRecord {
    let (event_id, action) = if enabled {
        (EVT_RULE_ENABLED, "включено")
    } else {
        (EVT_RULE_DISABLED, "отключено")
    };
    rec(
        timestamp_ms,
        event_id,
        Level::Information,
        format!(
            "Правило защиты {} {action} (режим «{}»); пользователь: {}",
            rule_ref(rule.id, &rule.name),
            mode_name(rule.mode),
            display_user(user)
        ),
    )
}

pub fn process_allowed(
    timestamp_ms: i64,
    rule_id: u32,
    rule_name: &str,
    process: &str,
    user: &str,
) -> EventLogRecord {
    rec(
        timestamp_ms,
        EVT_PROCESS_ALLOWED,
        Level::Information,
        format!(
            "Процесс «{}» добавлен в список разрешённых правила {}; пользователь: {}",
            text_label(process),
            rule_ref(rule_id, rule_name),
            display_user(user)
        ),
    )
}

pub fn process_blacklisted(
    timestamp_ms: i64,
    rule_id: u32,
    rule_name: &str,
    process: &str,
    user: &str,
) -> EventLogRecord {
    rec(
        timestamp_ms,
        EVT_PROCESS_BLACKLISTED,
        Level::Information,
        format!(
            "Процесс «{}» добавлен в чёрный список правила {}; пользователь: {}",
            text_label(process),
            rule_ref(rule_id, rule_name),
            display_user(user)
        ),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn paths_allowed(
    timestamp_ms: i64,
    rule_id: u32,
    rule_name: &str,
    process: &str,
    paths: &[String],
    added: u32,
    acknowledged: u32,
    user: &str,
    elevated: bool,
) -> EventLogRecord {
    let paths_text = if paths.is_empty() {
        "(не указаны)".to_string()
    } else {
        paths
            .iter()
            .map(|p| format!("«{}»", text_label(p)))
            .collect::<Vec<_>>()
            .join("; ")
    };
    rec(
        timestamp_ms,
        EVT_PATHS_ALLOWED,
        Level::Information,
        format!(
            "Разрешён доступ к объектам правила {} для процесса «{}»: {}; новых исключений: {added}, подтверждений обработано: {acknowledged}; пользователь: {}; административное разрешение: {}",
            rule_ref(rule_id, rule_name),
            text_label(process),
            paths_text,
            display_user(user),
            if elevated { "да" } else { "нет" }
        ),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn confirmation_acknowledged(
    timestamp_ms: i64,
    requested_event_id: i64,
    rule_id: u32,
    rule_name: &str,
    process: &str,
    path: &str,
    user: &str,
) -> EventLogRecord {
    rec(
        timestamp_ms,
        EVT_CONFIRMATION_ACKNOWLEDGED,
        Level::Warning,
        format!(
            "Отказ в доступе подтверждён (запрос #{}): правило {}, процесс «{}», объект «{}»; пользователь: {}",
            requested_event_id,
            rule_ref(rule_id, rule_name),
            text_label(process),
            text_label(path),
            display_user(user)
        ),
    )
}

pub fn protection_changed(timestamp_ms: i64, enabled: bool, user: &str) -> EventLogRecord {
    let (event_id, level, action) = if enabled {
        (EVT_PROTECTION_ENABLED, Level::Information, "Защита FileGuard включена")
    } else {
        (EVT_PROTECTION_DISABLED, Level::Warning, "Защита FileGuard отключена")
    };
    rec(
        timestamp_ms,
        event_id,
        level,
        format!("{action}; пользователь: {}", display_user(user)),
    )
}

pub fn settings_changed(timestamp_ms: i64, old: &Settings, new: &Settings, user: &str) -> EventLogRecord {
    let on_off = |v: bool| if v { "включена" } else { "отключена" };
    rec(
        timestamp_ms,
        EVT_SETTINGS_CHANGED,
        Level::Information,
        format!(
            "Изменены настройки службы: срок хранения журнала {} → {} дн., защита {} → {}; пользователь: {}",
            old.retention_days,
            new.retention_days,
            on_off(old.protection_enabled),
            on_off(new.protection_enabled),
            display_user(user)
        ),
    )
}

// ---- Access decisions: grouping, dedupe and rate limiting ------------------

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct AccessGateKey {
    event_id: u32,
    rule_id: u32,
    decision: u32,
    reason: u32,
    operation: u32,
    process: String,
    user: String,
}

struct AccessGroup {
    kind: AccessKind,
    key: AccessGateKey,
    pid: u32,
    ts_ms: i64,
    count: u32,
    paths: Vec<String>,
    more_paths: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AccessSummary {
    blocked: u64,
    allowed: u64,
}

/// Rate limiter / deduplicator for access decisions emitted to the event log.
pub struct AccessFloodGate {
    window_start_ms: Option<i64>,
    emitted_in_window: u32,
    suppressed_blocked: u64,
    suppressed_allowed: u64,
    last_seen: HashMap<AccessGateKey, i64>,
}

impl Default for AccessFloodGate {
    fn default() -> Self {
        Self::new()
    }
}

impl AccessFloodGate {
    pub fn new() -> Self {
        Self {
            window_start_ms: None,
            emitted_in_window: 0,
            suppressed_blocked: 0,
            suppressed_allowed: 0,
            last_seen: HashMap::new(),
        }
    }

    /// Starts a new quota window when due and returns counts suppressed in
    /// the previous window (if any), so a summary event can be emitted.
    fn begin_batch(&mut self, now_ms: i64) -> Option<AccessSummary> {
        let Some(start) = self.window_start_ms else {
            self.window_start_ms = Some(now_ms);
            return None;
        };
        if now_ms.saturating_sub(start) < ACCESS_WINDOW_MS {
            return None;
        }
        self.window_start_ms = Some(now_ms);
        self.emitted_in_window = 0;
        self.last_seen
            .retain(|_, t| now_ms.saturating_sub(*t) < DEDUPE_WINDOW_MS);
        if self.suppressed_blocked == 0 && self.suppressed_allowed == 0 {
            return None;
        }
        let summary = AccessSummary {
            blocked: self.suppressed_blocked,
            allowed: self.suppressed_allowed,
        };
        self.suppressed_blocked = 0;
        self.suppressed_allowed = 0;
        Some(summary)
    }

    fn count_suppressed(&mut self, blocked: bool, count: u64) {
        if blocked {
            self.suppressed_blocked = self.suppressed_blocked.saturating_add(count);
        } else {
            self.suppressed_allowed = self.suppressed_allowed.saturating_add(count);
        }
    }

    fn admit(&mut self, now_ms: i64, key: &AccessGateKey, count: u32, blocked: bool) -> bool {
        let count = count.max(1) as u64;
        if let Some(last) = self.last_seen.get(key) {
            if now_ms.saturating_sub(*last) < DEDUPE_WINDOW_MS {
                self.count_suppressed(blocked, count);
                return false;
            }
        }
        if self.emitted_in_window >= MAX_ACCESS_EVENTS_PER_WINDOW {
            self.count_suppressed(blocked, count);
            return false;
        }
        self.last_seen.insert(key.clone(), now_ms);
        self.emitted_in_window += 1;
        true
    }
}

fn add_group_path(group: &mut AccessGroup, raw_path: &str) {
    let path = text_label(raw_path);
    if group.paths.iter().any(|p| p.eq_ignore_ascii_case(&path)) {
        return;
    }
    if group.paths.len() < MAX_SAMPLE_PATHS {
        group.paths.push(path);
    } else {
        group.more_paths = true;
    }
}

fn format_objects(paths: &[String], more_paths: bool) -> String {
    if paths.is_empty() {
        return "объект «(не указан)»".to_string();
    }
    if paths.len() == 1 && !more_paths {
        return format!("объект «{}»", paths[0]);
    }
    let list = paths
        .iter()
        .map(|p| format!("«{p}»"))
        .collect::<Vec<_>>()
        .join("; ");
    if more_paths {
        format!("объекты: {list}; …")
    } else {
        format!("объекты: {list}")
    }
}

fn build_access_record(group: &AccessGroup, rule_name: &str) -> EventLogRecord {
    let head = match group.kind {
        AccessKind::Ask => "Требуется подтверждение доступа",
        AccessKind::Blocked => "Доступ запрещён",
        AccessKind::Allowed => "Доступ разрешён правилом",
    };
    let mut text = format!(
        "{head}: пользователь {}; процесс «{}» (PID {}); {}; операция «{}»; правило {}; причина «{}»; решение «{}»",
        group.key.user,
        group.key.process,
        group.pid,
        format_objects(&group.paths, group.more_paths),
        operation_name(group.key.operation),
        rule_ref(group.key.rule_id, rule_name),
        reason_name(group.key.reason),
        decision_name(group.key.decision),
    );
    if group.count > 1 {
        text.push_str(&format!("; событий: {}", group.count));
    }
    rec(group.ts_ms, group.kind.event_id(), group.kind.level(), text)
}

fn access_flood_summary(timestamp_ms: i64, summary: AccessSummary) -> EventLogRecord {
    let level = if summary.blocked > 0 { Level::Warning } else { Level::Information };
    rec(
        timestamp_ms,
        EVT_ACCESS_SUMMARY,
        level,
        format!(
            "Ограничение частоты событий доступа: за предыдущий интервал ({} с) подавлено запретов/запросов: {}, разрешений: {}",
            ACCESS_WINDOW_MS / 1000,
            summary.blocked,
            summary.allowed
        ),
    )
}

/// Converts access decisions collected from the driver into event log
/// records. Decisions without a rule (`rule_id == 0`) are not logged.
///
/// Within a batch identical decisions (kind, rule, reason, operation,
/// process, user) are coalesced with an event count and up to three object
/// paths. Across polls they are deduplicated for [`DEDUPE_WINDOW_MS`] and
/// capped at [`MAX_ACCESS_EVENTS_PER_WINDOW`] per [`ACCESS_WINDOW_MS`].
/// Suppressed counts are reported by an event 203 summary when the next
/// window starts. Asks and denials take priority over allowed decisions.
pub fn collect_access_records(
    now_ms: i64,
    events: &[EventRecord],
    rule_names: &HashMap<u32, String>,
    gate: &mut AccessFloodGate,
) -> Vec<EventLogRecord> {
    let mut out = Vec::new();
    if let Some(summary) = gate.begin_batch(now_ms) {
        out.push(access_flood_summary(now_ms, summary));
    }
    let mut groups: Vec<AccessGroup> = Vec::new();
    let mut index: HashMap<AccessGateKey, usize> = HashMap::new();
    for ev in events {
        if ev.rule_id == 0 {
            continue;
        }
        let kind = access_kind_from_event(ev);
        let key = AccessGateKey {
            event_id: kind.event_id(),
            rule_id: ev.rule_id,
            decision: ev.decision,
            reason: ev.reason,
            operation: ev.operation,
            process: text_label(&ev.process),
            user: acting_user(ev),
        };
        if let Some(&i) = index.get(&key) {
            let group = &mut groups[i];
            group.count = group.count.saturating_add(1);
            add_group_path(group, &ev.path);
        } else {
            let mut group = AccessGroup {
                kind,
                key: key.clone(),
                pid: ev.pid,
                // Poll time keeps embedded timestamps monotonic with the
                // order events are appended to the log.
                ts_ms: now_ms,
                count: 1,
                paths: Vec::new(),
                more_paths: false,
            };
            add_group_path(&mut group, &ev.path);
            let i = groups.len();
            groups.push(group);
            index.insert(key, i);
        }
    }
    let mut order: Vec<usize> = (0..groups.len()).collect();
    order.sort_by_key(|&i| (groups[i].kind.priority(), i));
    for i in order {
        let group = &groups[i];
        if gate.admit(now_ms, &group.key, group.count, group.kind.is_blocked()) {
            let rule_name = rule_names.get(&group.key.rule_id).map(String::as_str).unwrap_or("");
            out.push(build_access_record(group, rule_name));
        }
    }
    out
}

// ---- Event XML parsing (used for retention pruning) ------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
struct ParsedEvent {
    timestamp_ms: Option<i64>,
    event_id: u32,
    level: Level,
    /// Insertion string as stored in `<EventData><Data>…</Data></EventData>`.
    message: String,
}

fn unescape_xml(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(pos) = rest.find('&') {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + 1..];
        let Some(semi) = after.find(';') else {
            out.push_str(&rest[pos..]);
            return out;
        };
        let entity = &after[..semi];
        let decoded = match entity {
            "lt" => Some('<'),
            "gt" => Some('>'),
            "amp" => Some('&'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                u32::from_str_radix(&entity[2..], 16).ok().and_then(char::from_u32)
            }
            _ if entity.starts_with('#') => entity[1..].parse::<u32>().ok().and_then(char::from_u32),
            _ => None,
        };
        if let Some(ch) = decoded {
            out.push(ch);
        } else {
            out.push('&');
            out.push_str(entity);
            out.push(';');
        }
        rest = &after[semi + 1..];
    }
    out.push_str(rest);
    out
}

fn tag_content<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}");
    let start = xml.find(&open)?;
    let after = &xml[start + open.len()..];
    let gt = after.find('>')?;
    let body = &after[gt + 1..];
    let close = format!("</{tag}>");
    let end = body.find(&close)?;
    Some(&body[..end])
}

fn tag_attr(xml: &str, tag: &str, attr: &str) -> Option<String> {
    let open = format!("<{tag}");
    let start = xml.find(&open)?;
    let after = &xml[start + open.len()..];
    let end = after.find('>')?;
    let tag_body = &after[..end];
    let needle = format!("{attr}=");
    let pos = tag_body.find(&needle)?;
    let value = tag_body[pos + needle.len()..].trim_start();
    let quote = value.chars().next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let rest = &value[1..];
    let close = rest.find(quote)?;
    Some(rest[..close].to_string())
}

fn first_event_data(xml: &str) -> Option<String> {
    let start = xml.find("<EventData")?;
    let mut section = &xml[start..];
    while let Some(pos) = section.find("<Data") {
        let after = &section[pos + 5..];
        let Some(first) = after.chars().next() else {
            break;
        };
        if first != '>' && first != '/' && !first.is_whitespace() {
            section = after;
            continue;
        }
        let gt = after.find('>')?;
        if after[..gt].trim_end().ends_with('/') {
            section = &after[gt + 1..];
            continue;
        }
        let content = &after[gt + 1..];
        let end = content.find("</Data>")?;
        return Some(unescape_xml(&content[..end]));
    }
    None
}

fn level_for_event_id(event_id: u32) -> Level {
    match event_id {
        EVT_CONFIRMATION_ACKNOWLEDGED | EVT_PROTECTION_DISABLED | EVT_ACCESS_BLOCKED | EVT_ACCESS_ASK => {
            Level::Warning
        }
        _ => Level::Information,
    }
}

fn parse_event_xml(xml: &str) -> Option<ParsedEvent> {
    let header = xml.split("<EventData").next().unwrap_or(xml);
    let event_id: u32 = tag_content(header, "EventID")?.trim().parse().ok()?;
    let xml_level = tag_content(header, "Level").and_then(|s| s.trim().parse::<u32>().ok());
    let level = match xml_level {
        Some(4) => Level::Information,
        Some(3) => Level::Warning,
        Some(1) | Some(2) => Level::Error,
        _ => level_for_event_id(event_id),
    };
    let message = first_event_data(xml).unwrap_or_default();
    let timestamp_ms = parse_embedded_timestamp(&message).or_else(|| {
        tag_attr(header, "TimeCreated", "SystemTime")
            .and_then(|s| DateTime::parse_from_rfc3339(s.trim()).ok())
            .map(|dt| dt.timestamp_millis())
    });
    Some(ParsedEvent { timestamp_ms, event_id, level, message })
}

fn ensure_embedded_prefix(ev: &ParsedEvent, default_ts: i64) -> String {
    if parse_embedded_timestamp(&ev.message).is_some() {
        ev.message.clone()
    } else {
        format_message(ev.timestamp_ms.unwrap_or(default_ts), &ev.message)
    }
}

// ---- Registry registration and Win32 writer --------------------------------

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn last_win_error() -> u32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32
}

fn win_error_text(code: u32) -> String {
    format!("код {code}: {}", std::io::Error::from_raw_os_error(code as i32))
}

struct RegKey(HKEY);

impl Drop for RegKey {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is a valid key handle owned by this guard.
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }
}

fn parse_multi_sz(data: &[u8]) -> Vec<String> {
    let units: Vec<u16> = data.chunks_exact(2).map(|c| u16::from_ne_bytes([c[0], c[1]])).collect();
    let mut out = Vec::new();
    let mut cur = Vec::new();
    for unit in units {
        if unit == 0 {
            if cur.is_empty() {
                break;
            }
            out.push(String::from_utf16_lossy(&cur));
            cur.clear();
        } else {
            cur.push(unit);
        }
    }
    if !cur.is_empty() {
        out.push(String::from_utf16_lossy(&cur));
    }
    out
}

fn multi_sz_bytes(items: &[String]) -> Vec<u8> {
    let mut units: Vec<u16> = Vec::new();
    for item in items {
        units.extend(item.encode_utf16());
        units.push(0);
    }
    units.push(0);
    units.iter().flat_map(|u| u.to_ne_bytes()).collect()
}

impl RegKey {
    fn create_subkey(parent: HKEY, path: &str, sam: u32) -> Result<(Self, u32), u32> {
        let w = wide(path);
        let mut key: HKEY = std::ptr::null_mut();
        let mut disposition: u32 = 0;
        // SAFETY: `parent` is a predefined/valid key, `w` is NUL-terminated,
        // and the out-pointers are valid for the call.
        let rc = unsafe {
            RegCreateKeyExW(
                parent,
                w.as_ptr(),
                0,
                std::ptr::null(),
                REG_OPTION_NON_VOLATILE,
                sam,
                std::ptr::null(),
                &mut key,
                &mut disposition,
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(rc);
        }
        Ok((RegKey(key), disposition))
    }

    fn set_bytes(&self, name: &str, value_type: u32, data: &[u8]) -> Result<(), u32> {
        let w = wide(name);
        // SAFETY: `self.0` is a valid key with KEY_SET_VALUE and `data` is
        // readable for `data.len()` bytes.
        let rc = unsafe {
            RegSetValueExW(
                self.0,
                w.as_ptr(),
                0,
                value_type,
                data.as_ptr(),
                data.len() as u32,
            )
        };
        if rc == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(rc)
        }
    }

    fn set_dword(&self, name: &str, value: u32) -> Result<(), u32> {
        self.set_bytes(name, REG_DWORD, &value.to_ne_bytes())
    }

    fn set_string(&self, name: &str, value: &str, value_type: u32) -> Result<(), u32> {
        let units = wide(value);
        let bytes: Vec<u8> = units.iter().flat_map(|u| u.to_ne_bytes()).collect();
        self.set_bytes(name, value_type, &bytes)
    }

    fn query_bytes(&self, name: &str) -> Result<Vec<u8>, u32> {
        let w = wide(name);
        let mut value_type: u32 = 0;
        let mut size: u32 = 0;
        // SAFETY: valid key handle and NUL-terminated value name; size query
        // with a null buffer is documented to return the required size.
        let rc = unsafe {
            RegQueryValueExW(
                self.0,
                w.as_ptr(),
                std::ptr::null(),
                &mut value_type,
                std::ptr::null_mut(),
                &mut size,
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(rc);
        }
        let mut data = vec![0u8; size as usize];
        let mut got = size;
        // SAFETY: `data` has `got` writable bytes.
        let rc = unsafe {
            RegQueryValueExW(
                self.0,
                w.as_ptr(),
                std::ptr::null(),
                &mut value_type,
                data.as_mut_ptr(),
                &mut got,
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(rc);
        }
        data.truncate(got as usize);
        Ok(data)
    }
}

/// Registers the dedicated classic log and its event source. Safe to call
/// repeatedly; requires administrator/SYSTEM rights on first registration.
fn register_event_log_keys() -> Result<(), String> {
    let sam = KEY_QUERY_VALUE | KEY_WRITE | KEY_WOW64_64KEY;
    let log_path = format!(r"{EVENTLOG_ROOT}\{EVENT_LOG_NAME}");
    let (log_key, disposition) = RegKey::create_subkey(HKEY_LOCAL_MACHINE, &log_path, sam)
        .map_err(|e| format!("RegCreateKeyExW({log_path}): {}", win_error_text(e)))?;
    if disposition == REG_CREATED_NEW_KEY {
        log_key
            .set_dword("MaxSize", EVENT_LOG_MAX_BYTES)
            .map_err(|e| format!("MaxSize: {}", win_error_text(e)))?;
        log_key
            .set_dword("Retention", 0)
            .map_err(|e| format!("Retention: {}", win_error_text(e)))?;
        log_key
            .set_dword("AutoBackupLogFiles", 0)
            .map_err(|e| format!("AutoBackupLogFiles: {}", win_error_text(e)))?;
    }
    let mut sources = log_key.query_bytes("Sources").map(|d| parse_multi_sz(&d)).unwrap_or_default();
    if !sources.iter().any(|s| s.eq_ignore_ascii_case(EVENT_LOG_SOURCE)) {
        sources.push(EVENT_LOG_SOURCE.to_string());
        log_key
            .set_bytes("Sources", REG_MULTI_SZ, &multi_sz_bytes(&sources))
            .map_err(|e| format!("Sources: {}", win_error_text(e)))?;
    }
    let (source_key, _) = RegKey::create_subkey(log_key.0, EVENT_LOG_SOURCE, sam)
        .map_err(|e| format!("RegCreateKeyExW({EVENT_LOG_SOURCE}): {}", win_error_text(e)))?;
    source_key
        .set_string("EventMessageFile", MESSAGE_FILE, REG_EXPAND_SZ)
        .map_err(|e| format!("EventMessageFile: {}", win_error_text(e)))?;
    source_key
        .set_dword("TypesSupported", 7)
        .map_err(|e| format!("TypesSupported: {}", win_error_text(e)))?;
    Ok(())
}

struct Writer {
    /// `HANDLE` stored as an integer so the static holding it is `Sync`.
    handle: usize,
}

static WRITER: OnceLock<Mutex<Option<Writer>>> = OnceLock::new();

fn lock_writer() -> MutexGuard<'static, Option<Writer>> {
    WRITER
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

fn open_event_source() -> Result<HANDLE, String> {
    // `RegisterEventSourceW` silently falls back to the shared Application log
    // when the source is not registered, so never call it unless our source
    // subkey under the dedicated `FileGuard` log was written successfully.
    register_event_log_keys().map_err(|e| {
        format!("регистрация источника {EVENT_LOG_SOURCE} в журнале {EVENT_LOG_NAME}: {e}")
    })?;
    let source = wide(EVENT_LOG_SOURCE);
    // SAFETY: null server name means the local computer; `source` is a valid
    // NUL-terminated UTF-16 string and the source was registered above.
    let handle = unsafe { RegisterEventSourceW(std::ptr::null(), source.as_ptr()) };
    if handle.is_null() {
        return Err(format!(
            "RegisterEventSourceW({EVENT_LOG_SOURCE}): {}",
            win_error_text(last_win_error())
        ));
    }
    Ok(handle)
}

fn report_once(handle: HANDLE, event_id: u32, level: Level, raw: &str) -> bool {
    let w = wide(raw);
    let strings = [w.as_ptr()];
    // SAFETY: handle was returned by RegisterEventSourceW; `w` lives for the
    // call and `strings` is a one-element array of valid string pointers.
    let ok = unsafe {
        ReportEventW(
            handle,
            level.report_type(),
            0,
            event_id,
            std::ptr::null_mut(),
            1,
            0,
            strings.as_ptr(),
            std::ptr::null(),
        )
    };
    ok != 0
}

/// Registers the event source and keeps a writer handle for the process.
/// On failure the reason is written to `service.log` and all subsequent
/// events fall back to `service.log` without retrying on every write.
pub fn init() {
    let mut guard = lock_writer();
    if guard.is_some() {
        return;
    }
    match open_event_source() {
        Ok(handle) => *guard = Some(Writer { handle: handle as usize }),
        Err(e) => {
            drop(guard);
            crate::state::log_line(&format!(
                "Журнал событий Windows ({EVENT_LOG_NAME}) недоступен: {e}; события пишутся в service.log"
            ));
        }
    }
}

/// Releases the event source handle registered by [`init`].
pub fn shutdown() {
    let mut guard = lock_writer();
    if let Some(writer) = guard.take() {
        // SAFETY: handle was returned by RegisterEventSourceW.
        unsafe {
            DeregisterEventSource(writer.handle as HANDLE);
        }
    }
}

fn report_raw(guard: &mut Option<Writer>, event_id: u32, level: Level, raw: &str) -> bool {
    let had_writer = guard.is_some();
    if let Some(writer) = guard.as_ref() {
        if report_once(writer.handle as HANDLE, event_id, level, raw) {
            return true;
        }
        // SAFETY: handle was returned by RegisterEventSourceW and is removed
        // from the guard right after deregistration.
        unsafe {
            DeregisterEventSource(writer.handle as HANDLE);
        }
        *guard = None;
    }
    if had_writer {
        // A stale handle (e.g. after the log was cleared) is retried once.
        if let Ok(handle) = open_event_source() {
            if report_once(handle, event_id, level, raw) {
                *guard = Some(Writer { handle: handle as usize });
                return true;
            }
            // SAFETY: handle was returned by RegisterEventSourceW.
            unsafe {
                DeregisterEventSource(handle);
            }
        }
    }
    false
}

fn fallback_log(event_id: u32, level: Level, raw: &str) {
    let level_name = match level {
        Level::Information => "INFO",
        Level::Warning => "WARN",
        Level::Error => "ERROR",
    };
    crate::state::log_line(&format!("[EventLog {EVENT_LOG_NAME}/{event_id}/{level_name}] {raw}"));
}

/// Writes one structured event. Falls back to `service.log` if the event
/// source could not be registered or `ReportEventW` fails.
pub fn write(record: &EventLogRecord) {
    let raw = record.formatted();
    let mut guard = lock_writer();
    if report_raw(&mut guard, record.event_id, record.level, &raw) {
        return;
    }
    drop(guard);
    fallback_log(record.event_id, record.level, &raw);
}

// ---- Retention pruning of the dedicated log --------------------------------

struct EvtHandle(EVT_HANDLE);

impl Drop for EvtHandle {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: handle was returned by EvtQuery and is closed once.
            unsafe {
                EvtClose(self.0);
            }
        }
    }
}

fn render_event_xml(event: EVT_HANDLE) -> Result<String, String> {
    let mut used: u32 = 0;
    let mut prop_count: u32 = 0;
    // SAFETY: size query with a null buffer and valid out-pointers.
    let ok = unsafe {
        EvtRender(
            0,
            event,
            EvtRenderEventXml,
            0,
            std::ptr::null_mut(),
            &mut used,
            &mut prop_count,
        )
    };
    if ok == 0 {
        let code = last_win_error();
        if code != ERROR_INSUFFICIENT_BUFFER && used == 0 {
            return Err(format!("EvtRender: {}", win_error_text(code)));
        }
    }
    if used == 0 {
        return Err("EvtRender: пустой размер буфера".into());
    }
    let mut buf = vec![0u16; (used as usize).div_ceil(2) + 1];
    let byte_len = (buf.len() * 2) as u32;
    let mut prop_count2: u32 = 0;
    // SAFETY: `buf` is writable for `byte_len` bytes.
    let ok = unsafe {
        EvtRender(
            0,
            event,
            EvtRenderEventXml,
            byte_len,
            buf.as_mut_ptr() as *mut core::ffi::c_void,
            &mut used,
            &mut prop_count2,
        )
    };
    if ok == 0 {
        return Err(format!("EvtRender: {}", win_error_text(last_win_error())));
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Ok(String::from_utf16_lossy(&buf[..len]))
}

struct ScanResult {
    old_count: usize,
    kept: Vec<ParsedEvent>,
}

fn scan_events(cutoff_ms: i64) -> Result<ScanResult, String> {
    let channel = wide(EVENT_LOG_NAME);
    let query = wide("*");
    // SAFETY: valid local query strings; the returned handle is owned by the
    // EvtHandle guard or checked for null below.
    let raw = unsafe { EvtQuery(0, channel.as_ptr(), query.as_ptr(), EvtQueryChannelPath) };
    if raw == 0 {
        let code = last_win_error();
        if code == ERROR_EVT_CHANNEL_NOT_FOUND
            || code == ERROR_FILE_NOT_FOUND
            || code == ERROR_EVT_INVALID_CHANNEL_PATH
        {
            return Ok(ScanResult { old_count: 0, kept: Vec::new() });
        }
        return Err(format!("EvtQuery({EVENT_LOG_NAME}): {}", win_error_text(code)));
    }
    let query = EvtHandle(raw);
    let mut old_count = 0usize;
    let mut kept = Vec::new();
    let mut old_found = false;
    let mut uncertain = false;
    let mut stop = false;
    while !stop {
        let mut handles: [EVT_HANDLE; 32] = [0; 32];
        let mut returned: u32 = 0;
        // SAFETY: `handles` has space for 32 event handles and `returned` is
        // a valid out-pointer. Events are returned oldest-first.
        let ok = unsafe {
            EvtNext(
                query.0,
                handles.len() as u32,
                handles.as_mut_ptr(),
                INFINITE,
                0,
                &mut returned,
            )
        };
        if ok == 0 {
            let code = last_win_error();
            if code == ERROR_NO_MORE_ITEMS {
                break;
            }
            return Err(format!("EvtNext({EVENT_LOG_NAME}): {}", win_error_text(code)));
        }
        if returned == 0 {
            break;
        }
        let mut batch_err: Option<String> = None;
        for &handle in &handles[..returned as usize] {
            if batch_err.is_some() || stop {
                // SAFETY: event handle returned by EvtNext, closed exactly once.
                unsafe {
                    EvtClose(handle);
                }
                continue;
            }
            let parsed = render_event_xml(handle).and_then(|xml| {
                parse_event_xml(&xml)
                    .ok_or_else(|| format!("не удалось разобрать XML события журнала {EVENT_LOG_NAME}"))
            });
            match parsed {
                Ok(ev) => {
                    let is_old = ev.timestamp_ms.map(|ts| ts < cutoff_ms).unwrap_or(false);
                    if is_old {
                        old_found = true;
                        old_count += 1;
                    } else if old_found || uncertain {
                        kept.push(ev);
                    } else if ev.timestamp_ms.is_some() {
                        // Events are returned oldest-first and timestamps are
                        // monotonic with write order: nothing older follows.
                        stop = true;
                    } else {
                        // Unknown timestamp: keep scanning conservatively.
                        uncertain = true;
                        kept.push(ev);
                    }
                }
                Err(e) => batch_err = Some(e),
            }
            // SAFETY: event handle returned by EvtNext, closed exactly once.
            unsafe {
                EvtClose(handle);
            }
        }
        if let Some(e) = batch_err {
            return Err(e);
        }
    }
    if !old_found {
        return Ok(ScanResult { old_count: 0, kept: Vec::new() });
    }
    Ok(ScanResult { old_count, kept })
}

fn backup_path() -> std::path::PathBuf {
    crate::state::data_dir().join("eventlog-backup.evtx")
}

/// Removes events older than `cutoff_ms` (Unix milliseconds) from the
/// dedicated `FileGuard` event log. Other logs/providers are never touched
/// (`EvtClearLog` addresses the channel by name and never falls back to the
/// Application log, unlike `OpenEventLogW`).
///
/// Limitations: Windows cannot delete individual records from a channel, so
/// when old records exist the whole dedicated log is exported to an `.evtx`
/// backup, cleared with `EvtClearLog`, and the retained records are written
/// back in their original order. Their native `TimeCreated` becomes the
/// re-injection time, while the embedded `[timestamp]` prefix keeps the
/// original time and drives the next pruning pass. Event Viewer's `Date and
/// Time` column therefore shows the last prune time for re-injected records.
/// If re-injection fails the error is returned (logged to `service.log`), the
/// backup is kept, and the next cycle preserves it under a timestamped name.
pub fn prune_older_than(cutoff_ms: i64) -> Result<usize, String> {
    let mut guard = lock_writer();
    if guard.is_none() {
        // Writing is unavailable (fallback mode): do not clear a log we could
        // not re-inject retained events into.
        return Ok(0);
    }
    let scan = scan_events(cutoff_ms)?;
    if scan.old_count == 0 {
        return Ok(0);
    }
    let backup = backup_path();
    if !backup.is_absolute() {
        return Err(format!("путь резервной копии журнала не абсолютный: {}", backup.display()));
    }
    if let Some(parent) = backup.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("каталог резервной копии журнала {}: {e}", parent.display()))?;
    }
    if backup.exists() {
        // Keep a backup left over from a previously failed re-injection
        // instead of discarding or overwriting it.
        let now = crate::storage::now_ms();
        let kept = backup.with_file_name(format!("eventlog-backup-{now}.evtx"));
        std::fs::rename(&backup, &kept).map_err(|e| {
            format!(
                "сохранение прежней резервной копии {} как {}: {e}",
                backup.display(),
                kept.display()
            )
        })?;
    }
    let channel = wide(EVENT_LOG_NAME);
    let backup_name = wide(&backup.to_string_lossy());
    // SAFETY: `channel` and `backup_name` are NUL-terminated strings; a null
    // session means the local computer. The channel was found by `scan_events`
    // and the target file does not exist.
    let cleared = unsafe {
        EvtClearLog(
            0,
            channel.as_ptr(),
            backup_name.as_ptr(),
            0,
        )
    };
    if cleared == 0 {
        return Err(format!(
            "EvtClearLog({EVENT_LOG_NAME}): {}",
            win_error_text(last_win_error())
        ));
    }
    let now = crate::storage::now_ms();
    let mut failed = 0usize;
    for ev in &scan.kept {
        let raw = ensure_embedded_prefix(ev, now);
        if !report_raw(&mut guard, ev.event_id, ev.level, &raw) {
            fallback_log(ev.event_id, ev.level, &raw);
            failed += 1;
        }
    }
    if failed > 0 {
        return Err(format!(
            "не удалось восстановить {failed} из {} событий журнала {EVENT_LOG_NAME}; резервная копия: {}",
            scan.kept.len(),
            backup.display()
        ));
    }
    let _ = std::fs::remove_file(&backup);
    Ok(scan.old_count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn event(
        ts: i64,
        rule_id: u32,
        decision: u32,
        reason: u32,
        operation: u32,
        process: &str,
        path: &str,
        flags: u32,
        user: &str,
    ) -> EventRecord {
        EventRecord {
            timestamp_ms: ts,
            pid: 42,
            process: process.into(),
            path: path.into(),
            operation,
            decision,
            reason,
            rule_id,
            flags,
            user_name: user.into(),
            ..Default::default()
        }
    }

    fn sample_rule() -> Rule {
        Rule {
            id: 7,
            name: "Документы".into(),
            mode: FG_MODE_ASK,
            access_mask: FG_ACCESS_READ,
            recursive: true,
            enabled: true,
            paths: vec![PathEntry::new(r"C:\Docs", "folder")],
            ..Default::default()
        }
    }

    #[test]
    fn event_builders_classify_levels_and_include_structured_fields() {
        let rule = sample_rule();
        let created = rule_created(1000, &rule, "admin (PID 1)");
        assert_eq!((created.event_id, created.level), (EVT_RULE_CREATED, Level::Information));
        assert!(created.text.contains("#7"));
        assert!(created.text.contains("Документы"));
        assert!(created.text.contains("Спрашивать при каждом доступе"));
        assert!(created.text.contains("admin (PID 1)"));

        let updated = rule_updated(1000, &rule, "admin (PID 1)");
        assert_eq!((updated.event_id, updated.level), (EVT_RULE_UPDATED, Level::Information));
        assert!(updated.text.contains("#7") && updated.text.contains("Документы"));

        let deleted = rule_deleted(1000, &rule, "admin (PID 1)");
        assert_eq!((deleted.event_id, deleted.level), (EVT_RULE_DELETED, Level::Information));
        assert!(deleted.text.contains("#7") && deleted.text.contains("Документы"));

        let enabled = rule_enabled_changed(1000, &rule, true, "u");
        assert_eq!((enabled.event_id, enabled.level), (EVT_RULE_ENABLED, Level::Information));
        let disabled = rule_enabled_changed(1000, &rule, false, "u");
        assert_eq!((disabled.event_id, disabled.level), (EVT_RULE_DISABLED, Level::Information));
        assert!(disabled.text.contains("отключено") && disabled.text.contains("Спрашивать при каждом доступе"));

        let allowed = process_allowed(1000, 7, "Документы", "notepad.exe", "u");
        assert_eq!((allowed.event_id, allowed.level), (EVT_PROCESS_ALLOWED, Level::Information));
        assert!(allowed.text.contains("notepad.exe") && allowed.text.contains("#7 «Документы»"));

        let blocked_proc = process_blacklisted(1000, 7, "Документы", "bad.exe", "u");
        assert_eq!(
            (blocked_proc.event_id, blocked_proc.level),
            (EVT_PROCESS_BLACKLISTED, Level::Information)
        );
        assert!(blocked_proc.text.contains("bad.exe") && blocked_proc.text.contains("чёрный список"));

        let paths = paths_allowed(
            1000,
            7,
            "Документы",
            "notepad.exe",
            &[r"C:\Docs\a.txt".into(), r"C:\Docs\b.txt".into()],
            2,
            1,
            "user (PID 2)",
            false,
        );
        assert_eq!((paths.event_id, paths.level), (EVT_PATHS_ALLOWED, Level::Information));
        assert!(paths.text.contains(r"C:\Docs\a.txt") && paths.text.contains(r"C:\Docs\b.txt"));
        assert!(paths.text.contains("новых исключений: 2"));
        assert!(paths.text.contains("подтверждений обработано: 1"));
        assert!(paths.text.contains("административное разрешение: нет"));

        let ack = confirmation_acknowledged(1000, 55, 7, "Документы", "notepad.exe", r"C:\Docs\a.txt", "user");
        assert_eq!(
            (ack.event_id, ack.level),
            (EVT_CONFIRMATION_ACKNOWLEDGED, Level::Warning)
        );
        assert!(ack.text.contains("запрос #55") && ack.text.contains("notepad.exe"));

        let on = protection_changed(1000, true, "u");
        assert_eq!((on.event_id, on.level), (EVT_PROTECTION_ENABLED, Level::Information));
        let off = protection_changed(1000, false, "u");
        assert_eq!((off.event_id, off.level), (EVT_PROTECTION_DISABLED, Level::Warning));
        assert!(off.text.contains("отключена") && off.text.contains("u"));

        let old = Settings { protection_enabled: true, retention_days: 30 };
        let new = Settings { protection_enabled: false, retention_days: 14 };
        let settings = settings_changed(2000, &old, &new, "admin");
        assert_eq!((settings.event_id, settings.level), (EVT_SETTINGS_CHANGED, Level::Information));
        assert!(settings.text.contains("30 → 14"));
        assert!(settings.text.contains("включена → отключена"));
        assert!(settings.text.contains("admin"));

        let started = service_started(3000, "1.2.3", 99, r"C:\ProgramData\FileGuard\fileguard.db");
        assert_eq!((started.event_id, started.level), (EVT_SERVICE_STARTED, Level::Information));
        assert!(started.text.contains("1.2.3") && started.text.contains("PID 99"));
        let stopped = service_stopped(4000);
        assert_eq!((stopped.event_id, stopped.level), (EVT_SERVICE_STOPPED, Level::Information));
    }

    #[test]
    fn formatted_message_roundtrips_timestamp_and_sanitizes_newlines() {
        let ts = 1_765_000_000_123i64;
        let msg = format_message(ts, "строка 1\nстрока 2\r\nстрока 3");
        assert!(msg.starts_with('['));
        assert!(!msg.contains('\n') && !msg.contains('\r'));
        assert_eq!(parse_embedded_timestamp(&msg), Some(ts));
        assert_eq!(parse_embedded_timestamp("без метки"), None);
        assert_eq!(parse_embedded_timestamp("[не дата] текст"), None);

        let record = EventLogRecord {
            timestamp_ms: ts,
            event_id: EVT_ACCESS_BLOCKED,
            level: Level::Warning,
            text: "x".into(),
        };
        assert_eq!(record.formatted(), format_message(ts, "x"));
        assert_eq!(Level::Information.report_type(), EVENTLOG_INFORMATION_TYPE);
        assert_eq!(Level::Warning.report_type(), EVENTLOG_WARNING_TYPE);
        assert_eq!(Level::Error.report_type(), EVENTLOG_ERROR_TYPE);
    }

    #[test]
    fn xml_parser_extracts_fields_and_unescapes_entities() {
        let xml = r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='FileGuardService'/><EventID Qualifiers='0'>200</EventID><Level>3</Level><TimeCreated SystemTime='2026-12-21T10:00:00.1234567Z'/><EventRecordID>5</EventRecordID></System><EventData><Data>[2026-12-21T13:00:00.000+03:00] Доступ запрещён: A &amp; B &lt;C&gt; &quot;D&quot; &#10; E</Data></EventData></Event>"#;
        let ev = parse_event_xml(xml).expect("parse");
        assert_eq!(ev.event_id, 200);
        assert_eq!(ev.level, Level::Warning);
        assert_eq!(
            ev.timestamp_ms,
            parse_embedded_timestamp("[2026-12-21T13:00:00.000+03:00] x")
        );
        assert_eq!(
            ev.message,
            "[2026-12-21T13:00:00.000+03:00] Доступ запрещён: A & B <C> \"D\" \n E"
        );

        let xml2 = r#"<Event><System><EventID>201</EventID><Level>4</Level><TimeCreated SystemTime="2026-12-21T10:00:00.1234567Z"/></System><EventData><Data>Доступ разрешён &apos;x&apos; &#x41;</Data></EventData></Event>"#;
        let ev2 = parse_event_xml(xml2).expect("parse2");
        assert_eq!(ev2.event_id, 201);
        assert_eq!(ev2.level, Level::Information);
        assert_eq!(ev2.message, "Доступ разрешён 'x' A");
        let expected = DateTime::parse_from_rfc3339("2026-12-21T10:00:00.1234567Z")
            .unwrap()
            .timestamp_millis();
        assert_eq!(ev2.timestamp_ms, Some(expected));

        let xml3 = r#"<Event><System><EventID>100</EventID><Level>2</Level></System><EventData><Data>Ошибка &unknown; &amp;</Data></EventData></Event>"#;
        let ev3 = parse_event_xml(xml3).expect("parse3");
        assert_eq!(ev3.level, Level::Error);
        assert_eq!(ev3.message, "Ошибка &unknown; &");
        assert_eq!(ev3.timestamp_ms, None);

        // Level is missing: fall back to the classification of our IDs.
        let xml4 = r#"<Event><System><EventID>202</EventID></System><EventData><Data>ask</Data></EventData></Event>"#;
        let ev4 = parse_event_xml(xml4).expect("parse4");
        assert_eq!(ev4.level, Level::Warning);

        // No embedded timestamp: a prefix is added when re-injecting.
        let prefixed = ensure_embedded_prefix(&ParsedEvent {
            timestamp_ms: Some(1_700_000_000_000),
            event_id: 201,
            level: Level::Information,
            message: "old".into(),
        }, 0);
        assert_eq!(parse_embedded_timestamp(&prefixed), Some(1_700_000_000_000));
        assert!(prefixed.ends_with(" old"));
    }

    #[test]
    fn access_records_skip_unruled_coalesce_duplicates_and_prioritize_asks() {
        let names: HashMap<u32, String> = [(1, "Docs".to_string())].into_iter().collect();
        let mut gate = AccessFloodGate::new();
        let t = 1_000_000i64;
        let events = vec![
            event(t, 0, FG_DECISION_ALLOW, FG_REASON_NONE, FG_OP_READ, "other.exe", r"C:\Other\x", 0, "user"),
            event(t, 1, FG_DECISION_ALLOW, FG_REASON_NONE, FG_OP_READ, "good.exe", r"C:\Docs\a.txt", 0, "user"),
            event(t, 1, FG_DECISION_ALLOW, FG_REASON_NONE, FG_OP_READ, "good.exe", r"C:\Docs\a.txt", 0, "user"),
            event(t, 1, FG_DECISION_DENY, FG_REASON_NOT_LISTED, FG_OP_WRITE, "bad.exe", r"C:\Docs\b.txt", 0, "user"),
            event(
                t,
                1,
                FG_DECISION_DENY,
                FG_REASON_ASK,
                FG_OP_READ,
                "ask.exe",
                r"C:\Docs\c.txt",
                FG_EVENT_FLAG_NEEDS_CONFIRMATION,
                "user",
            ),
        ];
        let logs = collect_access_records(t, &events, &names, &mut gate);
        assert_eq!(logs.len(), 3);
        assert_eq!((logs[0].event_id, logs[0].level), (EVT_ACCESS_ASK, Level::Warning));
        assert!(logs[0].text.contains("Требуется подтверждение доступа"));
        assert!(logs[0].text.contains("ask.exe"));
        assert!(logs[0].text.contains(r"C:\Docs\c.txt"));
        assert!(logs[0].text.contains("#1 «Docs»"));
        assert!(logs[0].text.contains("Требуется подтверждение пользователя"));

        assert_eq!((logs[1].event_id, logs[1].level), (EVT_ACCESS_BLOCKED, Level::Warning));
        assert!(logs[1].text.contains("bad.exe"));
        assert!(logs[1].text.contains("Запись"));
        assert!(logs[1].text.contains("Процесс не в списке разрешённых"));
        assert!(logs[1].text.contains("Заблокировано"));

        assert_eq!((logs[2].event_id, logs[2].level), (EVT_ACCESS_ALLOWED, Level::Information));
        assert!(logs[2].text.contains("событий: 2"));
        assert!(logs[2].text.contains("good.exe"));
        assert!(logs[2].text.contains("Чтение"));
        assert!(logs[2].text.contains("Разрешено"));

        // Same window: identical decisions are deduplicated and counted.
        let again = collect_access_records(t + 1_000, &events, &names, &mut gate);
        assert!(again.is_empty());

        // New window: a summary reports suppressed blocks and allows.
        let summary = collect_access_records(t + 61_000, &[], &names, &mut gate);
        assert_eq!(summary.len(), 1);
        assert_eq!((summary[0].event_id, summary[0].level), (EVT_ACCESS_SUMMARY, Level::Warning));
        assert!(summary[0].text.contains("запретов/запросов: 2"));
        assert!(summary[0].text.contains("разрешений: 2"));
        assert!(summary[0].text.contains("60 с"));

        // Suppressed counters were reset; nothing new to report next window.
        let next = collect_access_records(t + 122_000, &[], &names, &mut gate);
        assert!(next.is_empty());
    }

    #[test]
    fn access_dedupe_window_expires_after_five_seconds() {
        let mut gate = AccessFloodGate::new();
        let names = HashMap::new();
        let ev = event(10_000, 1, FG_DECISION_ALLOW, FG_REASON_NONE, FG_OP_READ, "ok.exe", r"C:\Docs\x", 0, "u");
        assert_eq!(collect_access_records(10_000, &[ev.clone()], &names, &mut gate).len(), 1);
        assert!(collect_access_records(14_999, &[ev.clone()], &names, &mut gate).is_empty());
        let again = collect_access_records(15_000, &[ev], &names, &mut gate);
        assert_eq!(again.len(), 1);
        assert_eq!(again[0].event_id, EVT_ACCESS_ALLOWED);
    }

    #[test]
    fn access_flood_gate_caps_events_per_window_and_summarizes() {
        let mut gate = AccessFloodGate::new();
        let names = HashMap::new();
        let t0 = 2_000_000i64;
        let events: Vec<EventRecord> = (0..70)
            .map(|i| {
                event(
                    t0,
                    1,
                    FG_DECISION_DENY,
                    FG_REASON_NOT_LISTED,
                    FG_OP_READ,
                    &format!("p{i}.exe"),
                    &format!(r"C:\Docs\{i}.txt"),
                    0,
                    "user",
                )
            })
            .collect();
        let logs = collect_access_records(t0, &events, &names, &mut gate);
        assert_eq!(logs.len(), MAX_ACCESS_EVENTS_PER_WINDOW as usize);
        assert!(logs.iter().all(|r| r.event_id == EVT_ACCESS_BLOCKED));
        assert!(logs[0].text.contains("#1"));

        let more: Vec<EventRecord> = (70..75)
            .map(|i| {
                event(
                    t0 + 1_000,
                    1,
                    FG_DECISION_DENY,
                    FG_REASON_NOT_LISTED,
                    FG_OP_READ,
                    &format!("p{i}.exe"),
                    &format!(r"C:\Docs\{i}.txt"),
                    0,
                    "user",
                )
            })
            .collect();
        assert!(collect_access_records(t0 + 1_000, &more, &names, &mut gate).is_empty());

        let summary = collect_access_records(t0 + 61_000, &[], &names, &mut gate);
        assert_eq!(summary.len(), 1);
        assert_eq!(summary[0].event_id, EVT_ACCESS_SUMMARY);
        assert!(summary[0].text.contains("запретов/запросов: 15"));
        assert!(summary[0].text.contains("разрешений: 0"));

        // New window has a fresh quota.
        let fresh = vec![event(
            t0 + 62_000,
            1,
            FG_DECISION_ALLOW,
            FG_REASON_NONE,
            FG_OP_READ,
            "new.exe",
            r"C:\Docs\new.txt",
            0,
            "user",
        )];
        let logs3 = collect_access_records(t0 + 62_000, &fresh, &names, &mut gate);
        assert_eq!(logs3.len(), 1);
        assert_eq!(logs3[0].event_id, EVT_ACCESS_ALLOWED);
    }

    #[test]
    fn multi_sz_roundtrip_and_object_samples() {
        let items = vec!["A".to_string(), "B".to_string()];
        assert_eq!(parse_multi_sz(&multi_sz_bytes(&items)), items);
        assert_eq!(parse_multi_sz(&multi_sz_bytes(&[])), Vec::<String>::new());

        let names: HashMap<u32, String> = [(1, "Docs".to_string())].into_iter().collect();
        let mut gate = AccessFloodGate::new();
        let events: Vec<EventRecord> = (0..5)
            .map(|i| {
                event(
                    1_000,
                    1,
                    FG_DECISION_DENY,
                    FG_REASON_NOT_LISTED,
                    FG_OP_READ,
                    "multi.exe",
                    &format!(r"C:\Docs\{i}.txt"),
                    0,
                    "user",
                )
            })
            .collect();
        let logs = collect_access_records(1_000, &events, &names, &mut gate);
        assert_eq!(logs.len(), 1);
        assert!(logs[0].text.contains("событий: 5"));
        assert!(logs[0].text.contains(r"C:\Docs\0.txt"));
        assert!(logs[0].text.contains(r"C:\Docs\2.txt"));
        assert!(logs[0].text.contains("…"));
        assert!(!logs[0].text.contains(r"C:\Docs\3.txt"));
    }
}
