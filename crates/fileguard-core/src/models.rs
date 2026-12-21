//! Domain model shared between the service and the GUI (serialized as JSON
//! over the control pipe) plus human-readable Russian labels.

use serde::{Deserialize, Serialize};

use fileguard_protocol::*;

/// A protected object attached to a rule.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct PathEntry {
    /// Canonical DOS path (`C:\Folder`, `C:\`, `D:\file.txt`).
    pub path: String,
    /// `file`, `folder` or `disk` (informational; the driver matches by path).
    pub kind: String,
}

impl PathEntry {
    pub fn new(path: impl Into<String>, kind: impl Into<String>) -> Self {
        Self { path: path.into(), kind: kind.into() }
    }
}

/// Per-object exception preconfigured in a rule: the application (full exe
/// path or bare image name) is allowed to access the protected object at
/// `path` even though the rule's lists/mode would deny it. Stored in
/// `rule_exceptions` and pushed to the driver as `(rule, process, path)`.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct RuleException {
    pub process: String,
    pub path: String,
}

/// Access rule as stored in SQLite and edited in the GUI.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub struct Rule {
    pub id: u32,
    pub name: String,
    /// One of `FG_MODE_*`.
    pub mode: u32,
    /// Bitmask of `FG_ACCESS_*` bits the rule applies to.
    pub access_mask: u32,
    /// Apply the rule to subfolders (`FG_RULE_FLAG_RECURSIVE`).
    pub recursive: bool,
    pub enabled: bool,
    pub paths: Vec<PathEntry>,
    /// Allowed / explicitly listed processes: full exe path or bare image
    /// name (`notepad.exe`).
    pub processes: Vec<String>,
    /// Explicit deny list of the rule: processes listed here are always
    /// denied with `PROCESS_DENIED` regardless of the rule mode. Filled by
    /// the "В чёрный список" action of the notification window.
    pub processes_deny: Vec<String>,
    /// Per-object exceptions (application + object). Work in every mode,
    /// including deny-all; the explicit deny list still wins.
    pub exceptions: Vec<RuleException>,
    pub created_at: i64,
    pub updated_at: i64,
}

/// Access event as returned by the service to the GUI.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct EventRecord {
    pub id: i64,
    /// Unix time in milliseconds (UTC).
    pub timestamp_ms: i64,
    pub pid: u32,
    pub tid: u32,
    /// Requesting process image (DOS path when resolvable).
    pub process: String,
    /// Target object path (DOS form when resolvable).
    pub path: String,
    /// `FG_OP_*` (hook origin).
    pub operation: u32,
    pub access_mask: u32,
    pub decision: u32,
    pub reason: u32,
    pub rule_id: u32,
    pub rule_name: String,
    pub flags: u32,
    /// 1 when a "ask user" notification has been handled.
    pub acknowledged: u32,
    /// Acting user (`DOMAIN\name`) resolved from the SID captured in the
    /// driver from the request's subject context (impersonation aware).
    /// Empty when the SID could not be determined.
    pub user_name: String,
    /// Acting user SID in string form (`S-1-5-...`), empty when unknown.
    pub user_sid: String,
}

/// Result of `allow_paths`: lets the application open the selected protected
/// objects (per-object exceptions) and acknowledges the resolved prompts.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct AllowPathsResult {
    pub rule_id: u32,
    pub process: String,
    pub paths: Vec<String>,
    /// Number of new exception rows created.
    pub added: u32,
    /// Number of pending confirmations acknowledged.
    pub acknowledged: u32,
}

/// Driver state as reported by the minifilter.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct DriverStatus {
    pub connected: bool,
    pub enabled: bool,
    pub rule_count: u32,
    pub proc_count: u32,
    pub dropped_events: u32,
    pub total_allowed: u64,
    pub total_blocked: u64,
    pub events_pending: u32,
    pub abi_version: u32,
}

/// Short rule reference embedded in events / recent lists.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct RuleBrief {
    pub id: u32,
    pub name: String,
    pub mode: u32,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct ServiceInfo {
    pub version: String,
    pub db_path: String,
    pub data_dir: String,
    pub driver_path: String,
    pub install_dir: String,
    /// The service authorizes this client to change rules, settings and
    /// protection: the client token is elevated, or the client is the genuine
    /// installed FileGuard GUI executable running under an account that is a
    /// member of Administrators. Decided by the service, not by the GUI.
    #[serde(default)]
    pub can_manage: bool,
    /// The client process token is elevated (administrator).
    #[serde(default)]
    pub elevated: bool,
    /// The client process image is the installed FileGuard GUI executable.
    #[serde(default)]
    pub trusted_client: bool,
    /// GUI autostart registration exists and matches the expected command.
    #[serde(default)]
    pub autostart: bool,
    /// Expected autostart command: quoted GUI path followed by `--autostart`.
    #[serde(default)]
    pub autostart_command: String,
    /// The service runs under the SCM with self-protection applied.
    #[serde(default)]
    pub self_protected: bool,
}

// ---- Access mask helpers ---------------------------------------------------

/// (bit, Russian label) in GUI order. Directory browsing has no separate
/// checkbox: it is covered by "Чтение" (`FG_ACCESS_READ`) and the service
/// always sets `FG_ACCESS_LIST_DIR` together with it.
pub const ACCESS_ITEMS: [(u32, &str); 6] = [
    (FG_ACCESS_READ, "Чтение и просмотр папок"),
    (FG_ACCESS_WRITE, "Запись"),
    (FG_ACCESS_DELETE, "Удаление"),
    (FG_ACCESS_RENAME, "Переименование"),
    (FG_ACCESS_CREATE, "Создание"),
    (FG_ACCESS_SET_ATTR, "Смена атрибутов"),
];

/// Bits toggled by the rule editor (everything except the folded-in listing bit).
pub const ACCESS_EDIT_MASK: u32 = FG_ACCESS_ALL & !FG_ACCESS_LIST_DIR;

pub fn access_mask_names(mask: u32) -> String {
    let mut names = Vec::new();
    for (bit, name) in ACCESS_ITEMS {
        if mask & bit != 0 {
            names.push(name);
        }
    }
    // Legacy rules saved with the standalone listing bit only.
    if mask & FG_ACCESS_LIST_DIR != 0 && mask & FG_ACCESS_READ == 0 {
        names.push("Просмотр папок");
    }
    if names.is_empty() {
        "—".to_string()
    } else {
        names.join(", ")
    }
}

pub fn mode_name(mode: u32) -> &'static str {
    match mode {
        FG_MODE_DENY_ALL => "Запретить всем",
        FG_MODE_ALLOW_LISTED | FG_MODE_TRUSTED_ONLY => "Разрешить только приложениям из списка",
        FG_MODE_DENY_LISTED => "Запретить приложениям из списка",
        FG_MODE_ASK => "Спрашивать при каждом доступе",
        _ => "Неизвестный режим",
    }
}

pub fn mode_description(mode: u32) -> &'static str {
    match mode {
        FG_MODE_DENY_ALL => "Доступ запрещён всем приложениям. Открыть доступ можно только исключением: конкретное приложение + конкретный объект (вкладка «Приложения и исключения»).",
        FG_MODE_ALLOW_LISTED | FG_MODE_TRUSTED_ONLY => "Доступ разрешён только приложениям из списка, всем остальным — запрещён.",
        FG_MODE_DENY_LISTED => "Приложениям из списка доступ запрещён, всем остальным — разрешён.",
        FG_MODE_ASK => "Приложения из списка получают доступ сразу. У остальных доступ блокируется, а вам показывается уведомление с кнопкой «Разрешить».",
        _ => "",
    }
}

pub fn reason_name(reason: u32) -> &'static str {
    match reason {
        FG_REASON_NONE => "—",
        FG_REASON_DENY_ALL => "Запрещено всем",
        FG_REASON_NOT_LISTED => "Процесс не в списке разрешённых",
        FG_REASON_PROCESS_DENIED => "Процесс в списке запрещённых",
        FG_REASON_ASK => "Требуется подтверждение пользователя",
        FG_REASON_NOT_TRUSTED => "Процесс не в списке разрешённых",
        FG_REASON_PROTECTED_ANCESTOR => "Переименование папки с защищённым объектом",
        _ => "Другая причина",
    }
}

pub fn operation_name(op: u32) -> &'static str {
    match op {
        FG_OP_CREATE => "Создание/открытие",
        FG_OP_READ => "Чтение",
        FG_OP_WRITE => "Запись",
        FG_OP_SET_INFO => "Изменение",
        FG_OP_DIR_CTRL => "Листинг каталога",
        _ => "Неизвестно",
    }
}

pub fn decision_name(decision: u32) -> &'static str {
    if decision == FG_DECISION_DENY { "Заблокировано" } else { "Разрешено" }
}

pub fn kind_name(kind: &str) -> &str {
    match kind {
        "file" => "Файл",
        "folder" => "Папка",
        "disk" => "Диск",
        other => other,
    }
}

// ---- IPC response models ----------------------------------------------------

/// Aggregated picture for the "Обзор" page.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Overview {
    pub protection_enabled: bool,
    pub driver: DriverStatus,
    pub total_rules: u32,
    pub enabled_rules: u32,
    pub protected_paths: u32,
    pub events_total: i64,
    pub events_blocked: i64,
    pub events_allowed: i64,
    pub recent: Vec<EventRecord>,
    pub pending: Vec<EventRecord>,
}

/// Filter for event lists / monitoring / history.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub struct EventFilter {
    pub from_ms: Option<i64>,
    pub to_ms: Option<i64>,
    /// Substring match (case-insensitive) against process image.
    pub process: Option<String>,
    /// Substring match (case-insensitive) against object path.
    pub path: Option<String>,
    /// Substring match (case-insensitive) against the acting user name or SID.
    pub user: Option<String>,
    pub operation: Option<u32>,
    pub decision: Option<u32>,
    pub rule_id: Option<u32>,
    pub only_confirmations: bool,
    pub unacknowledged: bool,
    pub limit: i64,
    pub offset: i64,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct NameCount {
    pub name: String,
    pub count: i64,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct DayCount {
    pub day: String,
    pub allowed: i64,
    pub blocked: i64,
}

/// Filter for statistics.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub struct StatsFilter {
    pub from_ms: Option<i64>,
    pub to_ms: Option<i64>,
    pub rule_id: Option<u32>,
    pub operation: Option<u32>,
    pub decision: Option<u32>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct StatsResult {
    pub total: i64,
    pub allowed: i64,
    pub blocked: i64,
    /// `name` holds the numeric operation code as text.
    pub by_operation: Vec<NameCount>,
    /// `name` holds the numeric reason code as text.
    pub by_reason: Vec<NameCount>,
    pub by_rule: Vec<NameCount>,
    pub by_process: Vec<NameCount>,
    /// Acting user (`DOMAIN\name`, `SYSTEM`, or `(не определён)`).
    pub by_user: Vec<NameCount>,
    pub by_path: Vec<NameCount>,
    pub by_day: Vec<DayCount>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct AuditEntry {
    pub id: i64,
    pub timestamp_ms: i64,
    pub user: String,
    pub action: String,
    pub details: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Settings {
    pub protection_enabled: bool,
    pub retention_days: i64,
}

/// Returns `true` if the flag combination needs a user confirmation prompt.
pub fn needs_confirmation(flags: u32) -> bool {
    flags & FG_EVENT_FLAG_NEEDS_CONFIRMATION != 0
}

/// Converts a FILETIME-style timestamp (100 ns ticks since 1601 UTC, the
/// value of `KeQuerySystemTime`) to Unix milliseconds.
pub fn filetime_to_unix_ms(ticks: i64) -> i64 {
    ticks / 10_000 - 11_644_473_600_000
}
