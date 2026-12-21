//! GUI-side IPC: a small JSON-over-named-pipe client and a background worker
//! thread that executes commands, periodically refreshes the state snapshot
//! and delivers it to the UI thread via an `mpsc` channel.

use std::io::{BufRead, BufReader, Write};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::time::Duration;

use fileguard_core::*;
use serde::de::DeserializeOwned;
use serde_json::{json, Value};

pub const PIPE_PATH: &str = r"\\.\pipe\FileGuardControl";

/// Commands sent from the UI thread to the worker thread.
#[derive(Clone, Debug)]
pub enum Command {
    Refresh,
    SetEventFilter(EventFilter),
    SetStatsFilter(StatsFilter),
    AddRule { op: u64, rule: Rule },
    UpdateRule { op: u64, rule: Rule },
    DeleteRule { op: u64, id: u32 },
    SetRuleEnabled { op: u64, id: u32, enabled: bool },
    AllowProcess { op: u64, rule_id: u32, process: String },
    BlacklistProcess { op: u64, rule_id: u32, process: String },
    AllowPaths { op: u64, rule_id: u32, process: String, paths: Vec<String>, ack_ids: Vec<i64> },
    AckConfirmation { op: u64, id: i64 },
    SetProtection { op: u64, enabled: bool },
    UpdateSettings { op: u64, settings: Settings },
}

/// Result of a mutating operation, tagged with the UI-allocated operation id.
#[derive(Clone, Debug)]
pub struct OpResult {
    pub op: u64,
    pub ok: bool,
    pub message: String,
}

/// Complete state shown by the GUI, rebuilt by the worker thread.
#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub connected: bool,
    pub error: Option<String>,
    pub overview: Overview,
    pub rules: Vec<Rule>,
    pub settings: Settings,
    pub info: ServiceInfo,
    pub events: Vec<EventRecord>,
    pub events_total: i64,
    pub stats: StatsResult,
    pub audit: Vec<AuditEntry>,
    pub op_result: Option<OpResult>,
    pub updated: Option<String>,
    pub generation: u64,
}

fn call(method: &str, params: Value) -> Result<Value, String> {
    use std::fs::OpenOptions;
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(PIPE_PATH)
        .map_err(|e| format!("Служба FileGuard недоступна: {e}"))?;
    let req = json!({ "id": 1, "method": method, "params": params });
    let mut bytes = serde_json::to_vec(&req).map_err(|e| format!("Ошибка сериализации запроса: {e}"))?;
    bytes.push(b'\n');
    file.write_all(&bytes)
        .map_err(|e| format!("Ошибка отправки запроса в службу: {e}"))?;
    let _ = file.flush();
    let mut reader = BufReader::new(&file);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .map_err(|e| format!("Ошибка чтения ответа службы: {e}"))?;
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Err("Служба закрыла канал без ответа".into());
    }
    let resp: Value = serde_json::from_str(trimmed).map_err(|e| format!("Некорректный ответ службы: {e}"))?;
    if resp.get("ok").and_then(Value::as_bool) == Some(true) {
        Ok(resp.get("result").cloned().unwrap_or(Value::Null))
    } else {
        Err(resp
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("Неизвестная ошибка службы")
            .to_string())
    }
}

fn from_value<T: DeserializeOwned>(v: Value) -> Result<T, String> {
    serde_json::from_value(v).map_err(|e| format!("Некорректные данные от службы: {e}"))
}

fn to_params<T: serde::Serialize>(v: &T) -> Result<Value, String> {
    serde_json::to_value(v).map_err(|e| format!("Ошибка подготовки запроса: {e}"))
}

#[derive(serde::Deserialize)]
struct EventList {
    #[serde(default)]
    events: Vec<EventRecord>,
    #[serde(default)]
    total: i64,
}

fn execute(cmd: Command) -> Option<OpResult> {
    let result = match cmd {
        Command::AddRule { op, rule } => (op, "add_rule", to_params(&rule).and_then(|p| call("add_rule", p))),
        Command::UpdateRule { op, rule } => (op, "update_rule", to_params(&rule).and_then(|p| call("update_rule", p))),
        Command::DeleteRule { op, id } => (op, "delete_rule", call("delete_rule", json!({ "id": id }))),
        Command::SetRuleEnabled { op, id, enabled } => (
            op,
            "set_rule_enabled",
            call("set_rule_enabled", json!({ "id": id, "enabled": enabled })),
        ),
        Command::AllowProcess { op, rule_id, process } => (
            op,
            "allow_process",
            call("allow_process", json!({ "rule_id": rule_id, "process": process })),
        ),
        Command::BlacklistProcess { op, rule_id, process } => (
            op,
            "blacklist_process",
            call("blacklist_process", json!({ "rule_id": rule_id, "process": process })),
        ),
        Command::AllowPaths { op, rule_id, process, paths, ack_ids } => (
            op,
            "allow_paths",
            call(
                "allow_paths",
                json!({ "rule_id": rule_id, "process": process, "paths": paths, "ack_ids": ack_ids }),
            ),
        ),
        Command::AckConfirmation { op, id } => (op, "ack_confirmation", call("ack_confirmation", json!({ "id": id }))),
        Command::SetProtection { op, enabled } => (
            op,
            "set_protection_enabled",
            call("set_protection_enabled", json!({ "enabled": enabled })),
        ),
        Command::UpdateSettings { op, settings } => {
            (op, "update_settings", to_params(&settings).and_then(|p| call("update_settings", p)))
        }
        _ => return None,
    };
    let (op, _method, res) = result;
    Some(match res {
        Ok(_) => OpResult { op, ok: true, message: String::new() },
        Err(e) => OpResult { op, ok: false, message: e },
    })
}

fn refresh(event_filter: &EventFilter, stats_filter: &StatsFilter, last: &mut Snapshot, op_result: Option<OpResult>) {
    let overview = match call("get_overview", json!({})).and_then(from_value::<Overview>) {
        Ok(o) => o,
        Err(e) => {
            last.connected = false;
            last.error = Some(e);
            last.op_result = op_result;
            last.updated = Some(chrono::Local::now().format("%H:%M:%S").to_string());
            last.generation += 1;
            return;
        }
    };
    last.overview = overview;
    last.connected = true;
    let mut problems: Vec<String> = Vec::new();

    match call("list_rules", json!({})).and_then(from_value::<Vec<Rule>>) {
        Ok(r) => last.rules = r,
        Err(e) => problems.push(format!("Правила: {e}")),
    }
    match call("get_settings", json!({})).and_then(from_value::<Settings>) {
        Ok(s) => last.settings = s,
        Err(e) => problems.push(format!("Настройки: {e}")),
    }
    match call("get_service_info", json!({})).and_then(from_value::<ServiceInfo>) {
        Ok(i) => last.info = i,
        Err(e) => problems.push(format!("Служба: {e}")),
    }
    match to_params(event_filter).and_then(|p| call("list_events", p)).and_then(from_value::<EventList>) {
        Ok(list) => {
            last.events = list.events;
            last.events_total = list.total;
        }
        Err(e) => problems.push(format!("Журнал: {e}")),
    }
    match to_params(stats_filter).and_then(|p| call("get_stats", p)).and_then(from_value::<StatsResult>) {
        Ok(st) => last.stats = st,
        Err(e) => problems.push(format!("Статистика: {e}")),
    }
    match call("list_audit", json!({ "limit": 500 })).and_then(from_value::<Vec<AuditEntry>>) {
        Ok(a) => last.audit = a,
        Err(e) => problems.push(format!("История: {e}")),
    }
    // Keep the latest "ask user" confirmations fresh for the GUI modal.
    last.error = if problems.is_empty() { None } else { Some(problems.join("; ")) };
    last.op_result = op_result;
    last.updated = Some(chrono::Local::now().format("%H:%M:%S").to_string());
    last.generation += 1;
}

fn worker_loop(rx: Receiver<Command>, tx: Sender<Snapshot>, ctx: eframe::egui::Context) {
    let mut event_filter = EventFilter { limit: 300, offset: 0, ..Default::default() };
    let mut stats_filter = StatsFilter::default();
    let mut last = Snapshot::default();
    let mut first = true;

    loop {
        let mut pending: Vec<Command> = Vec::new();
        if first {
            first = false;
            // initial refresh only, the UI will send its filters right away
        } else {
            match rx.recv_timeout(Duration::from_millis(900)) {
                Ok(cmd) => pending.push(cmd),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
        }
        // Coalesce queued commands so fast typing in filter fields does not
        // trigger a full refresh per keystroke.
        while pending.len() < 64 {
            match rx.try_recv() {
                Ok(cmd) => pending.push(cmd),
                Err(_) => break,
            }
        }

        let mut op_result: Option<OpResult> = None;
        for cmd in pending {
            match cmd {
                Command::Refresh => {}
                Command::SetEventFilter(f) => {
                    event_filter = EventFilter { limit: 300, offset: 0, ..f };
                }
                Command::SetStatsFilter(f) => stats_filter = f,
                other => {
                    if let Some(r) = execute(other) {
                        op_result = Some(r);
                    }
                }
            }
        }

        refresh(&event_filter, &stats_filter, &mut last, op_result);
        if tx.send(last.clone()).is_err() {
            break;
        }
        // Wake the UI thread even when its main window is minimized or
        // hidden: tray content and notification cards are pumped from
        // `App::logic`, which otherwise only runs on window events.
        ctx.request_repaint();
    }
}

/// Executes one mutating command synchronously on the calling thread. Used by
/// the elevated `--apply-settings` helper of the settings window, which has no
/// egui worker loop: it sends `update_settings` and exits. Returns the
/// service's error text on failure.
pub fn execute_sync(cmd: Command) -> Result<(), String> {
    match execute(cmd) {
        Some(r) if r.ok => Ok(()),
        Some(r) => Err(r.message),
        None => Err("Команда не изменяет состояние службы".into()),
    }
}

/// Starts the IPC worker thread and returns the command sender and snapshot
/// receiver. Every delivered snapshot wakes the egui context, so a minimized
/// or hidden main window still processes events and shows notification cards.
pub fn spawn_worker(ctx: eframe::egui::Context) -> (Sender<Command>, Receiver<Snapshot>) {
    let (cmd_tx, cmd_rx) = mpsc::channel::<Command>();
    let (snap_tx, snap_rx) = mpsc::channel::<Snapshot>();
    let _ = std::thread::Builder::new()
        .name("fg-gui-ipc".into())
        .spawn(move || worker_loop(cmd_rx, snap_tx, ctx));
    (cmd_tx, snap_rx)
}
