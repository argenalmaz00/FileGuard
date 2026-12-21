//! Shared service state: SQLite storage + minifilter connection + rule
//! synchronization logic.

use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use fileguard_core::*;
use fileguard_protocol::paths::{build_device_map, dos_to_nt, normalize_dos_path, nt_to_dos};
use fileguard_protocol::*;

use crate::driver::DriverPort;
use crate::eventlog;
use crate::storage::{now_ms, Storage};

pub const SERVICE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Cutoff timestamp (Unix ms) for retention cleanup of the SQLite journals
/// (`events`, `audit_log`) and FileGuard's Windows Event Log entries.
pub fn retention_cutoff_ms(now_ms: i64, retention_days: i64) -> i64 {
    let days = retention_days.clamp(1, 3650);
    now_ms.saturating_sub(days.saturating_mul(86_400_000))
}

pub fn data_dir() -> PathBuf {
    std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
        .join("FileGuard")
}

pub fn db_path() -> PathBuf {
    data_dir().join("fileguard.db")
}

pub fn log_path() -> PathBuf {
    data_dir().join("service.log")
}

/// Replaces the DACL of `path` with an admin-only protected DACL:
/// SYSTEM and Administrators get full control, nobody else gets anything.
/// For directories the ACEs are inheritable, so files created afterwards
/// (SQLite database, WAL/SHM journals, log) are protected as well.
pub fn harden_path(path: &std::path::Path, directory: bool) {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        GetSecurityDescriptorDacl, ACL, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR,
    };

    let sddl = if directory {
        "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
    } else {
        "D:P(A;;FA;;;SY)(A;;FA;;;BA)"
    };
    let (wpath, wsddl): (Vec<u16>, Vec<u16>) = (
        path.as_os_str().encode_wide().chain(std::iter::once(0)).collect(),
        sddl.encode_utf16().chain(std::iter::once(0)).collect(),
    );
    // SAFETY: all pointers reference valid NUL-terminated wide strings or
    // out-parameters owned by this function.
    unsafe {
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(wsddl.as_ptr(), 1, &mut sd, std::ptr::null_mut())
            == 0
            || sd.is_null()
        {
            return;
        }
        let mut present: i32 = 0;
        let mut defaulted: i32 = 0;
        let mut dacl: *mut ACL = std::ptr::null_mut();
        if GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) != 0
            && present != 0
            && !dacl.is_null()
        {
            SetNamedSecurityInfoW(
                wpath.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl,
                std::ptr::null(),
            );
        }
        // SAFETY: `sd` was allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW
        // with the local allocator, which LocalFree releases.
        LocalFree(sd as *mut core::ffi::c_void);
    }
}

/// Applies the admin-only DACL to the data directory and all configuration
/// files that already exist inside it.
pub fn harden_data_dir() {
    let dir = data_dir();
    let _ = std::fs::create_dir_all(&dir);
    harden_path(&dir, true);
    let names = ["fileguard.db", "fileguard.db-wal", "fileguard.db-shm", "service.log", "service.log.1"];
    for name in names {
        let p = dir.join(name);
        if p.exists() {
            harden_path(&p, false);
        }
    }
}

/// Appends a line to `service.log` (and stderr when running in console mode).
pub fn log_line(msg: &str) {
    let line = format!("[{}] {}\n", chrono::Local::now().format("%Y-%m-%d %H:%M:%S"), msg);
    eprintln!("{line}");
    let path = log_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(meta) = std::fs::metadata(&path) {
        if meta.len() > 2 * 1024 * 1024 {
            let _ = std::fs::rename(&path, path.with_extension("log.1"));
        }
    }
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        let _ = f.write_all(line.as_bytes());
        // First log write: lock the file down even if it pre-dates directory
        // hardening (it is created under an admin-only directory normally).
        use std::sync::Once;
        static HARDEN_LOG: Once = Once::new();
        HARDEN_LOG.call_once(|| harden_path(&path, false));
    }
}

pub struct Core {
    pub storage: std::sync::Arc<Storage>,
    pub driver: Option<DriverPort>,
    pub dev_map: Vec<(String, String)>,
    user_cache: std::collections::HashMap<String, String>,
    last_connect_attempt: Option<Instant>,
    last_sync_attempt: Option<Instant>,
    last_prune: Option<Instant>,
    access_flood: eventlog::AccessFloodGate,
}

fn is_drive_root(p: &str) -> bool {
    let b = p.as_bytes();
    b.len() == 3 && b[1] == b':' && b[2] == b'\\'
}

fn default_rule_name(p: &PathEntry) -> String {
    if is_drive_root(&p.path) {
        format!("Диск {}", &p.path[..2])
    } else {
        let trimmed = p.path.trim_end_matches('\\');
        match trimmed.rsplit('\\').next() {
            Some(last) if !last.is_empty() => last.to_string(),
            _ => p.path.clone(),
        }
    }
}

pub fn rule_summary(rule: &Rule) -> String {
    let paths: Vec<String> = rule.paths.iter().map(|p| p.path.clone()).collect();
    let mut summary = format!(
        "режим «{}», операции: {}, рекурсивно: {}, пути: {}, процессов в списке: {}",
        mode_name(rule.mode),
        access_mask_names(rule.access_mask),
        if rule.recursive { "да" } else { "нет" },
        paths.join("; "),
        rule.processes.len()
    );
    if !rule.processes_deny.is_empty() {
        summary.push_str(&format!(", в чёрном списке: {}", rule.processes_deny.len()));
    }
    if !rule.exceptions.is_empty() {
        summary.push_str(&format!(", профилей доступа: {}", rule.exceptions.len()));
    }
    summary
}

/// Trims, canonicalizes (full paths) and de-duplicates a process list.
fn normalize_proc_list(list: &[String]) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for p in list {
        let t = p.trim().trim_matches('"').trim().to_string();
        if t.is_empty() {
            continue;
        }
        let is_path = t.contains('\\') || t.contains('/') || t.contains(':');
        let val = if is_path { normalize_dos_path(&t)? } else { t };
        if !out.iter().any(|x| x.eq_ignore_ascii_case(&val)) {
            out.push(val);
        }
    }
    if out.len() > FG_MAX_PROC_PATHS {
        return Err(format!("В правиле допустимо не более {FG_MAX_PROC_PATHS} процессов"));
    }
    Ok(out)
}

/// Trims, canonicalizes (full paths) and de-duplicates a single process
/// entry. Bare executable names (for example `chrome.exe`) are kept as-is.
fn normalize_proc_entry(raw: &str) -> Option<String> {
    let t = raw.trim().trim_matches('"').trim();
    if t.is_empty() {
        return None;
    }
    let is_path = t.contains('\\') || t.contains('/') || t.contains(':');
    if is_path {
        normalize_dos_path(t).ok()
    } else {
        Some(t.to_string())
    }
}

/// True when a rule process-list entry (`python.exe` or a full path) refers
/// to the given event process (always a full image path when known).
fn proc_entry_matches(entry: &str, process: &str) -> bool {
    let e = entry.trim();
    let p = process.trim();
    if e.is_empty() || p.is_empty() {
        return false;
    }
    if e.eq_ignore_ascii_case(p) {
        return true;
    }
    let e_is_path = e.contains('\\') || e.contains('/') || e.contains(':');
    if e_is_path {
        return false;
    }
    p.rsplit(['\\', '/']).next().map(|n| n.eq_ignore_ascii_case(e)).unwrap_or(false)
}

/// True when two process-list entries refer to the same application (either
/// side may be a full path or a bare executable name).
pub(crate) fn proc_entries_overlap(a: &str, b: &str) -> bool {
    proc_entry_matches(a, b) || proc_entry_matches(b, a)
}

/// Validates and canonicalizes a rule coming from the GUI.
pub fn normalize_rule(mut rule: Rule) -> Result<Rule, String> {
    rule.name = rule.name.trim().to_string();
    if !(FG_MODE_DENY_ALL..=FG_MODE_TRUSTED_ONLY).contains(&rule.mode) {
        return Err("Недопустимый режим доступа".into());
    }
    rule.access_mask &= FG_ACCESS_ALL;
    if rule.access_mask == 0 {
        return Err("Выберите хотя бы одну операцию, на которую действует правило".into());
    }
    // Directory browsing is folded into "read": a rule that restricts reading
    // also restricts listing, so the listing bit always accompanies READ.
    if rule.access_mask & FG_ACCESS_READ != 0 {
        rule.access_mask |= FG_ACCESS_LIST_DIR;
    }
    if rule.paths.is_empty() {
        return Err("Добавьте хотя бы один защищаемый путь".into());
    }
    if rule.paths.len() > FG_MAX_RULE_PATHS {
        return Err(format!("В одном правиле допустимо не более {FG_MAX_RULE_PATHS} путей"));
    }
    let mut paths: Vec<PathEntry> = Vec::new();
    for p in &rule.paths {
        let norm = normalize_dos_path(&p.path)?;
        let kind = match p.kind.as_str() {
            "file" | "folder" | "disk" => p.kind.clone(),
            _ => "folder".to_string(),
        };
        let kind = if is_drive_root(&norm) { "disk".to_string() } else { kind };
        if !paths.iter().any(|x| x.path.eq_ignore_ascii_case(&norm)) {
            paths.push(PathEntry { path: norm, kind });
        }
    }
    rule.paths = paths;
    if rule.name.is_empty() {
        rule.name = default_rule_name(&rule.paths[0]);
    }
    rule.name = rule.name.chars().take(120).collect();

    rule.processes = normalize_proc_list(&rule.processes)?;
    rule.processes_deny = normalize_proc_list(&rule.processes_deny)?;
    // The allow list and the explicit deny list are kept disjoint: a process
    // explicitly listed in the rule's main list is never also blacklisted.
    let allow = rule.processes.clone();
    rule.processes_deny.retain(|d| !allow.iter().any(|p| proc_entries_overlap(p, d)));

    // Per-object exceptions (process + object). They work in every mode,
    // including deny-all, where they are the only way to open access. Every
    // exception must stay inside a protected path of the rule and may not
    // name a process from the explicit deny list.
    let mut exceptions: Vec<RuleException> = Vec::new();
    for ex in &rule.exceptions {
        let Some(process) = normalize_proc_entry(&ex.process) else {
            return Err("В исключении доступа не указано приложение".into());
        };
        let raw_path = ex.path.trim().trim_matches('"').trim();
        if raw_path.is_empty() {
            return Err(format!("Для приложения «{process}» не указан путь исключения"));
        }
        let path = normalize_dos_path(raw_path)?;
        if !rule_covers_path(&rule, &path) {
            return Err(format!(
                "Исключение для «{process}» указывает на объект вне защищаемых путей правила: {path}"
            ));
        }
        if rule.processes_deny.iter().any(|d| proc_entries_overlap(d, &process)) {
            return Err(format!(
                "Приложение «{process}» внесено в чёрный список правила и не может иметь исключений"
            ));
        }
        if !exceptions
            .iter()
            .any(|x: &RuleException| x.path.eq_ignore_ascii_case(&path) && proc_entries_overlap(&x.process, &process))
        {
            exceptions.push(RuleException { process, path });
        }
    }
    if exceptions.len() > FG_MAX_EXCEPTIONS as usize {
        return Err(format!("В правиле допустимо не более {FG_MAX_EXCEPTIONS} исключений доступа"));
    }
    rule.exceptions = exceptions;
    Ok(rule)
}

/// True when one protected path of a rule (a directory or a single object)
/// covers `target`: the object itself, its alternate data streams and, for
/// recursive rules, any descendant.
fn rule_path_covers(rule_path: &str, recursive: bool, target: &str) -> bool {
    let r = rule_path.trim_end_matches('\\');
    if r.is_empty() {
        return false;
    }
    let prefix = target.get(..r.len()).map(|p| p.eq_ignore_ascii_case(r)).unwrap_or(false);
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

fn rule_covers_path(rule: &Rule, target: &str) -> bool {
    rule.paths.iter().any(|p| rule_path_covers(&p.path, rule.recursive, target))
}

impl Core {
    pub fn new(storage: std::sync::Arc<Storage>) -> Self {
        Core {
            storage,
            driver: None,
            dev_map: build_device_map(),
            user_cache: std::collections::HashMap::new(),
            last_connect_attempt: None,
            last_sync_attempt: None,
            last_prune: None,
            access_flood: eventlog::AccessFloodGate::new(),
        }
    }

    fn convert_proc_entry(entry: &str) -> Option<String> {
        let e = entry.trim();
        if e.is_empty() {
            return None;
        }
        let is_path = e.contains('\\') || e.contains('/') || e.contains(':');
        if is_path {
            dos_to_nt(e)
        } else {
            Some(e.to_string())
        }
    }

    fn ensure_exception_budget(&self, rule_id: Option<u32>, new_count: usize) -> Result<(), String> {
        let existing = self.storage.list_all_exceptions()?;
        let others = existing.iter().filter(|(rid, _, _)| Some(*rid) != rule_id).count();
        if others + new_count > FG_MAX_EXCEPTIONS as usize {
            return Err(format!(
                "Достигнут общий предел в {FG_MAX_EXCEPTIONS} исключений доступа (у других правил уже {others})"
            ));
        }
        Ok(())
    }

    fn push_rule(port: &DriverPort, rule: &Rule) -> Result<(), String> {
        let mut nt_paths = Vec::with_capacity(rule.paths.len());
        for p in &rule.paths {
            match dos_to_nt(&p.path) {
                Some(nt) => nt_paths.push(nt),
                None => {
                    return Err(format!(
                        "не удалось определить устройство для пути «{}» (диск недоступен?)",
                        p.path
                    ))
                }
            }
        }
        let mut flags = 0u32;
        if rule.enabled {
            flags |= FG_RULE_FLAG_ENABLED;
        }
        if rule.recursive {
            flags |= FG_RULE_FLAG_RECURSIVE;
        }
        let mut req = Box::new(FgSetRule::default());
        if !req.fill(rule.id, rule.mode, rule.access_mask, flags, &nt_paths) {
            return Err("слишком длинный путь объекта или слишком много путей".into());
        }
        port.set_rule(&req)?;

        let mut procs = Vec::new();
        for p in &rule.processes {
            if let Some(nt) = Self::convert_proc_entry(p) {
                procs.push(nt);
            }
        }
        let mut preq = Box::new(FgSetProcs::default());
        if !preq.fill(rule.id, &procs) {
            return Err("слишком длинный путь процесса".into());
        }
        port.set_rule_procs(&preq)?;

        let mut deny = Vec::new();
        for p in &rule.processes_deny {
            if let Some(nt) = Self::convert_proc_entry(p) {
                deny.push(nt);
            }
        }
        let mut dreq = Box::new(FgSetDenyProcs::default());
        if !dreq.fill(rule.id, &deny) {
            return Err("слишком длинный путь процесса".into());
        }
        port.set_rule_deny_procs(&dreq)?;
        Ok(())
    }

    /// Pushes the complete configuration to the driver. Rules are upserted by
    /// id (never clearing the table first, so there is no unprotected window).
    pub fn push_all(&mut self) -> Result<(), String> {
        self.last_sync_attempt = Some(Instant::now());
        if self.driver.is_none() {
            let now = Instant::now();
            if let Some(t) = self.last_connect_attempt {
                if now.duration_since(t) < Duration::from_millis(600) {
                    return Err("драйвер FileGuardFilter ещё не подключён".into());
                }
            }
            self.last_connect_attempt = Some(now);
            match DriverPort::connect() {
                Ok(p) => self.driver = Some(p),
                Err(e) => return Err(e),
            }
        }
        self.dev_map = build_device_map();
        let rules = self.storage.list_rules()?;
        let exceptions = self.storage.list_all_exceptions()?;
        let enabled = self.storage.settings().protection_enabled;
        let Some(port) = self.driver.as_ref() else {
            return Err("драйвер не подключён".into());
        };
        if let Err(e) = port.set_enabled(enabled) {
            self.driver = None;
            return Err(e);
        }
        // Per-object exceptions are rebuilt from scratch on every sync so
        // deleted rules/blacklisted processes never leave stale grants.
        if let Err(e) = port.clear_exceptions(0) {
            self.driver = None;
            return Err(format!("Очистка исключений доступа: {e}"));
        }
        let mut errors: Vec<String> = Vec::new();
        let mut transport_failed = false;
        for rule in &rules {
            if let Err(e) = Self::push_rule(port, rule) {
                if e.contains("HRESULT") || e.contains("NTSTATUS") {
                    // Transport failure: reconnect on the next attempt.
                    errors.push(format!("#{}: {e}", rule.id));
                    transport_failed = true;
                    break;
                }
                errors.push(format!("#{} «{}»: {e}", rule.id, rule.name));
            }
        }
        let mut lost = transport_failed;
        if !transport_failed {
            for (rule_id, proc_path, target) in &exceptions {
                let Some(nt_proc) = Self::convert_proc_entry(proc_path) else {
                    errors.push(format!("исключение #{}: не удалось преобразовать процесс «{}»", rule_id, proc_path));
                    continue;
                };
                let Some(nt_target) = dos_to_nt(target) else {
                    errors.push(format!("исключение #{}: не удалось преобразовать путь «{}»", rule_id, target));
                    continue;
                };
                let mut req = Box::new(FgAddException::default());
                if !req.fill(*rule_id, &nt_proc, &nt_target) {
                    errors.push(format!("исключение #{}: слишком длинный процесс или путь", rule_id));
                    continue;
                }
                if let Err(e) = port.add_exception(&req) {
                    if e.contains("HRESULT") {
                        errors.push(format!("исключение #{}: {e}", rule_id));
                        lost = true;
                        break;
                    }
                    errors.push(format!("исключение #{}: {e}", rule_id));
                }
            }
        }
        if lost {
            self.driver = None;
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    pub fn poll_events(&mut self) -> Result<usize, String> {
        let raw_events = {
            let port = self.driver.as_ref().ok_or_else(|| "драйвер не подключён".to_string())?;
            port.get_events(256)?.1
        };
        let now = now_ms();
        if raw_events.is_empty() {
            // Flush a pending flood-control summary when the quota window
            // rolls over even if there are no new driver events.
            let empty_names = HashMap::new();
            for log_record in eventlog::collect_access_records(now, &[], &empty_names, &mut self.access_flood) {
                eventlog::write(&log_record);
            }
            return Ok(0);
        }
        let mut records = Vec::with_capacity(raw_events.len());
        for ev in raw_events {
            let mut ts = filetime_to_unix_ms(ev.timestamp);
            if ts <= 0 || ts > now + 86_400_000 {
                ts = now;
            }
            let nt_path = ev.path_string();
            let nt_proc = ev.process_string();
            let path = nt_to_dos(&nt_path, &self.dev_map);
            let process = if nt_proc.is_empty() { String::new() } else { nt_to_dos(&nt_proc, &self.dev_map) };
            let user_sid = ev.user_sid_string().unwrap_or_default();
            let user_name = if user_sid.is_empty() {
                String::new()
            } else if let Some(name) = self.user_cache.get(&user_sid) {
                name.clone()
            } else {
                let name = crate::users::resolve_sid(&user_sid);
                self.user_cache.insert(user_sid.clone(), name.clone());
                name
            };
            records.push(EventRecord {
                id: 0,
                timestamp_ms: ts,
                pid: ev.process_id,
                tid: ev.thread_id,
                process,
                path,
                operation: ev.operation,
                access_mask: ev.access_mask,
                decision: ev.decision,
                reason: ev.reason,
                rule_id: ev.rule_id,
                rule_name: String::new(),
                flags: ev.flags,
                acknowledged: 0,
                user_name,
                user_sid,
            });
        }
        let inserted = self.storage.insert_events(&records)?;
        let rule_names: HashMap<u32, String> = if records.iter().any(|r| r.rule_id != 0) {
            self.storage
                .list_rules()?
                .into_iter()
                .map(|r| (r.id, r.name))
                .collect()
        } else {
            HashMap::new()
        };
        for log_record in eventlog::collect_access_records(now, &records, &rule_names, &mut self.access_flood) {
            eventlog::write(&log_record);
        }
        Ok(inserted)
    }

    fn maybe_prune(&mut self) {
        let due = self
            .last_prune
            .map(|t| t.elapsed() > Duration::from_secs(300))
            .unwrap_or(true);
        if !due {
            return;
        }
        self.last_prune = Some(Instant::now());
        let days = self.storage.settings().retention_days;
        let cutoff = retention_cutoff_ms(now_ms(), days);
        if let Err(e) = self.storage.prune_events(cutoff) {
            log_line(&format!("Очистка журнала событий: {e}"));
        }
        if let Err(e) = self.storage.prune_audit(cutoff) {
            log_line(&format!("Очистка журнала аудита: {e}"));
        }
        match eventlog::prune_older_than(cutoff) {
            Ok(0) => {}
            Ok(n) => log_line(&format!("Журнал событий Windows FileGuard: удалено старых записей: {n}")),
            Err(e) => log_line(&format!("Очистка журнала событий Windows: {e}")),
        }
    }

    /// One iteration of the background worker loop. Returns a message when
    /// the driver connection state changed.
    pub fn worker_tick(&mut self) -> Option<String> {
        let mut note = None;
        if self.driver.is_none() {
            match self.push_all() {
                Ok(()) => note = Some("Драйвер FileGuardFilter подключён, правила синхронизированы".to_string()),
                Err(_) => {
                    self.maybe_prune();
                    return None;
                }
            }
        }
        if let Err(e) = self.poll_events() {
            log_line(&format!("Опрос драйвера: {e}"));
            self.driver = None;
            return Some(format!("Связь с драйвером потеряна: {e}"));
        }
        // Periodically re-push configuration (picks up NIC/USB volume changes
        // and retries rules that previously failed to convert).
        let due = self
            .last_sync_attempt
            .map(|t| t.elapsed() > Duration::from_secs(10))
            .unwrap_or(true);
        if due {
            if let Err(e) = self.push_all() {
                if self.driver.is_some() {
                    log_line(&format!("Синхронизация правил: {e}"));
                }
            }
        }
        self.maybe_prune();
        note
    }

    /// Reads live counters from the driver (also used as a connectivity probe).
    pub fn driver_status(&mut self) -> DriverStatus {
        let Some(port) = self.driver.as_ref() else {
            return DriverStatus::default();
        };
        match port.stats() {
            Ok(r) => DriverStatus {
                connected: true,
                enabled: r.enabled != 0,
                rule_count: r.rule_count,
                proc_count: r.proc_count,
                dropped_events: r.dropped_events,
                total_allowed: r.total_allowed,
                total_blocked: r.total_blocked,
                events_pending: r.events_pending,
                abi_version: r.abi_version,
            },
            Err(_) => {
                self.driver = None;
                DriverStatus::default()
            }
        }
    }

    // ---- high-level operations used by the IPC layer ----------------------

    pub fn overview(&mut self) -> Result<Overview, String> {
        let driver = self.driver_status();
        let rules = self.storage.list_rules()?;
        let total_rules = rules.len() as u32;
        let enabled_rules = rules.iter().filter(|r| r.enabled).count() as u32;
        let protected_paths: u32 = rules.iter().map(|r| r.paths.len() as u32).sum();
        let (events_total, events_blocked, events_allowed) = self.storage.event_totals()?;
        let recent = self
            .storage
            .list_events(&EventFilter { limit: 12, ..Default::default() })?
            .0;
        let pending = self.storage.pending_confirmations()?;
        let settings = self.storage.settings();
        Ok(Overview {
            protection_enabled: settings.protection_enabled,
            driver,
            total_rules,
            enabled_rules,
            protected_paths,
            events_total,
            events_blocked,
            events_allowed,
            recent,
            pending,
        })
    }

    pub fn add_rule(&mut self, rule: Rule, user: &str) -> Result<Rule, String> {
        if self.storage.list_rules()?.len() >= FG_MAX_RULES as usize {
            return Err(format!("Достигнут предел в {FG_MAX_RULES} правил"));
        }
        let rule = normalize_rule(rule)?;
        self.ensure_exception_budget(None, rule.exceptions.len())?;
        let stored = self.storage.add_rule(rule)?;
        let sync = self.push_all();
        self.storage.add_audit(
            user,
            "Добавлено правило защиты",
            &format!("#{} «{}»: {}", stored.id, stored.name, rule_summary(&stored)),
        )?;
        eventlog::write(&eventlog::rule_created(now_ms(), &stored, user));
        if let Err(e) = sync {
            return Err(format!("Правило сохранено, но не применено в драйвере: {e}"));
        }
        Ok(stored)
    }

    pub fn update_rule(&mut self, rule: Rule, user: &str) -> Result<Rule, String> {
        if rule.id == 0 {
            return Err("Не указан идентификатор правила".into());
        }
        let rule = normalize_rule(rule)?;
        self.ensure_exception_budget(Some(rule.id), rule.exceptions.len())?;
        let stored = self.storage.update_rule(rule)?;
        let sync = self.push_all();
        self.storage.add_audit(
            user,
            "Изменено правило защиты",
            &format!("#{} «{}»: {}", stored.id, stored.name, rule_summary(&stored)),
        )?;
        eventlog::write(&eventlog::rule_updated(now_ms(), &stored, user));
        if let Err(e) = sync {
            return Err(format!("Правило сохранено, но не применено в драйвере: {e}"));
        }
        Ok(stored)
    }

    pub fn delete_rule(&mut self, id: u32, user: &str) -> Result<(), String> {
        let Some(rule) = self.storage.get_rule(id)? else {
            return Err("Правило не найдено".into());
        };
        self.storage.delete_rule(id)?;
        if let Some(port) = self.driver.as_ref() {
            let _ = port.delete_rule(id);
        }
        let sync = self.push_all();
        self.storage.add_audit(user, "Удалено правило защиты", &format!("#{} «{}»", id, rule.name))?;
        eventlog::write(&eventlog::rule_deleted(now_ms(), &rule, user));
        if let Err(e) = sync {
            return Err(format!("Правило удалено, но драйвер не синхронизирован: {e}"));
        }
        Ok(())
    }

    pub fn set_rule_enabled(&mut self, id: u32, enabled: bool, user: &str) -> Result<Rule, String> {
        let Some(rule) = self.storage.set_rule_enabled(id, enabled)? else {
            return Err("Правило не найдено".into());
        };
        let sync = self.push_all();
        self.storage.add_audit(
            user,
            if enabled { "Правило включено" } else { "Правило отключено" },
            &format!("#{} «{}»", rule.id, rule.name),
        )?;
        eventlog::write(&eventlog::rule_enabled_changed(now_ms(), &rule, enabled, user));
        if let Err(e) = sync {
            return Err(format!("Изменение сохранено, но не применено в драйвере: {e}"));
        }
        Ok(rule)
    }

    /// "Разрешить" in the notification window: lets the application access
    /// the rule's objects.
    ///  * modes 2/4/5: add to the allow list and remove from the explicit
    ///    deny list;
    ///  * mode 3 (deny listed): remove from the mode's deny list and from
    ///    the explicit deny list;
    ///  * mode 1 (deny all): impossible as a whole-rule grant; access is
    ///    opened per object via `allow_paths` (exceptions).
    pub fn allow_process(&mut self, rule_id: u32, process: &str, user: &str) -> Result<Rule, String> {
        let Some(mut rule) = self.storage.get_rule(rule_id)? else {
            return Err("Правило не найдено".into());
        };
        let p = process.trim().to_string();
        if p.is_empty() {
            return Err("Не указан процесс".into());
        }
        if rule.mode == FG_MODE_DENY_ALL {
            return Err("Правило «Запретить всем» не разрешает доступ ни одному процессу: измените правило или отключите его".into());
        }
        if rule.mode == FG_MODE_DENY_LISTED {
            rule.processes.retain(|x| !proc_entries_overlap(x, &p));
            rule.processes_deny.retain(|x| !proc_entries_overlap(x, &p));
        } else {
            rule.processes_deny.retain(|x| !proc_entries_overlap(x, &p));
            if !rule.processes.iter().any(|x| proc_entries_overlap(x, &p)) {
                if rule.processes.len() >= FG_MAX_PROC_PATHS {
                    return Err("Список процессов правила заполнен (максимум 16)".into());
                }
                rule.processes.push(p.clone());
            }
        }
        // Whole-rule access makes per-object exceptions redundant.
        rule.exceptions.retain(|ex| !proc_entries_overlap(&ex.process, &p));
        let rule = normalize_rule(rule)?;
        let stored = self.storage.update_rule(rule)?;
        // The user answered the prompt for this application: all pending
        // notifications of this rule raised by it are now handled.
        let _ = self.storage.ack_confirmations_for_process(rule_id, &p);
        let _ = self.storage.remove_exceptions_for_process(rule_id, &p)?;
        let sync = self.push_all();
        self.storage.add_audit(
            user,
            "Процесс добавлен в список разрешённых",
            &format!("#{} «{}»: {}", stored.id, stored.name, p),
        )?;
        eventlog::write(&eventlog::process_allowed(now_ms(), stored.id, &stored.name, &p, user));
        if let Err(e) = sync {
            return Err(format!("Изменение сохранено, но не применено в драйвере: {e}"));
        }
        Ok(stored)
    }

    /// "В чёрный список" in the notification window: puts the application on
    /// the rule's explicit deny list (denied with PROCESS_DENIED regardless
    /// of the rule mode) and removes it from the allow list. All pending
    /// prompts raised by the process for this rule are acknowledged.
    pub fn blacklist_process(&mut self, rule_id: u32, process: &str, user: &str) -> Result<Rule, String> {
        let Some(mut rule) = self.storage.get_rule(rule_id)? else {
            return Err("Правило не найдено".into());
        };
        let p = process.trim().to_string();
        if p.is_empty() {
            return Err("Не указан процесс".into());
        }
        if rule.mode == FG_MODE_DENY_ALL {
            return Err("Правило «Запретить всем» уже блокирует все процессы".into());
        }
        rule.processes.retain(|x| !proc_entries_overlap(x, &p));
        if !rule.processes_deny.iter().any(|x| proc_entries_overlap(x, &p)) {
            if rule.processes_deny.len() >= FG_MAX_PROC_PATHS {
                return Err("Чёрный список правила заполнен (максимум 16 процессов)".into());
            }
            rule.processes_deny.push(p.clone());
        }
        // Blacklisting the application revokes every per-object exception it
        // had for this rule; drop them before normalization (a denied process
        // may not keep exceptions).
        rule.exceptions.retain(|ex| !proc_entries_overlap(&ex.process, &p));
        let rule = normalize_rule(rule)?;
        let stored = self.storage.update_rule(rule)?;
        let _ = self.storage.ack_confirmations_for_process(rule_id, &p);
        let _ = self.storage.remove_exceptions_for_process(rule_id, &p)?;
        let sync = self.push_all();
        self.storage.add_audit(
            user,
            "Процесс добавлен в чёрный список правила",
            &format!("#{} «{}»: {}", stored.id, stored.name, p),
        )?;
        eventlog::write(&eventlog::process_blacklisted(now_ms(), stored.id, &stored.name, &p, user));
        if let Err(e) = sync {
            return Err(format!("Изменение сохранено, но не применено в драйвере: {e}"));
        }
        Ok(stored)
    }

    /// "Разрешить отмеченные" in the notification window: lets the
    /// application access the selected protected objects even though the
    /// rule's process lists / mode would deny it. Implemented as per-object
    /// exceptions `(rule, process, path)` in the driver; the rule itself and
    /// its lists are left untouched, so unchecked objects stay blocked.
    /// `ack_ids` are the pending confirmations resolved by the same click
    /// (checked ones were allowed, unchecked ones kept blocked).
    ///
    /// Privilege split (`elevated` = the calling GUI runs with an elevated
    /// administrator token):
    ///  * an administrator may allow any covered objects under any rule,
    ///    including "deny all" (where exceptions are the only way to open
    ///    access), as a deliberate policy override;
    ///  * a non-elevated user may only answer an "ask user" prompt: the rule
    ///    must be in ask mode, `ack_ids` must reference currently pending
    ///    confirmations of this rule and process, and every allowed object
    ///    must be one of the objects those prompts asked about. Plain
    ///    denials from blocking rules therefore cannot be unblocked by an
    ///    ordinary user.
    pub fn allow_paths(
        &mut self,
        rule_id: u32,
        process: &str,
        paths: &[String],
        ack_ids: &[i64],
        user: &str,
        elevated: bool,
    ) -> Result<AllowPathsResult, String> {
        let Some(parent) = self.storage.get_rule(rule_id)? else {
            return Err("Правило не найдено".into());
        };
        let p = process.trim().to_string();
        if p.is_empty() {
            return Err("Не указан процесс".into());
        }
        if !elevated {
            if parent.mode != FG_MODE_ASK {
                return Err("Разрешение доступа по этому правилу требует прав администратора".into());
            }
            if ack_ids.is_empty() {
                return Err(
                    "Без прав администратора доступ можно разрешить только в ответ на запрос подтверждения"
                        .into(),
                );
            }
        }
        let mut targets: Vec<String> = Vec::new();
        for raw in paths {
            let t = raw.trim().trim_matches('"').trim();
            if t.is_empty() {
                continue;
            }
            let norm = normalize_dos_path(t)?;
            if !rule_covers_path(&parent, &norm) {
                return Err(format!("Объект не входит в защищаемые пути правила #{rule_id}: {norm}"));
            }
            if !targets.iter().any(|x| x.eq_ignore_ascii_case(&norm)) {
                targets.push(norm);
            }
        }
        if targets.is_empty() {
            return Err("Не выбрано ни одного объекта для разрешения".into());
        }
        if targets.len() > 64 {
            return Err("За один раз можно разрешить не более 64 объектов".into());
        }
        if !elevated {
            // The objects must be exactly the ones the pending prompts asked
            // about for this process; nothing else can be pre-approved.
            let mut asked: Vec<String> = Vec::new();
            for id in ack_ids {
                let Some(ev) = self.storage.pending_confirmation(*id)? else {
                    return Err("Запрос подтверждения не найден или уже обработан".into());
                };
                if ev.rule_id != rule_id || !proc_entries_overlap(&ev.process, &p) {
                    return Err("Запрос подтверждения относится к другому правилу или процессу".into());
                }
                asked.push(normalize_dos_path(ev.path.trim().trim_matches('"'))?);
            }
            for t in &targets {
                if !asked.iter().any(|a| a.eq_ignore_ascii_case(t)) {
                    return Err(format!("Объект не запрашивался в подтверждении: {t}"));
                }
            }
        }
        let existing = self.storage.list_all_exceptions()?;
        let mut to_add: Vec<String> = Vec::new();
        for t in &targets {
            let has = existing.iter().any(|(rid, pr, pa)| {
                *rid == rule_id && proc_entries_overlap(pr, &p) && pa.eq_ignore_ascii_case(t)
            });
            if !has {
                to_add.push(t.clone());
            }
        }
        if existing.len() + to_add.len() > FG_MAX_EXCEPTIONS as usize {
            return Err(format!("Достигнут предел в {FG_MAX_EXCEPTIONS} исключений доступа"));
        }
        let mut added = 0u32;
        for t in &to_add {
            if self.storage.add_exception(rule_id, &p, t)? {
                added += 1;
            }
        }
        let mut acked = 0u32;
        for id in ack_ids {
            if self.storage.ack_confirmation(*id)? {
                acked += 1;
            }
        }
        let sync = self.push_all();
        self.storage.add_audit(
            user,
            "Разрешён доступ к выбранным объектам",
            &format!("#{} «{}»: {} — {}", rule_id, parent.name, p, targets.join("; ")),
        )?;
        eventlog::write(&eventlog::paths_allowed(
            now_ms(),
            rule_id,
            &parent.name,
            &p,
            &targets,
            added,
            acked,
            user,
            elevated,
        ));
        if let Err(e) = sync {
            return Err(format!("Изменение сохранено, но не применено в драйвере: {e}"));
        }
        Ok(AllowPathsResult {
            rule_id,
            process: p,
            paths: targets,
            added,
            acknowledged: acked,
        })
    }

    /// Acknowledges one event row (the "keep blocked" answer to a pending
    /// confirmation). Audit and event log entries are written only when the
    /// row was actually updated.
    pub fn ack_confirmation(&mut self, id: i64, user: &str) -> Result<bool, String> {
        let pending = self.storage.pending_confirmation(id)?;
        let changed = self.storage.ack_confirmation(id)?;
        if changed {
            let (rule_id, rule_name, process, path) = match &pending {
                Some(ev) => (ev.rule_id, ev.rule_name.as_str(), ev.process.as_str(), ev.path.as_str()),
                None => (0, "", "", ""),
            };
            let details = if pending.is_some() {
                format!("#{} «{}»: {} — {}", rule_id, rule_name, process, path)
            } else {
                format!("событие #{}", id)
            };
            self.storage.add_audit(user, "Отказ в доступе подтверждён", &details)?;
            eventlog::write(&eventlog::confirmation_acknowledged(
                now_ms(),
                id,
                rule_id,
                rule_name,
                process,
                path,
                user,
            ));
        }
        Ok(changed)
    }

    pub fn set_protection_enabled(&mut self, enabled: bool, user: &str) -> Result<DriverStatus, String> {
        self.storage.set_meta("protection_enabled", if enabled { "1" } else { "0" })?;
        let sync = self.push_all();
        self.storage.add_audit(
            user,
            if enabled { "Защита включена" } else { "Защита отключена" },
            "Глобальный переключатель защиты",
        )?;
        eventlog::write(&eventlog::protection_changed(now_ms(), enabled, user));
        if let Err(e) = sync {
            return Err(format!("Настройка сохранена, но не применена в драйвере: {e}"));
        }
        Ok(self.driver_status())
    }

    pub fn update_settings(&mut self, new_settings: Settings, user: &str) -> Result<Settings, String> {
        let previous = self.storage.settings();
        let retention = new_settings.retention_days.clamp(1, 3650);
        self.storage.set_meta("retention_days", &retention.to_string())?;
        let enabled = new_settings.protection_enabled;
        self.storage.set_meta("protection_enabled", if enabled { "1" } else { "0" })?;
        let sync = self.push_all();
        let saved = self.storage.settings();
        self.storage.add_audit(
            user,
            "Изменены настройки службы",
            &format!(
                "срок хранения журнала: {} дн., защита: {}",
                saved.retention_days,
                if saved.protection_enabled { "включена" } else { "отключена" }
            ),
        )?;
        eventlog::write(&eventlog::settings_changed(now_ms(), &previous, &saved, user));
        if let Err(e) = sync {
            return Err(format!("Настройки сохранены, но не применены в драйвере: {e}"));
        }
        Ok(saved)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(mode: u32, recursive: bool, paths: &[&str]) -> Rule {
        Rule {
            name: "Профиль".into(),
            mode,
            access_mask: FG_ACCESS_ALL,
            recursive,
            enabled: true,
            paths: paths.iter().map(|p| PathEntry::new(*p, "folder")).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn normalize_rule_validates_and_dedups_preconfigured_exceptions() {
        let mut r = rule(FG_MODE_ALLOW_LISTED, true, &[r"C:\Data"]);
        r.exceptions = vec![
            RuleException { process: "chrome.exe".into(), path: r"C:\Data".into() },
            RuleException {
                process: r"C:\Program Files\Google\Chrome\Application\chrome.exe".into(),
                path: r"C:\Data\Docs".into(),
            },
            // Same object + same application (bare vs full path) as the first.
            RuleException {
                process: r"C:\Program Files\Google\Chrome\Application\chrome.exe".into(),
                path: r"c:\data".into(),
            },
        ];
        let ok = normalize_rule(r).expect("valid profile");
        assert_eq!(ok.exceptions.len(), 2);
        assert_eq!(ok.exceptions[0].process, "chrome.exe");
        assert_eq!(ok.exceptions[0].path, r"C:\Data");
        assert_eq!(ok.exceptions[1].path, r"C:\Data\Docs");
    }

    #[test]
    fn normalize_rule_rejects_exceptions_outside_paths_or_for_denied_apps() {
        let mut r = rule(FG_MODE_ALLOW_LISTED, true, &[r"C:\Data"]);
        r.exceptions = vec![RuleException { process: "chrome.exe".into(), path: r"C:\Other".into() }];
        assert!(normalize_rule(r).unwrap_err().contains("вне защищаемых путей"));

        // Non-recursive rule covers only the exact folder (and its ADS).
        let mut r = rule(FG_MODE_ALLOW_LISTED, false, &[r"C:\Data"]);
        r.exceptions = vec![RuleException {
            process: "chrome.exe".into(),
            path: r"C:\Data\x.txt".into(),
        }];
        assert!(normalize_rule(r).unwrap_err().contains("вне защищаемых путей"));

        let mut r = rule(FG_MODE_ALLOW_LISTED, true, &[r"C:\Data"]);
        r.exceptions = vec![RuleException { process: "chrome.exe".into(), path: r"C:\Data".into() }];
        r.processes_deny = vec![r"C:\Tools\chrome.exe".into()];
        assert!(normalize_rule(r).unwrap_err().contains("чёрный список"));
    }

    #[test]
    fn normalize_rule_keeps_exceptions_in_deny_all_mode() {
        let mut r = rule(FG_MODE_DENY_ALL, true, &[r"C:\Data"]);
        r.exceptions = vec![RuleException { process: "chrome.exe".into(), path: r"C:\Data".into() }];
        let ok = normalize_rule(r).expect("deny-all rule");
        assert_eq!(ok.exceptions.len(), 1);
        assert_eq!(ok.exceptions[0].process, "chrome.exe");
    }

    #[test]
    fn normalize_rule_read_implies_directory_listing() {
        let mut r = rule(FG_MODE_DENY_ALL, true, &[r"C:\Data"]);
        r.access_mask = FG_ACCESS_READ;
        let ok = normalize_rule(r).expect("read-only rule");
        assert_eq!(ok.access_mask, FG_ACCESS_READ | FG_ACCESS_LIST_DIR);

        let mut r = rule(FG_MODE_DENY_ALL, true, &[r"C:\Data"]);
        r.access_mask = FG_ACCESS_WRITE;
        let ok = normalize_rule(r).expect("write-only rule");
        assert_eq!(ok.access_mask, FG_ACCESS_WRITE);
    }

    #[test]
    fn retention_cutoff_uses_days_and_clamps() {
        let day = 86_400_000i64;
        let now = 100 * day + 123;
        assert_eq!(retention_cutoff_ms(now, 1), now - day);
        assert_eq!(retention_cutoff_ms(now, 30), now - 30 * day);
        assert_eq!(retention_cutoff_ms(now, 0), now - day);
        assert_eq!(retention_cutoff_ms(now, -5), now - day);
        assert_eq!(retention_cutoff_ms(now, 999_999), now - 3650 * day);
    }
}
