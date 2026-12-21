//! SQLite storage: rules, access events (monitoring journal), audit log and
//! service metadata.

use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, params_from_iter, Connection, OptionalExtension, ToSql};
use fileguard_core::*;

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub struct Storage {
    conn: Mutex<Connection>,
}

fn map_err(e: rusqlite::Error) -> String {
    format!("Ошибка базы данных: {e}")
}

fn escape_like(s: &str) -> String {
    s.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_")
}

impl Storage {
    pub fn open(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("Не удалось создать каталог данных: {e}"))?;
        }
        let conn = Connection::open(path).map_err(map_err)?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=NORMAL;
             PRAGMA foreign_keys=ON;
             PRAGMA busy_timeout=5000;",
        )
        .map_err(map_err)?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS rules(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                mode INTEGER NOT NULL,
                access_mask INTEGER NOT NULL,
                recursive INTEGER NOT NULL DEFAULT 1,
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS rule_paths(
                rule_id INTEGER NOT NULL REFERENCES rules(id) ON DELETE CASCADE,
                ord INTEGER NOT NULL,
                path TEXT NOT NULL,
                kind TEXT NOT NULL DEFAULT 'folder',
                PRIMARY KEY(rule_id, ord)
            );
            CREATE TABLE IF NOT EXISTS rule_processes(
                rule_id INTEGER NOT NULL REFERENCES rules(id) ON DELETE CASCADE,
                ord INTEGER NOT NULL,
                process TEXT NOT NULL,
                PRIMARY KEY(rule_id, ord)
            );
            CREATE TABLE IF NOT EXISTS rule_deny_processes(
                rule_id INTEGER NOT NULL REFERENCES rules(id) ON DELETE CASCADE,
                ord INTEGER NOT NULL,
                process TEXT NOT NULL,
                PRIMARY KEY(rule_id, ord)
            );
            CREATE TABLE IF NOT EXISTS rule_exceptions(
                rule_id INTEGER NOT NULL REFERENCES rules(id) ON DELETE CASCADE,
                ord INTEGER NOT NULL,
                process TEXT NOT NULL,
                path TEXT NOT NULL,
                PRIMARY KEY(rule_id, ord)
            );
            CREATE TABLE IF NOT EXISTS events(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp_ms INTEGER NOT NULL,
                pid INTEGER NOT NULL,
                tid INTEGER NOT NULL,
                process TEXT NOT NULL,
                path TEXT NOT NULL,
                operation INTEGER NOT NULL,
                access_mask INTEGER NOT NULL,
                decision INTEGER NOT NULL,
                reason INTEGER NOT NULL,
                rule_id INTEGER NOT NULL,
                flags INTEGER NOT NULL DEFAULT 0,
                acknowledged INTEGER NOT NULL DEFAULT 0,
                user_name TEXT NOT NULL DEFAULT '',
                user_sid TEXT NOT NULL DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS idx_events_ts ON events(timestamp_ms);
            CREATE INDEX IF NOT EXISTS idx_events_decision ON events(decision);
            CREATE INDEX IF NOT EXISTS idx_events_rule ON events(rule_id);
            CREATE TABLE IF NOT EXISTS audit_log(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp_ms INTEGER NOT NULL,
                user TEXT NOT NULL,
                action TEXT NOT NULL,
                details TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(timestamp_ms);
            CREATE TABLE IF NOT EXISTS meta(
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );",
        )
        .map_err(map_err)?;
        // Migrate databases created before the acting-user columns existed.
        let event_cols: Vec<String> = {
            let mut stmt = conn.prepare("PRAGMA table_info(events)").map_err(map_err)?;
            let rows = stmt
                .query_map([], |r| r.get::<_, String>(1))
                .map_err(map_err)?
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(map_err)?;
            rows
        };
        if !event_cols.iter().any(|c| c == "user_name") {
            conn.execute_batch("ALTER TABLE events ADD COLUMN user_name TEXT NOT NULL DEFAULT '';")
                .map_err(map_err)?;
        }
        if !event_cols.iter().any(|c| c == "user_sid") {
            conn.execute_batch("ALTER TABLE events ADD COLUMN user_sid TEXT NOT NULL DEFAULT '';")
                .map_err(map_err)?;
        }
        let s = Storage { conn: Mutex::new(conn) };
        if s.get_meta("protection_enabled").is_none() {
            s.set_meta("protection_enabled", "1")?;
        }
        if s.get_meta("retention_days").is_none() {
            s.set_meta("retention_days", "30")?;
        }
        Ok(s)
    }

    // ---- meta --------------------------------------------------------------

    pub fn get_meta(&self, key: &str) -> Option<String> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.query_row("SELECT value FROM meta WHERE key = ?1", params![key], |r| r.get::<_, String>(0))
            .optional()
            .ok()
            .flatten()
    }

    pub fn set_meta(&self, key: &str, value: &str) -> Result<(), String> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO meta(key, value) VALUES(?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )
        .map_err(map_err)?;
        Ok(())
    }

    // ---- rules -------------------------------------------------------------

    fn read_rule_children(conn: &Connection, rule: &mut Rule) -> Result<(), String> {
        let mut pst = conn
            .prepare("SELECT path, kind FROM rule_paths WHERE rule_id = ?1 ORDER BY ord")
            .map_err(map_err)?;
        let paths = pst
            .query_map(params![rule.id], |r| {
                Ok(PathEntry { path: r.get::<_, String>(0)?, kind: r.get::<_, String>(1)? })
            })
            .map_err(map_err)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(map_err)?;
        rule.paths = paths;

        let mut sst = conn
            .prepare("SELECT process FROM rule_processes WHERE rule_id = ?1 ORDER BY ord")
            .map_err(map_err)?;
        let procs = sst
            .query_map(params![rule.id], |r| r.get::<_, String>(0))
            .map_err(map_err)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(map_err)?;
        rule.processes = procs;

        let mut dst = conn
            .prepare("SELECT process FROM rule_deny_processes WHERE rule_id = ?1 ORDER BY ord")
            .map_err(map_err)?;
        let deny = dst
            .query_map(params![rule.id], |r| r.get::<_, String>(0))
            .map_err(map_err)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(map_err)?;
        rule.processes_deny = deny;

        let mut est = conn
            .prepare("SELECT process, path FROM rule_exceptions WHERE rule_id = ?1 ORDER BY ord")
            .map_err(map_err)?;
        let exceptions = est
            .query_map(params![rule.id], |r| {
                Ok(RuleException { process: r.get::<_, String>(0)?, path: r.get::<_, String>(1)? })
            })
            .map_err(map_err)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(map_err)?;
        rule.exceptions = exceptions;
        Ok(())
    }

    pub fn list_rules(&self) -> Result<Vec<Rule>, String> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn
            .prepare("SELECT id, name, mode, access_mask, recursive, enabled, created_at, updated_at FROM rules ORDER BY id")
            .map_err(map_err)?;
        let mut rules = stmt
            .query_map([], |r| {
                Ok(Rule {
                    id: r.get::<_, i64>(0)? as u32,
                    name: r.get(1)?,
                    mode: r.get::<_, i64>(2)? as u32,
                    access_mask: r.get::<_, i64>(3)? as u32,
                    recursive: r.get::<_, i64>(4)? != 0,
                    enabled: r.get::<_, i64>(5)? != 0,
                    created_at: r.get(6)?,
                    updated_at: r.get(7)?,
                    paths: Vec::new(),
                    processes: Vec::new(),
                    processes_deny: Vec::new(),
                    exceptions: Vec::new(),
                })
            })
            .map_err(map_err)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(map_err)?;
        for rule in &mut rules {
            Self::read_rule_children(&conn, rule)?;
        }
        Ok(rules)
    }

    pub fn get_rule(&self, id: u32) -> Result<Option<Rule>, String> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut rule = conn
            .query_row(
                "SELECT id, name, mode, access_mask, recursive, enabled, created_at, updated_at FROM rules WHERE id = ?1",
                params![id],
                |r| {
                    Ok(Rule {
                        id: r.get::<_, i64>(0)? as u32,
                        name: r.get(1)?,
                        mode: r.get::<_, i64>(2)? as u32,
                        access_mask: r.get::<_, i64>(3)? as u32,
                        recursive: r.get::<_, i64>(4)? != 0,
                        enabled: r.get::<_, i64>(5)? != 0,
                        created_at: r.get(6)?,
                        updated_at: r.get(7)?,
                        paths: Vec::new(),
                        processes: Vec::new(),
                        processes_deny: Vec::new(),
                        exceptions: Vec::new(),
                    })
                },
            )
            .optional()
            .map_err(map_err)?;
        if let Some(r) = &mut rule {
            Self::read_rule_children(&conn, r)?;
        }
        Ok(rule)
    }

    fn write_rule_children(conn: &Connection, rule: &Rule) -> Result<(), String> {
        conn.execute("DELETE FROM rule_paths WHERE rule_id = ?1", params![rule.id]).map_err(map_err)?;
        conn.execute("DELETE FROM rule_processes WHERE rule_id = ?1", params![rule.id]).map_err(map_err)?;
        conn.execute("DELETE FROM rule_deny_processes WHERE rule_id = ?1", params![rule.id]).map_err(map_err)?;
        conn.execute("DELETE FROM rule_exceptions WHERE rule_id = ?1", params![rule.id]).map_err(map_err)?;
        for (i, p) in rule.paths.iter().enumerate() {
            conn.execute(
                "INSERT INTO rule_paths(rule_id, ord, path, kind) VALUES(?1, ?2, ?3, ?4)",
                params![rule.id, i as i64, p.path, p.kind],
            )
            .map_err(map_err)?;
        }
        for (i, p) in rule.processes.iter().enumerate() {
            conn.execute(
                "INSERT INTO rule_processes(rule_id, ord, process) VALUES(?1, ?2, ?3)",
                params![rule.id, i as i64, p],
            )
            .map_err(map_err)?;
        }
        for (i, p) in rule.processes_deny.iter().enumerate() {
            conn.execute(
                "INSERT INTO rule_deny_processes(rule_id, ord, process) VALUES(?1, ?2, ?3)",
                params![rule.id, i as i64, p],
            )
            .map_err(map_err)?;
        }
        for (i, e) in rule.exceptions.iter().enumerate() {
            conn.execute(
                "INSERT INTO rule_exceptions(rule_id, ord, process, path) VALUES(?1, ?2, ?3, ?4)",
                params![rule.id, i as i64, e.process, e.path],
            )
            .map_err(map_err)?;
        }
        Ok(())
    }

    /// Inserts a validated rule (fields `id`, `created_at`, `updated_at` are
    /// assigned by storage). Returns the stored rule.
    pub fn add_rule(&self, mut rule: Rule) -> Result<Rule, String> {
        let now = now_ms();
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction().map_err(map_err)?;
        tx.execute(
            "INSERT INTO rules(name, mode, access_mask, recursive, enabled, created_at, updated_at)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                rule.name,
                rule.mode as i64,
                rule.access_mask as i64,
                rule.recursive as i64,
                rule.enabled as i64,
                now,
                now
            ],
        )
        .map_err(map_err)?;
        rule.id = tx.last_insert_rowid() as u32;
        rule.created_at = now;
        rule.updated_at = now;
        Self::write_rule_children(&tx, &rule)?;
        tx.commit().map_err(map_err)?;
        Ok(rule)
    }

    /// Replaces an existing rule. Returns the stored rule.
    pub fn update_rule(&self, mut rule: Rule) -> Result<Rule, String> {
        let now = now_ms();
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction().map_err(map_err)?;
        let changed = tx
            .execute(
                "UPDATE rules SET name = ?1, mode = ?2, access_mask = ?3, recursive = ?4, enabled = ?5, updated_at = ?6 WHERE id = ?7",
                params![
                    rule.name,
                    rule.mode as i64,
                    rule.access_mask as i64,
                    rule.recursive as i64,
                    rule.enabled as i64,
                    now,
                    rule.id
                ],
            )
            .map_err(map_err)?;
        if changed == 0 {
            return Err("Правило не найдено".into());
        }
        rule.updated_at = now;
        rule.created_at = tx
            .query_row("SELECT created_at FROM rules WHERE id = ?1", params![rule.id], |r| r.get::<_, i64>(0))
            .map_err(map_err)?;
        Self::write_rule_children(&tx, &rule)?;
        tx.commit().map_err(map_err)?;
        Ok(rule)
    }

    pub fn delete_rule(&self, id: u32) -> Result<bool, String> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        // Foreign keys cascade, but delete explicitly as well so cleanup does
        // not depend on the connection pragma.
        conn.execute("DELETE FROM rule_exceptions WHERE rule_id = ?1", params![id])
            .map_err(map_err)?;
        let n = conn.execute("DELETE FROM rules WHERE id = ?1", params![id]).map_err(map_err)?;
        // Also drop pending confirmations that reference the deleted rule.
        conn.execute("DELETE FROM events WHERE rule_id = ?1 AND flags & 1 != 0 AND acknowledged = 0", params![id])
            .map_err(map_err)?;
        Ok(n > 0)
    }

    // ---- per-object access exceptions (notification window) ----------------

    /// All exceptions as `(rule_id, process, path)`, ordered by rule and
    /// insertion order. Pushed wholesale to the driver.
    pub fn list_all_exceptions(&self) -> Result<Vec<(u32, String, String)>, String> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn
            .prepare("SELECT rule_id, process, path FROM rule_exceptions ORDER BY rule_id, ord")
            .map_err(map_err)?;
        let rows = stmt
            .query_map([], |r| {
                Ok((r.get::<_, i64>(0)? as u32, r.get::<_, String>(1)?, r.get::<_, String>(2)?))
            })
            .map_err(map_err)?;
        rows.collect::<rusqlite::Result<Vec<_>>>().map_err(map_err)
    }

    /// Adds a `(rule, process, path)` exception. Returns `true` when a new
    /// row was inserted, `false` when an equivalent row already existed
    /// (case-insensitive process/path match).
    pub fn add_exception(&self, rule_id: u32, process: &str, path: &str) -> Result<bool, String> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let exists: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM rule_exceptions
                 WHERE rule_id = ?1 AND lower(process) = lower(?2) AND lower(path) = lower(?3)",
                params![rule_id as i64, process, path],
                |r| r.get(0),
            )
            .map_err(map_err)?;
        if exists > 0 {
            return Ok(false);
        }
        let ord: i64 = conn
            .query_row(
                "SELECT COALESCE(MAX(ord), -1) + 1 FROM rule_exceptions WHERE rule_id = ?1",
                params![rule_id as i64],
                |r| r.get(0),
            )
            .map_err(map_err)?;
        conn.execute(
            "INSERT INTO rule_exceptions(rule_id, ord, process, path) VALUES(?1, ?2, ?3, ?4)",
            params![rule_id as i64, ord, process, path],
        )
        .map_err(map_err)?;
        Ok(true)
    }

    /// Removes every exception of `rule_id` that refers to `process` (full
    /// path or bare executable name, symmetric match like process lists).
    pub fn remove_exceptions_for_process(&self, rule_id: u32, process: &str) -> Result<usize, String> {
        let p = process.trim();
        if p.is_empty() {
            return Ok(0);
        }
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let rows: Vec<(i64, String)> = {
            let mut stmt = conn
                .prepare("SELECT ord, process FROM rule_exceptions WHERE rule_id = ?1")
                .map_err(map_err)?;
            let mapped = stmt
                .query_map(params![rule_id as i64], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))
                .map_err(map_err)?;
            mapped.collect::<rusqlite::Result<Vec<_>>>().map_err(map_err)?
        };
        let mut removed = 0usize;
        for (ord, entry) in rows {
            if crate::state::proc_entries_overlap(&entry, p) {
                conn.execute(
                    "DELETE FROM rule_exceptions WHERE rule_id = ?1 AND ord = ?2",
                    params![rule_id as i64, ord],
                )
                .map_err(map_err)?;
                removed += 1;
            }
        }
        Ok(removed)
    }

    pub fn set_rule_enabled(&self, id: u32, enabled: bool) -> Result<Option<Rule>, String> {
        {
            let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
            conn.execute(
                "UPDATE rules SET enabled = ?1, updated_at = ?2 WHERE id = ?3",
                params![enabled as i64, now_ms(), id],
            )
            .map_err(map_err)?;
        }
        self.get_rule(id)
    }

    pub fn add_rule_process(&self, id: u32, process: &str) -> Result<Option<Rule>, String> {
        let Some(mut rule) = self.get_rule(id)? else {
            return Ok(None);
        };
        let p = process.trim().to_string();
        if p.is_empty() {
            return Err("Не указан процесс".into());
        }
        if !rule.processes.iter().any(|x| x.eq_ignore_ascii_case(&p)) {
            if rule.processes.len() >= 16 {
                return Err("Список процессов правила заполнен (максимум 16)".into());
            }
            rule.processes.push(p);
            rule = self.update_rule(rule)?;
        }
        Ok(Some(rule))
    }

    // ---- events ------------------------------------------------------------

    pub fn insert_events(&self, events: &[EventRecord]) -> Result<usize, String> {
        if events.is_empty() {
            return Ok(0);
        }
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction().map_err(map_err)?;
        {
            let mut stmt = tx
                .prepare(
                    "INSERT INTO events(timestamp_ms, pid, tid, process, path, operation, access_mask, decision, reason, rule_id, flags, acknowledged, user_name, user_sid)
                     VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 0, ?12, ?13)",
                )
                .map_err(map_err)?;
            for e in events {
                stmt.execute(params![
                    e.timestamp_ms,
                    e.pid as i64,
                    e.tid as i64,
                    e.process,
                    e.path,
                    e.operation as i64,
                    e.access_mask as i64,
                    e.decision as i64,
                    e.reason as i64,
                    e.rule_id as i64,
                    e.flags as i64,
                    e.user_name,
                    e.user_sid
                ])
                .map_err(map_err)?;
            }
        }
        tx.commit().map_err(map_err)?;
        Ok(events.len())
    }

    fn event_select() -> &'static str {
        "SELECT e.id, e.timestamp_ms, e.pid, e.tid, e.process, e.path, e.operation, e.access_mask,
                e.decision, e.reason, e.rule_id, e.flags, e.acknowledged, COALESCE(r.name, ''),
                e.user_name, e.user_sid
         FROM events e LEFT JOIN rules r ON r.id = e.rule_id"
    }

    fn map_event(r: &rusqlite::Row<'_>) -> rusqlite::Result<EventRecord> {
        Ok(EventRecord {
            id: r.get(0)?,
            timestamp_ms: r.get(1)?,
            pid: r.get::<_, i64>(2)? as u32,
            tid: r.get::<_, i64>(3)? as u32,
            process: r.get(4)?,
            path: r.get(5)?,
            operation: r.get::<_, i64>(6)? as u32,
            access_mask: r.get::<_, i64>(7)? as u32,
            decision: r.get::<_, i64>(8)? as u32,
            reason: r.get::<_, i64>(9)? as u32,
            rule_id: r.get::<_, i64>(10)? as u32,
            flags: r.get::<_, i64>(11)? as u32,
            acknowledged: r.get::<_, i64>(12)? as u32,
            rule_name: r.get(13)?,
            user_name: r.get(14)?,
            user_sid: r.get(15)?,
        })
    }

    fn event_filter_sql(f: &EventFilter) -> (String, Vec<Box<dyn ToSql>>) {
        let mut clauses: Vec<String> = Vec::new();
        let mut args: Vec<Box<dyn ToSql>> = Vec::new();
        if let Some(from) = f.from_ms {
            clauses.push("e.timestamp_ms >= ?".into());
            args.push(Box::new(from));
        }
        if let Some(to) = f.to_ms {
            clauses.push("e.timestamp_ms <= ?".into());
            args.push(Box::new(to));
        }
        if let Some(p) = f.process.as_ref().filter(|s| !s.trim().is_empty()) {
            clauses.push("e.process LIKE ? ESCAPE '\\'".into());
            args.push(Box::new(format!("%{}%", escape_like(p.trim()))));
        }
        if let Some(p) = f.path.as_ref().filter(|s| !s.trim().is_empty()) {
            clauses.push("e.path LIKE ? ESCAPE '\\'".into());
            args.push(Box::new(format!("%{}%", escape_like(p.trim()))));
        }
        if let Some(u) = f.user.as_ref().filter(|s| !s.trim().is_empty()) {
            clauses.push("(e.user_name LIKE ? ESCAPE '\\' OR e.user_sid LIKE ? ESCAPE '\\')".into());
            let pat = format!("%{}%", escape_like(u.trim()));
            args.push(Box::new(pat.clone()));
            args.push(Box::new(pat));
        }
        if let Some(op) = f.operation {
            clauses.push("e.operation = ?".into());
            args.push(Box::new(op as i64));
        }
        if let Some(d) = f.decision {
            clauses.push("e.decision = ?".into());
            args.push(Box::new(d as i64));
        }
        if let Some(rid) = f.rule_id {
            clauses.push("e.rule_id = ?".into());
            args.push(Box::new(rid as i64));
        }
        if f.only_confirmations {
            clauses.push("(e.flags & 1) != 0".into());
        }
        if f.unacknowledged {
            clauses.push("e.acknowledged = 0".into());
        }
        let sql = if clauses.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", clauses.join(" AND "))
        };
        (sql, args)
    }

    pub fn list_events(&self, f: &EventFilter) -> Result<(Vec<EventRecord>, i64), String> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let (where_sql, args) = Self::event_filter_sql(f);
        let total: i64 = conn
            .query_row(&format!("SELECT COUNT(*) FROM events e{where_sql}"), params_from_iter(args.iter().map(|b| b.as_ref())), |r| r.get(0))
            .map_err(map_err)?;
        let limit = if f.limit <= 0 { 100 } else { f.limit.min(5000) };
        let offset = f.offset.max(0);
        let mut args2 = args;
        args2.push(Box::new(limit));
        args2.push(Box::new(offset));
        let sql = format!(
            "{} {} ORDER BY e.id DESC LIMIT ? OFFSET ?",
            Self::event_select(),
            where_sql
        );
        let mut stmt = conn.prepare(&sql).map_err(map_err)?;
        let events = stmt
            .query_map(params_from_iter(args2.iter().map(|b| b.as_ref())), |r| Self::map_event(r))
            .map_err(map_err)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(map_err)?;
        Ok((events, total))
    }

    pub fn pending_confirmations(&self) -> Result<Vec<EventRecord>, String> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let sql = format!(
            "{} WHERE (e.flags & 1) != 0 AND e.acknowledged = 0 AND e.rule_id IN (SELECT id FROM rules) ORDER BY e.id ASC LIMIT 32",
            Self::event_select()
        );
        let mut stmt = conn.prepare(&sql).map_err(map_err)?;
        let events = stmt
            .query_map([], |r| Self::map_event(r))
            .map_err(map_err)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(map_err)?;
        Ok(events)
    }

    /// Returns a still-pending "ask user" confirmation by event id, if the
    /// event is still pending and its rule still exists.
    pub fn pending_confirmation(&self, id: i64) -> Result<Option<EventRecord>, String> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let sql = format!(
            "{} WHERE e.id = ?1 AND (e.flags & 1) != 0 AND e.acknowledged = 0 AND e.rule_id IN (SELECT id FROM rules)",
            Self::event_select()
        );
        let mut stmt = conn.prepare(&sql).map_err(map_err)?;
        let mut rows = stmt
            .query_map(params![id], |r| Self::map_event(r))
            .map_err(map_err)?;
        match rows.next() {
            Some(row) => Ok(Some(row.map_err(map_err)?)),
            None => Ok(None),
        }
    }

    /// Marks pending "ask user" notifications of `rule_id` for the given
    /// process as handled (used after the process was added to the rule's
    /// list so the prompts disappear from the pending queue).
    pub fn ack_confirmations_for_process(&self, rule_id: u32, process: &str) -> Result<usize, String> {
        let p = process.trim();
        if p.is_empty() {
            return Ok(0);
        }
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let n = if p.contains('\\') || p.contains('/') {
            conn.execute(
                "UPDATE events SET acknowledged = 1
                 WHERE rule_id = ?1 AND (flags & 1) != 0 AND acknowledged = 0 AND lower(process) = lower(?2)",
                params![rule_id as i64, p],
            )
        } else {
            conn.execute(
                "UPDATE events SET acknowledged = 1
                 WHERE rule_id = ?1 AND (flags & 1) != 0 AND acknowledged = 0
                   AND (lower(process) = lower(?2) OR lower(process) LIKE '%\\' || lower(?2))",
                params![rule_id as i64, p],
            )
        }
        .map_err(map_err)?;
        Ok(n)
    }

    pub fn ack_confirmation(&self, id: i64) -> Result<bool, String> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let n = conn.execute("UPDATE events SET acknowledged = 1 WHERE id = ?1", params![id]).map_err(map_err)?;
        Ok(n > 0)
    }

    // ---- statistics --------------------------------------------------------

    fn stats_where(f: &StatsFilter) -> (String, Vec<Box<dyn ToSql>>) {
        let mut clauses: Vec<String> = Vec::new();
        let mut args: Vec<Box<dyn ToSql>> = Vec::new();
        if let Some(from) = f.from_ms {
            clauses.push("e.timestamp_ms >= ?".into());
            args.push(Box::new(from));
        }
        if let Some(to) = f.to_ms {
            clauses.push("e.timestamp_ms <= ?".into());
            args.push(Box::new(to));
        }
        if let Some(r) = f.rule_id {
            clauses.push("e.rule_id = ?".into());
            args.push(Box::new(r as i64));
        }
        if let Some(o) = f.operation {
            clauses.push("e.operation = ?".into());
            args.push(Box::new(o as i64));
        }
        if let Some(d) = f.decision {
            clauses.push("e.decision = ?".into());
            args.push(Box::new(d as i64));
        }
        let sql = if clauses.is_empty() { String::new() } else { format!(" WHERE {}", clauses.join(" AND ")) };
        (sql, args)
    }

    fn group_counts(conn: &Connection, sql: &str, args: &[&dyn ToSql]) -> Result<Vec<NameCount>, String> {
        let mut stmt = conn.prepare(sql).map_err(map_err)?;
        let rows = stmt
            .query_map(params_from_iter(args.iter().copied()), |r| {
                Ok(NameCount { name: r.get::<_, String>(0)?, count: r.get::<_, i64>(1)? })
            })
            .map_err(map_err)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(map_err)?;
        Ok(rows)
    }

    pub fn stats(&self, f: &StatsFilter) -> Result<StatsResult, String> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let (where_sql, args) = Self::stats_where(f);
        let bound: Vec<&dyn ToSql> = args.iter().map(|b| b.as_ref()).collect();
        let mut res = StatsResult::default();
        let (total, allowed, blocked): (i64, i64, i64) = conn
            .query_row(
                &format!(
                    "SELECT COUNT(*),
                            COALESCE(SUM(CASE WHEN e.decision = 0 THEN 1 ELSE 0 END), 0),
                            COALESCE(SUM(CASE WHEN e.decision = 1 THEN 1 ELSE 0 END), 0)
                     FROM events e{}",
                    where_sql
                ),
                params_from_iter(bound.iter().copied()),
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .map_err(map_err)?;
        res.total = total;
        res.allowed = allowed;
        res.blocked = blocked;

        let cond = where_sql.strip_prefix(" WHERE ").unwrap_or("");
        let base_where = if cond.is_empty() { String::new() } else { format!(" AND {cond}") };
        let q = |select_expr: &str, group_by: &str, limit: usize| -> Result<Vec<NameCount>, String> {
            let sql = format!(
                "SELECT {select_expr}, COUNT(*) FROM events e LEFT JOIN rules r ON r.id = e.rule_id WHERE 1=1{base_where} GROUP BY {group_by} ORDER BY 2 DESC LIMIT {limit}"
            );
            Self::group_counts(&conn, &sql, &bound)
        };

        res.by_operation = q("CAST(e.operation AS TEXT)", "e.operation", 16)?;
        res.by_reason = q("CAST(e.reason AS TEXT)", "e.reason", 16)?;
        res.by_rule = q("COALESCE(r.name, 'Правило #' || e.rule_id)", "e.rule_id", 12)?;
        let proc_expr = "CASE WHEN e.process = '' THEN '(неизвестно)' ELSE e.process END";
        res.by_process = q(proc_expr, proc_expr, 12)?;
        let user_expr = "CASE WHEN e.user_name = '' THEN '(не определён)' ELSE e.user_name END";
        res.by_user = q(user_expr, user_expr, 12)?;
        res.by_path = q("e.path", "e.path", 12)?;

        let day_sql = format!(
            "SELECT strftime('%Y-%m-%d', e.timestamp_ms / 1000, 'unixepoch', 'localtime') AS day,
                    COALESCE(SUM(CASE WHEN e.decision = 0 THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN e.decision = 1 THEN 1 ELSE 0 END), 0)
             FROM events e WHERE 1=1{base_where} GROUP BY day ORDER BY day"
        );
        let mut dstmt = conn.prepare(&day_sql).map_err(map_err)?;
        res.by_day = dstmt
            .query_map(params_from_iter(bound.iter().copied()), |r| {
                Ok(DayCount { day: r.get::<_, Option<String>>(0)?.unwrap_or_default(), allowed: r.get(1)?, blocked: r.get(2)? })
            })
            .map_err(map_err)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(map_err)?;
        Ok(res)
    }

    // ---- audit -------------------------------------------------------------

    pub fn add_audit(&self, user: &str, action: &str, details: &str) -> Result<(), String> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO audit_log(timestamp_ms, user, action, details) VALUES(?1, ?2, ?3, ?4)",
            params![now_ms(), user, action, details],
        )
        .map_err(map_err)?;
        Ok(())
    }

    pub fn list_audit(&self, limit: i64) -> Result<Vec<AuditEntry>, String> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let limit = if limit <= 0 { 200 } else { limit.min(2000) };
        let mut stmt = conn
            .prepare("SELECT id, timestamp_ms, user, action, details FROM audit_log ORDER BY id DESC LIMIT ?1")
            .map_err(map_err)?;
        let rows = stmt
            .query_map(params![limit], |r| {
                Ok(AuditEntry {
                    id: r.get(0)?,
                    timestamp_ms: r.get(1)?,
                    user: r.get(2)?,
                    action: r.get(3)?,
                    details: r.get(4)?,
                })
            })
            .map_err(map_err)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(map_err)?;
        Ok(rows)
    }

    // ---- misc --------------------------------------------------------------

    pub fn event_totals(&self) -> Result<(i64, i64, i64), String> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.query_row(
            "SELECT COUNT(*),
                    COALESCE(SUM(CASE WHEN decision = 1 THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN decision = 0 THEN 1 ELSE 0 END), 0)
             FROM events",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(map_err)
    }

    pub fn prune_events(&self, older_than_ms: i64) -> Result<usize, String> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute("DELETE FROM events WHERE timestamp_ms < ?1", params![older_than_ms]).map_err(map_err)
    }

    pub fn prune_audit(&self, older_than_ms: i64) -> Result<usize, String> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute("DELETE FROM audit_log WHERE timestamp_ms < ?1", params![older_than_ms]).map_err(map_err)
    }

    pub fn settings(&self) -> Settings {
        let enabled = self.get_meta("protection_enabled").map(|v| v != "0").unwrap_or(true);
        let retention = self
            .get_meta("retention_days")
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(30)
            .clamp(1, 3650);
        Settings { protection_enabled: enabled, retention_days: retention }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_ID: AtomicU64 = AtomicU64::new(0);

    struct TempDb {
        path: PathBuf,
    }

    impl TempDb {
        fn new() -> Self {
            let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
            let path = std::env::temp_dir().join(format!(
                "fileguard-storage-test-{}-{id}.db",
                std::process::id()
            ));
            Self { path }
        }

        fn open(&self) -> Storage {
            Storage::open(&self.path).expect("open temp db")
        }
    }

    impl Drop for TempDb {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
            for suffix in ["-wal", "-shm"] {
                let mut name = self.path.clone().into_os_string();
                name.push(suffix);
                let _ = std::fs::remove_file(PathBuf::from(name));
            }
        }
    }

    #[test]
    fn prune_events_and_audit_respects_cutoff() {
        let tmp = TempDb::new();
        let storage = tmp.open();
        let mk = |ts: i64| fileguard_core::EventRecord { timestamp_ms: ts, ..Default::default() };
        assert_eq!(
            storage.insert_events(&[mk(1_000), mk(5_000), mk(5_001), mk(9_000)]).unwrap(),
            4
        );
        {
            let conn = storage.conn.lock().unwrap();
            for (ts, action) in [(1_000, "old"), (5_000, "boundary"), (9_000, "new")] {
                conn.execute(
                    "INSERT INTO audit_log(timestamp_ms, user, action, details) VALUES(?1, 'u', ?2, '')",
                    params![ts, action],
                )
                .unwrap();
            }
        }

        let cutoff = 5_000;
        assert_eq!(storage.prune_events(cutoff).unwrap(), 1);
        assert_eq!(storage.prune_audit(cutoff).unwrap(), 1);

        // Rows exactly at the cutoff stay; only strictly older rows are removed.
        let (events, total) = storage
            .list_events(&EventFilter { limit: 100, ..Default::default() })
            .unwrap();
        assert_eq!(total, 3);
        assert_eq!(events.len(), 3);
        assert!(events.iter().all(|e| e.timestamp_ms >= cutoff));
        let audit = storage.list_audit(100).unwrap();
        assert_eq!(audit.len(), 2);
        assert!(audit.iter().all(|a| a.timestamp_ms >= cutoff));

        // A second pass is a no-op.
        assert_eq!(storage.prune_events(cutoff).unwrap(), 0);
        assert_eq!(storage.prune_audit(cutoff).unwrap(), 0);
    }
}
