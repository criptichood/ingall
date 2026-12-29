use chrono::Utc;
use ingall_core::{
    AppIdentity, BlockedEvent, DaemonSettings, Direction, Protocol, Rule, RuleAction,
    RuleJournalEntry, RuleMatch, RuleScope, RuleSource, UsageHourly,
};
use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;
use thiserror::Error;

const SCHEMA_VERSION: i32 = 1;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("record not found: {0}")]
    NotFound(String),
}

pub struct Storage {
    conn: Connection,
}

impl Storage {
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self, StorageError> {
        let conn = Connection::open(path)?;
        let mut storage = Self { conn };
        storage.init()?;
        Ok(storage)
    }

    pub fn open_in_memory() -> Result<Self, StorageError> {
        let conn = Connection::open_in_memory()?;
        let mut storage = Self { conn };
        storage.init()?;
        Ok(storage)
    }

    fn init(&mut self) -> Result<(), StorageError> {
        self.conn.pragma_update(None, "journal_mode", "WAL")?;
        self.conn.pragma_update(None, "synchronous", "NORMAL")?;
        self.conn.pragma_update(None, "foreign_keys", "ON")?;

        let version: i32 = self
            .conn
            .pragma_query_value(None, "user_version", |row| row.get(0))?;

        if version < SCHEMA_VERSION {
            let tx = self.conn.transaction()?;
            tx.execute_batch(
                r#"
                CREATE TABLE IF NOT EXISTS app_identity (
                    app_id TEXT PRIMARY KEY,
                    canonical_path TEXT NOT NULL,
                    bundle_id TEXT,
                    code_requirement TEXT,
                    signer TEXT,
                    package_id TEXT,
                    last_seen_ts INTEGER NOT NULL,
                    record_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS rule (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    enabled INTEGER NOT NULL,
                    priority INTEGER NOT NULL,
                    scope TEXT NOT NULL,
                    action TEXT NOT NULL,
                    direction TEXT NOT NULL,
                    match_json TEXT NOT NULL,
                    source TEXT NOT NULL,
                    created_ts INTEGER NOT NULL,
                    updated_ts INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS usage_hourly (
                    bucket_ts INTEGER NOT NULL,
                    app_id TEXT NOT NULL,
                    app_name TEXT NOT NULL,
                    proto TEXT NOT NULL,
                    bytes_in INTEGER NOT NULL,
                    bytes_out INTEGER NOT NULL,
                    PRIMARY KEY (bucket_ts, app_id, proto)
                );
                CREATE INDEX IF NOT EXISTS idx_usage_hourly_ts ON usage_hourly(bucket_ts);

                CREATE TABLE IF NOT EXISTS blocked_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts_ms INTEGER NOT NULL,
                    flow_id TEXT,
                    direction TEXT NOT NULL,
                    pid INTEGER NOT NULL,
                    ppid INTEGER NOT NULL,
                    app_id TEXT,
                    app_name TEXT NOT NULL,
                    binary_path TEXT NOT NULL,
                    binary_hash TEXT,
                    signer TEXT,
                    dest_host TEXT,
                    dest_ip TEXT NOT NULL,
                    dest_port INTEGER NOT NULL,
                    proto TEXT NOT NULL,
                    country TEXT,
                    rule_id TEXT,
                    rule_snapshot_json TEXT,
                    severity TEXT NOT NULL,
                    bytes INTEGER,
                    packets INTEGER NOT NULL DEFAULT 1,
                    dedup_count INTEGER NOT NULL DEFAULT 1,
                    first_ts_ms INTEGER,
                    last_ts_ms INTEGER
                );
                CREATE INDEX IF NOT EXISTS idx_blocked_events_ts ON blocked_events(ts_ms DESC);

                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value_json TEXT NOT NULL,
                    updated_ts INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS rule_journal (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts_ms INTEGER NOT NULL,
                    operation TEXT NOT NULL,
                    target_id TEXT NOT NULL,
                    before_json TEXT,
                    after_json TEXT
                );
                "#,
            )?;
            tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
            tx.commit()?;
        }

        Ok(())
    }

    pub fn get_settings(&self) -> Result<DaemonSettings, StorageError> {
        let raw: Option<String> = self
            .conn
            .query_row(
                "SELECT value_json FROM settings WHERE key = 'daemon_settings'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        match raw {
            Some(json) => Ok(serde_json::from_str(&json)?),
            None => Ok(DaemonSettings::default()),
        }
    }

    pub fn save_settings(&self, settings: &DaemonSettings) -> Result<(), StorageError> {
        let json = serde_json::to_string(settings)?;
        let now = Utc::now().timestamp();
        self.conn.execute(
            "INSERT INTO settings (key, value_json, updated_ts) VALUES ('daemon_settings', ?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_ts = excluded.updated_ts",
            params![json, now],
        )?;
        Ok(())
    }

    pub fn upsert_app(&self, app: &AppIdentity) -> Result<(), StorageError> {
        let json = serde_json::to_string(app)?;
        self.conn.execute(
            "INSERT INTO app_identity (app_id, canonical_path, bundle_id, code_requirement, signer, package_id, last_seen_ts, record_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(app_id) DO UPDATE SET
                canonical_path = excluded.canonical_path,
                bundle_id = excluded.bundle_id,
                code_requirement = excluded.code_requirement,
                signer = excluded.signer,
                package_id = excluded.package_id,
                last_seen_ts = excluded.last_seen_ts,
                record_json = excluded.record_json",
            params![
                app.app_id,
                app.canonical_path,
                app.bundle_id,
                app.code_requirement,
                app.signer,
                app.package_id,
                app.last_seen_ts,
                json
            ],
        )?;
        Ok(())
    }

    pub fn list_apps(&self) -> Result<Vec<AppIdentity>, StorageError> {
        let mut stmt = self
            .conn
            .prepare("SELECT record_json FROM app_identity ORDER BY last_seen_ts DESC")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(&r?)?);
        }
        Ok(out)
    }

    pub fn set_app_isolation(
        &self,
        app_id: &str,
        isolated: bool,
    ) -> Result<AppIdentity, StorageError> {
        let raw: Option<String> = self
            .conn
            .query_row(
                "SELECT record_json FROM app_identity WHERE app_id = ?1",
                params![app_id],
                |row| row.get(0),
            )
            .optional()?;
        let Some(json) = raw else {
            return Err(StorageError::NotFound(format!("app {app_id}")));
        };
        let mut app: AppIdentity = serde_json::from_str(&json)?;
        app.isolated = isolated;
        app.last_seen_ts = Utc::now().timestamp();
        self.upsert_app(&app)?;
        Ok(app)
    }

    pub fn upsert_rule(&mut self, rule: &Rule) -> Result<(), StorageError> {
        let tx = self.conn.transaction()?;
        let before: Option<String> = tx
            .query_row(
                "SELECT match_json FROM rule WHERE id = ?1",
                params![rule.id],
                |row| row.get(0),
            )
            .optional()?;

        let match_json = serde_json::to_string(&rule.match_criteria)?;
        let scope = serde_json::to_string(&rule.scope)?;
        let action = serde_json::to_string(&rule.action)?;
        let direction = serde_json::to_string(&rule.direction)?;
        let source = serde_json::to_string(&rule.source)?;

        tx.execute(
            "INSERT INTO rule (id, name, enabled, priority, scope, action, direction, match_json, source, created_ts, updated_ts)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                enabled = excluded.enabled,
                priority = excluded.priority,
                scope = excluded.scope,
                action = excluded.action,
                direction = excluded.direction,
                match_json = excluded.match_json,
                source = excluded.source,
                updated_ts = excluded.updated_ts",
            params![
                rule.id,
                rule.name,
                if rule.enabled { 1 } else { 0 },
                rule.priority,
                scope,
                action,
                direction,
                match_json,
                source,
                rule.created_ts,
                rule.updated_ts
            ],
        )?;

        tx.execute(
            "INSERT INTO rule_journal (ts_ms, operation, target_id, before_json, after_json)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                Utc::now().timestamp_millis(),
                if before.is_some() { "update" } else { "create" },
                rule.id,
                before,
                serde_json::to_string(rule)?
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn list_rules(&self) -> Result<Vec<Rule>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, enabled, priority, scope, action, direction, match_json, source, created_ts, updated_ts
             FROM rule ORDER BY priority ASC, id ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i32>(2)? != 0,
                row.get::<_, i32>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, String>(7)?,
                row.get::<_, String>(8)?,
                row.get::<_, i64>(9)?,
                row.get::<_, i64>(10)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (
                id,
                name,
                enabled,
                priority,
                scope,
                action,
                direction,
                match_json,
                source,
                created_ts,
                updated_ts,
            ) = row?;
            out.push(Rule {
                id,
                name,
                enabled,
                priority,
                scope: serde_json::from_str::<RuleScope>(&scope)?,
                action: serde_json::from_str::<RuleAction>(&action)?,
                direction: serde_json::from_str::<Direction>(&direction)?,
                match_criteria: serde_json::from_str::<RuleMatch>(&match_json)?,
                source: serde_json::from_str::<RuleSource>(&source)?,
                created_ts,
                updated_ts,
            });
        }
        Ok(out)
    }

    pub fn toggle_rule(&mut self, rule_id: &str, enabled: bool) -> Result<Rule, StorageError> {
        let mut rules = self.list_rules()?;
        let Some(mut rule) = rules.drain(..).find(|r| r.id == rule_id) else {
            return Err(StorageError::NotFound(format!("rule {rule_id}")));
        };
        rule.enabled = enabled;
        rule.updated_ts = Utc::now().timestamp();
        self.upsert_rule(&rule)?;
        Ok(rule)
    }

    pub fn delete_rule(&mut self, rule_id: &str) -> Result<(), StorageError> {
        let tx = self.conn.transaction()?;
        let deleted = tx.execute("DELETE FROM rule WHERE id = ?1", params![rule_id])?;
        if deleted == 0 {
            return Err(StorageError::NotFound(format!("rule {rule_id}")));
        }
        tx.execute(
            "INSERT INTO rule_journal (ts_ms, operation, target_id, before_json, after_json)
             VALUES (?1, 'delete', ?2, NULL, NULL)",
            params![Utc::now().timestamp_millis(), rule_id],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn record_blocked_event(&self, event: &BlockedEvent) -> Result<i64, StorageError> {
        // Coalesce repeated blocks within 5s for the same app + dest_ip + dest_port + rule_id
        let window_start = event.ts_ms - 5_000;
        let existing_id: Option<i64> = self
            .conn
            .query_row(
                "SELECT id FROM blocked_events
                 WHERE app_name = ?1 AND dest_ip = ?2 AND dest_port = ?3 AND IFNULL(rule_id, '') = IFNULL(?4, '') AND ts_ms >= ?5
                 ORDER BY id DESC LIMIT 1",
                params![event.app_name, event.dest_ip, event.dest_port, event.rule_id, window_start],
                |row| row.get(0),
            )
            .optional()?;

        if let Some(id) = existing_id {
            self.conn.execute(
                "UPDATE blocked_events
                 SET dedup_count = dedup_count + 1, packets = packets + ?1, last_ts_ms = ?2, ts_ms = ?2
                 WHERE id = ?3",
                params![event.packets as i64, event.ts_ms, id],
            )?;
            return Ok(id);
        }

        let dir = serde_json::to_string(&event.direction)?;
        let proto = serde_json::to_string(&event.proto)?;
        self.conn.execute(
            "INSERT INTO blocked_events (
                ts_ms, flow_id, direction, pid, ppid, app_id, app_name, binary_path, binary_hash,
                signer, dest_host, dest_ip, dest_port, proto, country, rule_id, rule_snapshot_json,
                severity, bytes, packets, dedup_count, first_ts_ms, last_ts_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23)",
            params![
                event.ts_ms,
                event.flow_id,
                dir,
                event.pid,
                event.ppid,
                event.app_id,
                event.app_name,
                event.binary_path,
                event.binary_hash,
                event.signer,
                event.dest_host,
                event.dest_ip,
                event.dest_port,
                proto,
                event.country,
                event.rule_id,
                event.rule_snapshot_json,
                event.severity,
                event.bytes.map(|b| b as i64),
                event.packets as i64,
                event.dedup_count as i64,
                event.first_ts_ms.unwrap_or(event.ts_ms),
                event.last_ts_ms.unwrap_or(event.ts_ms),
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn list_blocked_events(&self, limit: usize) -> Result<Vec<BlockedEvent>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, ts_ms, flow_id, direction, pid, ppid, app_id, app_name, binary_path, binary_hash,
                    signer, dest_host, dest_ip, dest_port, proto, country, rule_id, rule_snapshot_json,
                    severity, bytes, packets, dedup_count, first_ts_ms, last_ts_ms
             FROM blocked_events ORDER BY ts_ms DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            let dir_raw: String = row.get(3)?;
            let proto_raw: String = row.get(14)?;
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Option<String>>(2)?,
                dir_raw,
                row.get::<_, u32>(4)?,
                row.get::<_, u32>(5)?,
                row.get::<_, Option<String>>(6)?,
                row.get::<_, String>(7)?,
                row.get::<_, String>(8)?,
                row.get::<_, Option<String>>(9)?,
                row.get::<_, Option<String>>(10)?,
                row.get::<_, Option<String>>(11)?,
                row.get::<_, String>(12)?,
                row.get::<_, u16>(13)?,
                proto_raw,
                row.get::<_, Option<String>>(15)?,
                row.get::<_, Option<String>>(16)?,
                row.get::<_, Option<String>>(17)?,
                row.get::<_, String>(18)?,
                row.get::<_, Option<i64>>(19)?,
                row.get::<_, i64>(20)?,
                row.get::<_, i64>(21)?,
                row.get::<_, Option<i64>>(22)?,
                row.get::<_, Option<i64>>(23)?,
            ))
        })?;
        let mut out = Vec::new();
        for r in rows {
            let (
                id,
                ts_ms,
                flow_id,
                dir_raw,
                pid,
                ppid,
                app_id,
                app_name,
                binary_path,
                binary_hash,
                signer,
                dest_host,
                dest_ip,
                dest_port,
                proto_raw,
                country,
                rule_id,
                rule_snapshot_json,
                severity,
                bytes,
                packets,
                dedup_count,
                first_ts_ms,
                last_ts_ms,
            ) = r?;
            out.push(BlockedEvent {
                id: Some(id),
                ts_ms,
                flow_id,
                direction: serde_json::from_str(&dir_raw)?,
                pid,
                ppid,
                app_id,
                app_name,
                binary_path,
                binary_hash,
                signer,
                dest_host,
                dest_ip,
                dest_port,
                proto: serde_json::from_str(&proto_raw)?,
                country,
                rule_id,
                rule_snapshot_json,
                severity,
                bytes: bytes.map(|b| b as u64),
                packets: packets as u64,
                dedup_count: dedup_count as u64,
                first_ts_ms,
                last_ts_ms,
            });
        }
        Ok(out)
    }

    pub fn count_blocked_events(&self) -> Result<u64, StorageError> {
        let c: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM blocked_events", [], |row| row.get(0))?;
        Ok(c as u64)
    }

    pub fn clear_blocked_events(&self) -> Result<usize, StorageError> {
        let removed = self.conn.execute("DELETE FROM blocked_events", [])?;
        Ok(removed)
    }

    /// Delete blocked events older than `older_than_ts_ms` (retention cleanup).
    pub fn prune_blocked_events(&self, older_than_ts_ms: i64) -> Result<usize, StorageError> {
        let removed = self.conn.execute(
            "DELETE FROM blocked_events WHERE ts_ms < ?1",
            params![older_than_ts_ms],
        )?;
        Ok(removed)
    }

    pub fn record_usage(
        &self,
        bucket_ts: i64,
        app_id: &str,
        app_name: &str,
        proto: Protocol,
        bytes_in: u64,
        bytes_out: u64,
    ) -> Result<(), StorageError> {
        let hour_bucket = bucket_ts - (bucket_ts % 3600);
        let proto_str = match proto {
            Protocol::Tcp => "TCP",
            Protocol::Udp => "UDP",
            Protocol::Any => "ANY",
        };
        self.conn.execute(
            "INSERT INTO usage_hourly (bucket_ts, app_id, app_name, proto, bytes_in, bytes_out)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(bucket_ts, app_id, proto) DO UPDATE SET
                bytes_in = bytes_in + excluded.bytes_in,
                bytes_out = bytes_out + excluded.bytes_out",
            params![
                hour_bucket,
                app_id,
                app_name,
                proto_str,
                bytes_in as i64,
                bytes_out as i64
            ],
        )?;
        Ok(())
    }

    /// Idempotently seed OS-level cumulative usage history without double-counting on daemon restart.
    pub fn seed_usage_baseline(
        &self,
        bucket_ts: i64,
        app_id: &str,
        app_name: &str,
        proto: Protocol,
        bytes_in: u64,
        bytes_out: u64,
    ) -> Result<(), StorageError> {
        let hour_bucket = bucket_ts - (bucket_ts % 3600);
        let proto_str = match proto {
            Protocol::Tcp => "TCP",
            Protocol::Udp => "UDP",
            Protocol::Any => "ANY",
        };
        self.conn.execute(
            "INSERT INTO usage_hourly (bucket_ts, app_id, app_name, proto, bytes_in, bytes_out)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(bucket_ts, app_id, proto) DO UPDATE SET
                bytes_in = MAX(bytes_in, excluded.bytes_in),
                bytes_out = MAX(bytes_out, excluded.bytes_out)",
            params![
                hour_bucket,
                app_id,
                app_name,
                proto_str,
                bytes_in as i64,
                bytes_out as i64
            ],
        )?;
        Ok(())
    }

    pub fn list_usage(&self, hours: u32) -> Result<Vec<UsageHourly>, StorageError> {
        let cutoff = Utc::now().timestamp() - (hours as i64 * 3600);
        let mut stmt = self.conn.prepare(
            "SELECT bucket_ts, app_id, app_name, proto, bytes_in, bytes_out
             FROM usage_hourly WHERE bucket_ts >= ?1 ORDER BY bucket_ts DESC",
        )?;
        let rows = stmt.query_map(params![cutoff], |row| {
            let proto_s: String = row.get(3)?;
            let proto = match proto_s.as_str() {
                "UDP" => Protocol::Udp,
                "TCP" => Protocol::Tcp,
                _ => Protocol::Any,
            };
            Ok(UsageHourly {
                bucket_ts: row.get(0)?,
                app_id: row.get(1)?,
                app_name: row.get(2)?,
                proto,
                bytes_in: row.get::<_, i64>(4)? as u64,
                bytes_out: row.get::<_, i64>(5)? as u64,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn journal_count(&self) -> Result<u64, StorageError> {
        let c: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM rule_journal", [], |row| row.get(0))?;
        Ok(c as u64)
    }

    pub fn list_journal(&self, limit: usize) -> Result<Vec<RuleJournalEntry>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, ts_ms, operation, target_id, before_json, after_json
             FROM rule_journal ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            Ok(RuleJournalEntry {
                id: row.get(0)?,
                ts_ms: row.get(1)?,
                operation: row.get(2)?,
                target_id: row.get(3)?,
                before_json: row.get(4)?,
                after_json: row.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_s2_rule_journal_and_settings_persistence() {
        let mut store = Storage::open_in_memory().unwrap();
        let settings = DaemonSettings {
            panic_mode: true,
            ..Default::default()
        };
        store.save_settings(&settings).unwrap();
        assert!(store.get_settings().unwrap().panic_mode);

        let rule = Rule {
            id: "r-1".into(),
            name: "Block Telemetry".into(),
            enabled: true,
            priority: 10,
            scope: RuleScope::Domain,
            action: RuleAction::Block,
            direction: Direction::Outbound,
            match_criteria: RuleMatch {
                domain: Some("telemetry.example.com".into()),
                ..Default::default()
            },
            source: RuleSource::User,
            created_ts: 100,
            updated_ts: 100,
        };
        store.upsert_rule(&rule).unwrap();
        assert_eq!(store.list_rules().unwrap().len(), 1);
        assert_eq!(store.journal_count().unwrap(), 1);

        store.toggle_rule("r-1", false).unwrap();
        assert!(!store.list_rules().unwrap()[0].enabled);
        assert_eq!(store.journal_count().unwrap(), 2);

        store.delete_rule("r-1").unwrap();
        assert!(store.list_rules().unwrap().is_empty());
        assert_eq!(store.journal_count().unwrap(), 3);
    }

    #[test]
    fn test_blocked_event_coalescing() {
        let store = Storage::open_in_memory().unwrap();
        let ev = BlockedEvent {
            id: None,
            ts_ms: 1_700_000_000_000,
            flow_id: Some("f1".into()),
            direction: Direction::Outbound,
            pid: 42,
            ppid: 1,
            app_id: Some("app-1".into()),
            app_name: "curl".into(),
            binary_path: "/usr/bin/curl".into(),
            binary_hash: None,
            signer: None,
            dest_host: Some("bad.example".into()),
            dest_ip: "198.51.100.1".into(),
            dest_port: 443,
            proto: Protocol::Tcp,
            country: Some("RU".into()),
            rule_id: Some("r-geo".into()),
            rule_snapshot_json: None,
            severity: "high".into(),
            bytes: Some(512),
            packets: 1,
            dedup_count: 1,
            first_ts_ms: None,
            last_ts_ms: None,
        };
        store.record_blocked_event(&ev).unwrap();
        let mut ev2 = ev.clone();
        ev2.ts_ms += 1_000;
        store.record_blocked_event(&ev2).unwrap();

        let list = store.list_blocked_events(10).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].dedup_count, 2);
        assert_eq!(list[0].packets, 2);
    }
}
