//! Local SQLite store: security history, quarantine index, trust rules,
//! disabled startup entries, settings, and the persistence baseline.
//!
//! Everything stays on this machine. Nothing here is ever transmitted.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;

use rusqlite::{Connection, OptionalExtension, params};

use crate::error::Result;
use crate::model::*;

pub struct Store {
    conn: Mutex<Connection>,
}

pub fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

fn level_str(l: RiskLevel) -> &'static str {
    match l {
        RiskLevel::Trusted => "trusted",
        RiskLevel::Clean => "clean",
        RiskLevel::Low => "low",
        RiskLevel::Medium => "medium",
        RiskLevel::High => "high",
        RiskLevel::Critical => "critical",
    }
}

fn parse_level(s: &str) -> RiskLevel {
    match s {
        "trusted" => RiskLevel::Trusted,
        "low" => RiskLevel::Low,
        "medium" => RiskLevel::Medium,
        "high" => RiskLevel::High,
        "critical" => RiskLevel::Critical,
        _ => RiskLevel::Clean,
    }
}

fn source_from_str(s: &str) -> StartupSource {
    serde_json::from_value(serde_json::Value::String(s.into())).unwrap_or(StartupSource::Other)
}

fn source_to_str(s: StartupSource) -> String {
    serde_json::to_value(s)
        .ok()
        .and_then(|v| v.as_str().map(String::from))
        .unwrap_or_default()
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path)?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER NOT NULL,
                kind TEXT NOT NULL,
                level TEXT NOT NULL,
                title TEXT NOT NULL,
                detail TEXT NOT NULL,
                path TEXT,
                sha256 TEXT
            );
            CREATE INDEX IF NOT EXISTS events_ts ON events(ts DESC);
            CREATE TABLE IF NOT EXISTS quarantine (
                id TEXT PRIMARY KEY,
                ts INTEGER NOT NULL,
                original_path TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                size INTEGER NOT NULL,
                reason TEXT NOT NULL,
                zone TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS trust (
                sha256 TEXT PRIMARY KEY,
                decision TEXT NOT NULL,
                path_hint TEXT NOT NULL,
                ts INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS disabled_startup (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER NOT NULL,
                source TEXT NOT NULL,
                location TEXT NOT NULL,
                name TEXT NOT NULL,
                command TEXT NOT NULL,
                backup TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            "#,
        )?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    // ---- events -----------------------------------------------------------

    pub fn add_event(
        &self,
        kind: EventKind,
        level: RiskLevel,
        title: &str,
        detail: &str,
        path: Option<&str>,
        sha256: Option<&str>,
    ) -> Result<SecurityEvent> {
        let ts = now();
        let c = self.conn.lock().unwrap();
        c.execute(
            "INSERT INTO events (ts, kind, level, title, detail, path, sha256) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![ts, kind.as_str(), level_str(level), title, detail, path, sha256],
        )?;
        Ok(SecurityEvent {
            id: c.last_insert_rowid(),
            timestamp: ts,
            kind,
            level,
            title: title.into(),
            detail: detail.into(),
            path: path.map(String::from),
            sha256: sha256.map(String::from),
        })
    }

    pub fn events(&self, limit: u32, kind: Option<EventKind>) -> Result<Vec<SecurityEvent>> {
        let c = self.conn.lock().unwrap();
        let mut stmt = c.prepare(
            "SELECT id, ts, kind, level, title, detail, path, sha256 FROM events
             WHERE (?1 IS NULL OR kind = ?1) ORDER BY ts DESC, id DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![kind.map(|k| k.as_str()), limit], |r| {
            Ok(SecurityEvent {
                id: r.get(0)?,
                timestamp: r.get(1)?,
                kind: EventKind::parse(&r.get::<_, String>(2)?),
                level: parse_level(&r.get::<_, String>(3)?),
                title: r.get(4)?,
                detail: r.get(5)?,
                path: r.get(6)?,
                sha256: r.get(7)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    pub fn clear_events(&self) -> Result<()> {
        self.conn
            .lock()
            .unwrap()
            .execute("DELETE FROM events", [])?;
        Ok(())
    }

    // ---- quarantine -------------------------------------------------------

    pub fn add_quarantine(&self, item: &QuarantineItem, zone: &str) -> Result<()> {
        self.conn.lock().unwrap().execute(
            "INSERT INTO quarantine (id, ts, original_path, sha256, size, reason, zone) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![item.id, item.timestamp, item.original_path, item.sha256, item.size as i64, item.reason, zone],
        )?;
        Ok(())
    }

    pub fn quarantine_items(&self) -> Result<Vec<QuarantineItem>> {
        let c = self.conn.lock().unwrap();
        let mut stmt = c.prepare(
            "SELECT id, ts, original_path, sha256, size, reason FROM quarantine ORDER BY ts DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(QuarantineItem {
                id: r.get(0)?,
                timestamp: r.get(1)?,
                original_path: r.get(2)?,
                sha256: r.get(3)?,
                size: r.get::<_, i64>(4)? as u64,
                reason: r.get(5)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    pub fn quarantine_item(&self, id: &str) -> Result<Option<(QuarantineItem, String)>> {
        let c = self.conn.lock().unwrap();
        Ok(c.query_row(
            "SELECT id, ts, original_path, sha256, size, reason, zone FROM quarantine WHERE id = ?1",
            [id],
            |r| {
                Ok((
                    QuarantineItem {
                        id: r.get(0)?,
                        timestamp: r.get(1)?,
                        original_path: r.get(2)?,
                        sha256: r.get(3)?,
                        size: r.get::<_, i64>(4)? as u64,
                        reason: r.get(5)?,
                    },
                    r.get(6)?,
                ))
            },
        )
        .optional()?)
    }

    pub fn remove_quarantine(&self, id: &str) -> Result<()> {
        self.conn
            .lock()
            .unwrap()
            .execute("DELETE FROM quarantine WHERE id = ?1", [id])?;
        Ok(())
    }

    // ---- trust rules ------------------------------------------------------

    pub fn set_trust(&self, sha256: &str, decision: TrustDecision, path_hint: &str) -> Result<()> {
        let d = match decision {
            TrustDecision::Trusted => "trusted",
            TrustDecision::Blocked => "blocked",
        };
        self.conn.lock().unwrap().execute(
            "INSERT INTO trust (sha256, decision, path_hint, ts) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(sha256) DO UPDATE SET decision = excluded.decision, path_hint = excluded.path_hint, ts = excluded.ts",
            params![sha256.to_ascii_lowercase(), d, path_hint, now()],
        )?;
        Ok(())
    }

    pub fn remove_trust(&self, sha256: &str) -> Result<()> {
        self.conn.lock().unwrap().execute(
            "DELETE FROM trust WHERE sha256 = ?1",
            [sha256.to_ascii_lowercase()],
        )?;
        Ok(())
    }

    pub fn trust_rules(&self) -> Result<Vec<TrustRule>> {
        let c = self.conn.lock().unwrap();
        let mut stmt =
            c.prepare("SELECT sha256, decision, path_hint, ts FROM trust ORDER BY ts DESC")?;
        let rows = stmt.query_map([], |r| {
            Ok(TrustRule {
                sha256: r.get(0)?,
                decision: if r.get::<_, String>(1)? == "blocked" {
                    TrustDecision::Blocked
                } else {
                    TrustDecision::Trusted
                },
                path_hint: r.get(2)?,
                timestamp: r.get(3)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    pub fn trust_map(&self) -> Result<HashMap<String, TrustDecision>> {
        Ok(self
            .trust_rules()?
            .into_iter()
            .map(|r| (r.sha256, r.decision))
            .collect())
    }

    // ---- disabled startup entries ----------------------------------------

    pub fn add_disabled(&self, e: &StartupEntry, backup: &str) -> Result<i64> {
        let c = self.conn.lock().unwrap();
        c.execute(
            "INSERT INTO disabled_startup (ts, source, location, name, command, backup) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![now(), source_to_str(e.source), e.location, e.name, e.command, backup],
        )?;
        Ok(c.last_insert_rowid())
    }

    pub fn disabled_items(&self) -> Result<Vec<DisabledStartupItem>> {
        let c = self.conn.lock().unwrap();
        let mut stmt = c.prepare(
            "SELECT id, ts, source, location, name, command FROM disabled_startup ORDER BY ts DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(DisabledStartupItem {
                id: r.get(0)?,
                timestamp: r.get(1)?,
                source: source_from_str(&r.get::<_, String>(2)?),
                location: r.get(3)?,
                name: r.get(4)?,
                command: r.get(5)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    pub fn disabled_item(&self, id: i64) -> Result<Option<(DisabledStartupItem, String)>> {
        let c = self.conn.lock().unwrap();
        Ok(c.query_row(
            "SELECT id, ts, source, location, name, command, backup FROM disabled_startup WHERE id = ?1",
            [id],
            |r| {
                Ok((
                    DisabledStartupItem {
                        id: r.get(0)?,
                        timestamp: r.get(1)?,
                        source: source_from_str(&r.get::<_, String>(2)?),
                        location: r.get(3)?,
                        name: r.get(4)?,
                        command: r.get(5)?,
                    },
                    r.get(6)?,
                ))
            },
        )
        .optional()?)
    }

    pub fn remove_disabled(&self, id: i64) -> Result<()> {
        self.conn
            .lock()
            .unwrap()
            .execute("DELETE FROM disabled_startup WHERE id = ?1", [id])?;
        Ok(())
    }

    // ---- settings / key-value --------------------------------------------

    pub fn get(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .conn
            .lock()
            .unwrap()
            .query_row("SELECT value FROM settings WHERE key = ?1", [key], |r| {
                r.get(0)
            })
            .optional()?)
    }

    pub fn set(&self, key: &str, value: &str) -> Result<()> {
        self.conn.lock().unwrap().execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn get_json<T: serde::de::DeserializeOwned>(&self, key: &str) -> Result<Option<T>> {
        Ok(match self.get(key)? {
            Some(s) => serde_json::from_str(&s).ok(),
            None => None,
        })
    }

    pub fn set_json<T: serde::Serialize>(&self, key: &str, value: &T) -> Result<()> {
        self.set(key, &serde_json::to_string(value)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_roundtrip() {
        let s = Store::open_in_memory().unwrap();
        s.add_event(
            EventKind::Detection,
            RiskLevel::High,
            "t",
            "d",
            Some("p"),
            None,
        )
        .unwrap();
        s.add_event(EventKind::Scan, RiskLevel::Clean, "scan", "", None, None)
            .unwrap();
        assert_eq!(s.events(10, None).unwrap().len(), 2);
        let d = s.events(10, Some(EventKind::Detection)).unwrap();
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].level, RiskLevel::High);
    }

    #[test]
    fn trust_upsert() {
        let s = Store::open_in_memory().unwrap();
        s.set_trust("ABC", TrustDecision::Trusted, "x").unwrap();
        s.set_trust("abc", TrustDecision::Blocked, "y").unwrap();
        let m = s.trust_map().unwrap();
        assert_eq!(m.get("abc"), Some(&TrustDecision::Blocked));
        assert_eq!(m.len(), 1);
    }

    #[test]
    fn settings_json() {
        let s = Store::open_in_memory().unwrap();
        s.set_json("k", &vec![1, 2, 3]).unwrap();
        assert_eq!(s.get_json::<Vec<i32>>("k").unwrap(), Some(vec![1, 2, 3]));
    }
}
