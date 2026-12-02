//! قاعدة بيانات SQLite المحلية والترحيلات. كل الجداول تُنشأ من الإصدار الأول لتفادي ترحيلات لاحقة.

use std::collections::HashSet;
use std::path::Path;

use rusqlite::{Connection, OptionalExtension, params};

use crate::error::{DawayaError, Result};
use crate::scanner::{Finding, Severity};

const MIGRATION_V1: &str = r#"
CREATE TABLE scans (
  id INTEGER PRIMARY KEY,
  kind TEXT NOT NULL CHECK (kind IN ('quick','full','custom','persistence','audit')),
  root_path TEXT,
  started_at INTEGER NOT NULL,
  finished_at INTEGER,
  status TEXT NOT NULL CHECK (status IN ('running','completed','cancelled','failed')),
  files_scanned INTEGER NOT NULL DEFAULT 0,
  errors INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE findings (
  id INTEGER PRIMARY KEY,
  scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  file_path TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  size INTEGER NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('safe','warning','danger')),
  score INTEGER NOT NULL,
  reasons TEXT NOT NULL,
  can_quarantine INTEGER NOT NULL CHECK (can_quarantine IN (0,1)),
  created_at INTEGER NOT NULL
);
CREATE INDEX idx_findings_scan ON findings(scan_id, severity);

CREATE TABLE hash_blocklist (
  sha256 TEXT PRIMARY KEY CHECK (length(sha256) = 64),
  family TEXT,
  source TEXT NOT NULL,
  imported_at INTEGER NOT NULL
);

CREATE TABLE quarantine (
  id INTEGER PRIMARY KEY,
  original_path TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  size INTEGER NOT NULL,
  vault_name TEXT NOT NULL UNIQUE,
  reason TEXT,
  quarantined_at INTEGER NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('quarantined','restored','deleted'))
);

CREATE TABLE persistence_items (
  id INTEGER PRIMARY KEY,
  scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK (kind IN ('run','run_once','scheduled_task','service','startup')),
  location TEXT NOT NULL,
  command TEXT,
  publisher TEXT,
  signature_status TEXT,
  severity TEXT NOT NULL
);

CREATE TABLE audit_results (
  id INTEGER PRIMARY KEY,
  scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  check_key TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('ok','warning','danger','unknown')),
  details TEXT
);

CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
"#;

const CURRENT_VERSION: i64 = 1;

pub struct Db {
    conn: Connection,
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

impl Db {
    /// يفتح قاعدة البيانات (ويُنشئ المجلد الأب إن لزم) ويطبّق الترحيلات.
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| DawayaError::io(parent, e))?;
        }
        let conn = Connection::open(path)?;
        Self::from_connection(conn)
    }

    pub fn open_in_memory() -> Result<Self> {
        Self::from_connection(Connection::open_in_memory()?)
    }

    fn from_connection(conn: Connection) -> Result<Self> {
        conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL;")?;
        let db = Self { conn };
        db.migrate()?;
        Ok(db)
    }

    fn migrate(&self) -> Result<()> {
        let version: i64 = self.conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if version < 1 {
            let tx = self.conn.unchecked_transaction()?;
            tx.execute_batch(MIGRATION_V1)?;
            tx.execute_batch(&format!("PRAGMA user_version = {CURRENT_VERSION};"))?;
            tx.commit()?;
        }
        Ok(())
    }

    pub fn create_scan(&self, kind: &str, root_path: Option<&str>) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO scans (kind, root_path, started_at, status) VALUES (?1, ?2, ?3, 'running')",
            params![kind, root_path, now_secs()],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn finish_scan(&self, scan_id: i64, status: &str, files_scanned: u64, errors: u64) -> Result<()> {
        self.conn.execute(
            "UPDATE scans SET status = ?2, finished_at = ?3, files_scanned = ?4, errors = ?5 WHERE id = ?1",
            params![scan_id, status, now_secs(), files_scanned as i64, errors as i64],
        )?;
        Ok(())
    }

    /// يحفظ النتائج في معاملة واحدة.
    pub fn insert_findings(&mut self, scan_id: i64, findings: &[Finding]) -> Result<()> {
        let tx = self.conn.transaction()?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO findings (scan_id, file_path, sha256, size, severity, score, reasons, can_quarantine, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            )?;
            let now = now_secs();
            for f in findings {
                let reasons = serde_json::to_string(&f.reasons).unwrap_or_else(|_| "[]".to_string());
                stmt.execute(params![
                    scan_id,
                    f.path,
                    f.sha256,
                    f.size as i64,
                    f.severity.as_str(),
                    f.score as i64,
                    reasons,
                    f.can_quarantine as i64,
                    now
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn findings_for_scan(&self, scan_id: i64) -> Result<Vec<(String, String)>> {
        let mut stmt = self.conn.prepare(
            "SELECT file_path, severity FROM findings WHERE scan_id = ?1 ORDER BY score DESC",
        )?;
        let rows = stmt
            .query_map(params![scan_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// يستبدل قائمة البصمات كاملة داخل معاملة. يعيد عدد الصفوف المدرجة.
    pub fn replace_blocklist(&mut self, entries: &[(String, Option<String>)], source: &str) -> Result<usize> {
        let tx = self.conn.transaction()?;
        tx.execute("DELETE FROM hash_blocklist", [])?;
        let mut count = 0usize;
        {
            let mut stmt = tx.prepare(
                "INSERT OR IGNORE INTO hash_blocklist (sha256, family, source, imported_at) VALUES (?1, ?2, ?3, ?4)",
            )?;
            let now = now_secs();
            for (sha, family) in entries {
                count += stmt.execute(params![sha, family, source, now])?;
            }
        }
        tx.commit()?;
        Ok(count)
    }

    pub fn load_blocklist(&self) -> Result<HashSet<String>> {
        let mut stmt = self.conn.prepare("SELECT sha256 FROM hash_blocklist")?;
        let set = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<std::result::Result<HashSet<_>, _>>()?;
        Ok(set)
    }

    pub fn get_setting(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row("SELECT value FROM settings WHERE key = ?1", params![key], |r| r.get(0))
            .optional()?)
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    pub(crate) fn conn(&self) -> &Connection {
        &self.conn
    }

    pub(crate) fn conn_mut(&mut self) -> &mut Connection {
        &mut self.conn
    }
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Safe => "safe",
            Severity::Warning => "warning",
            Severity::Danger => "danger",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrations_create_schema_and_version() {
        let db = Db::open_in_memory().unwrap();
        let version: i64 = db.conn().query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap();
        assert_eq!(version, CURRENT_VERSION);
    }

    #[test]
    fn settings_roundtrip_and_upsert() {
        let db = Db::open_in_memory().unwrap();
        assert_eq!(db.get_setting("max_file_size").unwrap(), None);
        db.set_setting("max_file_size", "100").unwrap();
        db.set_setting("max_file_size", "200").unwrap();
        assert_eq!(db.get_setting("max_file_size").unwrap().as_deref(), Some("200"));
    }

    #[test]
    fn blocklist_replace_is_idempotent() {
        let mut db = Db::open_in_memory().unwrap();
        let sha = "a".repeat(64);
        let entries = vec![(sha.clone(), Some("fam".to_string())), (sha.clone(), None)];
        assert_eq!(db.replace_blocklist(&entries, "test").unwrap(), 1);
        assert!(db.load_blocklist().unwrap().contains(&sha));
        db.replace_blocklist(&[], "test").unwrap();
        assert!(db.load_blocklist().unwrap().is_empty());
    }
}
