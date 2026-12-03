//! طبقة SQLite لسجل الحجر. كل الاستعلامات هنا فقط.

use rusqlite::{OptionalExtension, params};
use serde::Serialize;

use crate::db::Db;
use crate::error::Result;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum QuarantineState {
    Quarantined,
    Restored,
    Deleted,
}

impl QuarantineState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Quarantined => "quarantined",
            Self::Restored => "restored",
            Self::Deleted => "deleted",
        }
    }

    fn parse(value: &str) -> Self {
        match value {
            "restored" => Self::Restored,
            "deleted" => Self::Deleted,
            _ => Self::Quarantined,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct QuarantineRecord {
    pub id: i64,
    pub original_path: String,
    pub sha256: String,
    pub size: u64,
    pub vault_name: String,
    pub reason: Option<String>,
    pub quarantined_at: i64,
    pub state: QuarantineState,
}

pub struct NewEntry<'a> {
    pub original_path: &'a str,
    pub sha256: &'a str,
    pub size: u64,
    pub vault_name: &'a str,
    pub reason: Option<&'a str>,
    pub now: i64,
}

pub fn insert(db: &Db, entry: &NewEntry<'_>) -> Result<i64> {
    db.conn().execute(
        "INSERT INTO quarantine (original_path, sha256, size, vault_name, reason, quarantined_at, state)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'quarantined')",
        params![
            entry.original_path,
            entry.sha256,
            entry.size as i64,
            entry.vault_name,
            entry.reason,
            entry.now
        ],
    )?;
    Ok(db.conn().last_insert_rowid())
}

pub fn delete_row(db: &Db, id: i64) -> Result<()> {
    db.conn().execute("DELETE FROM quarantine WHERE id = ?1", params![id])?;
    Ok(())
}

pub fn set_state(db: &Db, id: i64, state: QuarantineState) -> Result<()> {
    db.conn().execute(
        "UPDATE quarantine SET state = ?2 WHERE id = ?1",
        params![id, state.as_str()],
    )?;
    Ok(())
}

fn map_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<QuarantineRecord> {
    Ok(QuarantineRecord {
        id: row.get(0)?,
        original_path: row.get(1)?,
        sha256: row.get(2)?,
        size: row.get::<_, i64>(3)? as u64,
        vault_name: row.get(4)?,
        reason: row.get(5)?,
        quarantined_at: row.get(6)?,
        state: QuarantineState::parse(&row.get::<_, String>(7)?),
    })
}

const SELECT_COLUMNS: &str =
    "id, original_path, sha256, size, vault_name, reason, quarantined_at, state";

pub fn get(db: &Db, id: i64) -> Result<Option<QuarantineRecord>> {
    let sql = format!("SELECT {SELECT_COLUMNS} FROM quarantine WHERE id = ?1");
    Ok(db.conn().query_row(&sql, params![id], map_row).optional()?)
}

pub fn list(db: &Db) -> Result<Vec<QuarantineRecord>> {
    let sql = format!("SELECT {SELECT_COLUMNS} FROM quarantine ORDER BY quarantined_at DESC, id DESC");
    let mut stmt = db.conn().prepare(&sql)?;
    let rows = stmt.query_map([], map_row)?.collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(rows)
}
