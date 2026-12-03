//! فحص إعدادات الأمان في Windows: جدار الحماية، والحماية الفورية، وUAC، وSMBv1، وتحديثات Windows.
//! قراءة فقط. كل فحص يُرجع حالة وشرحاً بالعربية وخطوات إصلاح. الأخطاء تُجمع ولا توقف الفحص.

pub mod checks;
mod readers;

use serde::Serialize;

use crate::db::Db;
use crate::error::Result;

/// حالة فحص واحدة.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Ok,
    Warning,
    Danger,
    Unknown,
}

impl CheckStatus {
    /// القيمة المخزنة في عمود `audit_results.status`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warning => "warning",
            Self::Danger => "danger",
            Self::Unknown => "unknown",
        }
    }

    /// تسمية عربية للعرض.
    pub fn label_ar(self) -> &'static str {
        match self {
            Self::Ok => "سليم",
            Self::Warning => "تحذير",
            Self::Danger => "خطر",
            Self::Unknown => "غير معروف",
        }
    }
}

/// نتيجة فحص واحد كما تظهر في التقرير.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AuditItem {
    pub key: &'static str,
    pub title: &'static str,
    pub status: CheckStatus,
    pub details: String,
    pub risk: &'static str,
    pub fix_steps: Vec<&'static str>,
}

/// تقرير الفحص الكامل.
#[derive(Debug, Clone, Default, Serialize)]
pub struct AuditReport {
    pub items: Vec<AuditItem>,
    pub errors: Vec<String>,
}

/// يشغّل كل الفحوصات ويعيد التقرير. لا يرمي خطأً حتى لو فشلت قراءة بعض المفاتيح.
pub fn run_audit() -> AuditReport {
    let (items, errors) = readers::collect();
    AuditReport { items, errors }
}

impl Db {
    /// يخزن نتائج الفحص تحت سجل من نوع `audit`.
    pub fn insert_audit_results(&mut self, scan_id: i64, items: &[AuditItem]) -> Result<()> {
        let tx = self.conn_mut().transaction()?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO audit_results (scan_id, check_key, status, details)
                 VALUES (?1, ?2, ?3, ?4)",
            )?;
            for item in items {
                let details = if item.fix_steps.is_empty() {
                    item.details.clone()
                } else {
                    format!("{}\n{}", item.details, item.fix_steps.join("\n"))
                };
                stmt.execute(rusqlite::params![
                    scan_id,
                    item.key,
                    item.status.as_str(),
                    details,
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insert_audit_results_stores_one_row_per_check() {
        let mut db = Db::open_in_memory().unwrap();
        let scan_id = db.create_scan("audit", None).unwrap();
        let items = vec![checks::bitlocker(), checks::uac(Some(1))];
        db.insert_audit_results(scan_id, &items).unwrap();

        let count: i64 = db
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM audit_results WHERE scan_id = ?1",
                [scan_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 2);

        let statuses: Vec<String> = db
            .conn()
            .prepare("SELECT status FROM audit_results WHERE scan_id = ?1 ORDER BY id")
            .unwrap()
            .query_map([scan_id], |row| row.get(0))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        assert_eq!(statuses, vec!["unknown", "ok"]);
    }

    #[test]
    fn run_audit_always_returns_every_check() {
        let report = run_audit();
        assert_eq!(report.items.len(), 6);
    }
}
