//! فحص التشغيل التلقائي: مفاتيح Run/RunOnce، المهام المجدولة، الخدمات غير Microsoft،
//! ومجلدات Startup. يقرأ فقط ولا يعدّل شيئاً.
//!
//! حدود معروفة في هذه النسخة:
//! - اختصارات `.lnk` في Startup لا يُحلّ هدفها؛ يُقيَّم الاختصار نفسه بموقعه فقط.
//! - الخدمات من نوع المُشغّلات (drivers) لا تُفحص.

pub mod assess;
pub mod parse;
pub mod sources;

use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::db::Db;
use crate::error::Result;
use crate::platform::signature::{SignatureInfo, SignatureState, inspect_signature};
use crate::scanner::Severity;
use assess::{PersistenceFacts, assess, is_microsoft_publisher};
use parse::{expand_env, split_command};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PersistenceKind {
    Run,
    RunOnce,
    ScheduledTask,
    Service,
    Startup,
}

impl PersistenceKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Run => "run",
            Self::RunOnce => "run_once",
            Self::ScheduledTask => "scheduled_task",
            Self::Service => "service",
            Self::Startup => "startup",
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct PersistenceItem {
    pub kind: PersistenceKind,
    /// مكان التسجيل: مفتاح سجل، أو مسار ملف المهمة، أو مسار الاختصار.
    pub location: String,
    pub name: String,
    pub command: String,
    pub executable: Option<String>,
    pub publisher: Option<String>,
    pub signature: SignatureState,
    pub score: u32,
    pub severity: Severity,
    pub reasons: Vec<String>,
}

#[derive(Debug, Default, Serialize)]
pub struct PersistenceReport {
    pub items: Vec<PersistenceItem>,
    /// عناصر موقّعة من Microsoft استُبعدت من القائمة.
    pub skipped_microsoft: u64,
    pub errors: Vec<String>,
}

/// مدخل خام قبل التقييم.
pub struct RawEntry {
    pub kind: PersistenceKind,
    pub location: String,
    pub name: String,
    pub command: String,
    /// ملف تنفيذي محدد مسبقاً (مثل ملف في Startup). إن غاب يُستخرج من الأمر.
    pub explicit_executable: Option<PathBuf>,
}

/// الاستخراج مع التوسيع والتقييم. يعيد `None` لعناصر Microsoft الموقّعة.
pub(crate) fn evaluate(entry: RawEntry, lookup: &dyn Fn(&str) -> Option<String>, inspect: &dyn Fn(&Path) -> SignatureInfo) -> Option<PersistenceItem> {
    let expanded = expand_env(&entry.command, lookup);
    let (exe_text, arguments) = match &entry.explicit_executable {
        Some(path) => (path.to_string_lossy().into_owned(), String::new()),
        None => split_command(&expanded),
    };
    let executable = resolve_executable(&exe_text, lookup);
    let exists = executable.as_deref().is_some_and(Path::exists);
    let info = match (&executable, exists) {
        (Some(path), true) if has_signable_extension(path) => inspect(path),
        _ => SignatureInfo::unknown(),
    };

    let facts = PersistenceFacts {
        executable: executable.as_deref(),
        exists,
        signature: info.state,
        publisher: info.publisher.as_deref(),
        arguments: &arguments,
    };
    let assessment = assess(&facts);
    // عنصر Microsoft موقّع يُستبعد فقط إذا لم تظهر فيه أي مؤشرات. وإلا يُعرض، لأن
    // الثنائيات الموقّعة (مثل powershell وmshta) تُستغل كثيراً في التنفيذ الخفي.
    let microsoft = info.state == SignatureState::Valid && is_microsoft_publisher(info.publisher.as_deref());
    if microsoft && assessment.score == 0 {
        return None;
    }
    Some(PersistenceItem {
        kind: entry.kind,
        location: entry.location,
        name: entry.name,
        command: entry.command,
        executable: executable.map(|p| p.display().to_string()),
        publisher: info.publisher,
        signature: info.state,
        score: assessment.score,
        severity: assessment.severity,
        reasons: assessment.reasons,
    })
}

fn has_signable_extension(path: &Path) -> bool {
    path.extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .is_some_and(|e| matches!(e.as_str(), "exe" | "dll" | "scr" | "com" | "msi"))
}

/// يحوّل اسم الملف التنفيذي إلى مسار. الأسماء المجردة تُبحث في System32 أولاً.
fn resolve_executable(exe_text: &str, lookup: &dyn Fn(&str) -> Option<String>) -> Option<PathBuf> {
    let text = exe_text.trim().trim_matches('"');
    if text.is_empty() {
        return None;
    }
    let expanded = expand_env(text, lookup);
    let path = PathBuf::from(&expanded);
    if path.is_absolute() || expanded.contains('\\') || expanded.contains('/') {
        return Some(path);
    }
    let system = lookup("SystemRoot").unwrap_or_else(|| r"C:\Windows".to_string());
    let in_system = PathBuf::from(system).join("System32").join(&expanded);
    Some(if in_system.exists() { in_system } else { path })
}

fn env_lookup(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

/// يجمع كل عناصر التشغيل التلقائي ويقيّمها.
pub fn collect_all() -> PersistenceReport {
    let mut report = PersistenceReport::default();
    let mut raw = Vec::new();

    sources::registry_run_entries(&mut raw, &mut report.errors);
    sources::service_entries(&mut raw, &mut report.errors);
    sources::startup_folder_entries(&mut raw, &mut report.errors);
    sources::scheduled_task_entries(&mut raw, &mut report.errors);

    for entry in raw {
        match evaluate(entry, &env_lookup, &inspect_signature) {
            Some(item) => report.items.push(item),
            None => report.skipped_microsoft += 1,
        }
    }
    report.items.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.name.cmp(&b.name)));
    report
}

impl Db {
    /// يحفظ عناصر التشغيل التلقائي مرتبطةً بعملية فحص.
    pub fn insert_persistence_items(&mut self, scan_id: i64, items: &[PersistenceItem]) -> Result<()> {
        let tx = self.conn_mut().transaction()?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO persistence_items (scan_id, kind, location, command, publisher, signature_status, severity)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )?;
            for item in items {
                let signature = serde_json::to_value(item.signature)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_string))
                    .unwrap_or_default();
                stmt.execute(rusqlite::params![
                    scan_id,
                    item.kind.as_str(),
                    item.location,
                    item.command,
                    item.publisher,
                    signature,
                    item.severity.as_str(),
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

    fn no_env(_: &str) -> Option<String> {
        None
    }

    fn unsigned(_: &Path) -> SignatureInfo {
        SignatureInfo { state: SignatureState::Unsigned, publisher: None }
    }

    fn microsoft(_: &Path) -> SignatureInfo {
        SignatureInfo { state: SignatureState::Valid, publisher: Some("Microsoft Windows".into()) }
    }

    #[test]
    fn run_entry_from_temp_is_flagged() {
        let entry = RawEntry {
            kind: PersistenceKind::Run,
            location: r"HKCU\...\Run".into(),
            name: "Updater".into(),
            command: r"C:\Users\me\AppData\Local\Temp\up.exe /silent".into(),
            explicit_executable: None,
        };
        // الملف غير موجود: لا يُفحص توقيعه، والمؤشرات تأتي من الموقع وغياب الملف.
        let item = evaluate(entry, &no_env, &unsigned).unwrap();
        assert_eq!(item.signature, SignatureState::Unknown, "لا فحص توقيع لملف غير موجود");
        assert!(item.score >= 30);
    }

    #[test]
    fn microsoft_signed_binary_with_hidden_encoded_args_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("powershell.exe");
        std::fs::write(&exe, b"x").unwrap();
        let entry = RawEntry {
            kind: PersistenceKind::Run,
            location: "HKCU\\Run".into(),
            name: "Helper".into(),
            command: format!("\"{}\" -w hidden -EncodedCommand AAAA", exe.display()),
            explicit_executable: None,
        };
        let item = evaluate(entry, &no_env, &microsoft).expect("يجب ألا يُستبعد عنصر فيه مؤشرات");
        assert!(item.score >= 40);
        assert_ne!(item.severity, crate::scanner::Severity::Safe);
    }

    #[test]
    fn microsoft_signed_entries_are_excluded() {
        let entry = RawEntry {
            kind: PersistenceKind::Run,
            location: "x".into(),
            name: "SecurityHealth".into(),
            command: r"C:\Windows\System32\SecurityHealthSystray.exe".into(),
            explicit_executable: None,
        };
        // الملف يجب أن يكون موجوداً ليُفحص توقيعه؛ نستخدم ملفاً مؤقتاً.
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("tray.exe");
        std::fs::write(&exe, b"x").unwrap();
        let entry = RawEntry { command: exe.to_string_lossy().into_owned(), ..entry };
        assert!(evaluate(entry, &no_env, &microsoft).is_none());
    }

    #[test]
    fn startup_shortcut_uses_location_only() {
        let entry = RawEntry {
            kind: PersistenceKind::Startup,
            location: r"C:\Users\me\AppData\Roaming\...\Startup\x.lnk".into(),
            name: "x.lnk".into(),
            command: r"C:\Users\me\AppData\Roaming\...\Startup\x.lnk".into(),
            explicit_executable: Some(PathBuf::from(r"C:\Users\me\AppData\Roaming\...\Startup\x.lnk")),
        };
        let item = evaluate(entry, &no_env, &unsigned).unwrap();
        assert_eq!(item.signature, SignatureState::Unknown);
    }

    #[test]
    fn collect_all_never_panics_and_reports_sorted_items() {
        let report = collect_all();
        let scores: Vec<u32> = report.items.iter().map(|i| i.score).collect();
        let mut sorted = scores.clone();
        sorted.sort_by(|a, b| b.cmp(a));
        assert_eq!(scores, sorted);
    }

    #[test]
    fn persistence_items_are_stored_under_a_scan() {
        let mut db = Db::open_in_memory().unwrap();
        let scan_id = db.create_scan("persistence", None).unwrap();
        let item = PersistenceItem {
            kind: PersistenceKind::ScheduledTask,
            location: "task-file".into(),
            name: "x".into(),
            command: "up.exe".into(),
            executable: None,
            publisher: Some("Acme".into()),
            signature: SignatureState::Valid,
            score: 0,
            severity: Severity::Safe,
            reasons: vec![],
        };
        db.insert_persistence_items(scan_id, &[item]).unwrap();
        let count: i64 = db
            .conn()
            .query_row("SELECT COUNT(*) FROM persistence_items WHERE scan_id = ?1", [scan_id], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 1);
    }
}
