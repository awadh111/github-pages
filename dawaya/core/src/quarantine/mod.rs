//! الحجر الصحي: نقل الملف المشبوه إلى خزنة مشفّرة، واستعادته، أو حذفه نهائياً.
//!
//! قواعد صارمة:
//! - لا يحدث أي حجر أو استعادة أو حذف دون `confirmed = true` (موافقة المستخدم).
//! - المسارات المحمية لا تُحجر ولا تُستعاد إليها.
//! - الحجر «إما كامل أو لا شيء»: يُكتب النسخة المشفرة ويُتحقق منها ويُسجَّل في قاعدة البيانات
//!   قبل حذف الأصل، وأي فشل قبل الحذف يترك الأصل كما هو.

pub mod crypto;
pub mod key;
pub mod store;

use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::db::Db;
use crate::error::{DawayaError, Result};
use crate::protection::{self, is_protected};
use key::{VaultKey, random_fill};
pub use store::{QuarantineRecord, QuarantineState};

const VAULT_EXTENSION: &str = "dwq";

pub struct Vault {
    dir: PathBuf,
    key: VaultKey,
    protected_roots: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    modified: Option<SystemTime>,
}

impl FileStamp {
    fn of(path: &Path) -> Result<Self> {
        let meta = fs::symlink_metadata(path).map_err(|e| DawayaError::io(path, e))?;
        Ok(Self { len: meta.len(), modified: meta.modified().ok() })
    }
}

fn require_confirmation(confirmed: bool, action: &str) -> Result<()> {
    if confirmed {
        Ok(())
    } else {
        Err(DawayaError::Other(format!("{action} يتطلب موافقة المستخدم صراحةً")))
    }
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn random_vault_name() -> Result<String> {
    let mut bytes = [0u8; 16];
    random_fill(&mut bytes)?;
    Ok(format!("{}.{VAULT_EXTENSION}", hex::encode(bytes)))
}

/// يتحقق أن اسم الخزنة بالنمط المتوقع فقط (hex + الامتداد)، لمنع أي اجتياز للمسارات.
fn is_valid_vault_name(name: &str) -> bool {
    let Some(stem) = name.strip_suffix(&format!(".{VAULT_EXTENSION}")) else {
        return false;
    };
    stem.len() == 32 && stem.bytes().all(|b| b.is_ascii_hexdigit())
}

impl Vault {
    pub fn new(dir: PathBuf, key: VaultKey, protected_roots: Vec<String>) -> Result<Self> {
        fs::create_dir_all(&dir).map_err(|e| DawayaError::io(&dir, e))?;
        Ok(Self { dir, key, protected_roots })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn vault_path(&self, vault_name: &str) -> Result<PathBuf> {
        if !is_valid_vault_name(vault_name) {
            return Err(DawayaError::Integrity("اسم ملف الخزنة غير صالح".into()));
        }
        Ok(self.dir.join(vault_name))
    }

    /// ينقل الملف إلى الخزنة. يعيد السجل الجديد.
    pub fn quarantine(
        &self,
        db: &Db,
        original: &Path,
        reason: Option<&str>,
        confirmed: bool,
    ) -> Result<QuarantineRecord> {
        require_confirmation(confirmed, "الحجر")?;
        let link_meta = fs::symlink_metadata(original).map_err(|e| DawayaError::io(original, e))?;
        if link_meta.file_type().is_symlink() {
            return Err(DawayaError::Other("الروابط الرمزية لا تُحجر".into()));
        }
        // الفحص والعمليات كلها على المسار الفعلي بعد الحل، لا على النص الخام.
        let original = protection::resolve(original)?;
        let original = original.as_path();
        if is_protected(original, &self.protected_roots) {
            return Err(DawayaError::Protected(original.to_path_buf()));
        }
        if !fs::metadata(original).map_err(|e| DawayaError::io(original, e))?.is_file() {
            return Err(DawayaError::Other("العنصر ليس ملفاً عادياً (قد يكون مجلداً)".into()));
        }
        let before = FileStamp::of(original)?;

        let vault_name = random_vault_name()?;
        let final_path = self.vault_path(&vault_name)?;
        let partial_path = self.dir.join(format!("{vault_name}.partial"));

        // 1) التشفير إلى ملف مؤقت ثم إعادة التسمية.
        let (sha256, size) = match crypto::encrypt_file(original, &partial_path, &self.key) {
            Ok(v) => v,
            Err(e) => {
                let _ = fs::remove_file(&partial_path);
                return Err(e);
            }
        };
        fs::rename(&partial_path, &final_path).map_err(|e| {
            let _ = fs::remove_file(&partial_path);
            DawayaError::io(&final_path, e)
        })?;

        // 2) التحقق: فك التشفير وقارن البصمة قبل أي حذف.
        let verified = crypto::decrypt_to(&final_path, &mut std::io::sink(), &self.key);
        match verified {
            Ok((check, _)) if check == sha256 => {}
            Ok(_) => {
                let _ = fs::remove_file(&final_path);
                return Err(DawayaError::Integrity("عدم تطابق البصمة بعد التشفير".into()));
            }
            Err(e) => {
                let _ = fs::remove_file(&final_path);
                return Err(e);
            }
        }

        // 3) الملف الأصلي لم يتغيّر أثناء العملية؟
        if FileStamp::of(original)? != before {
            let _ = fs::remove_file(&final_path);
            return Err(DawayaError::Other("تغيّر الملف أثناء الحجر؛ لم يُنفَّذ أي إجراء".into()));
        }

        // 4) تسجيل في قاعدة البيانات.
        let original_str = original.display().to_string();
        let id = match store::insert(
            db,
            &store::NewEntry {
                original_path: &original_str,
                sha256: &sha256,
                size,
                vault_name: &vault_name,
                reason,
                now: now_secs(),
            },
        ) {
            Ok(id) => id,
            Err(e) => {
                let _ = fs::remove_file(&final_path);
                return Err(e);
            }
        };

        // 5) حذف الأصل. إن فشل تُلغى العملية كاملةً ويبقى الأصل كما كان.
        if let Err(e) = fs::remove_file(original) {
            let _ = store::delete_row(db, id);
            let _ = fs::remove_file(&final_path);
            return Err(DawayaError::io(original, e));
        }

        tracing::info!(target: "quarantine", id, "تم حجر الملف بنجاح");
        Ok(QuarantineRecord {
            id,
            original_path: original_str,
            sha256,
            size,
            vault_name,
            reason: reason.map(str::to_string),
            quarantined_at: now_secs(),
            state: QuarantineState::Quarantined,
        })
    }

    fn load_active(&self, db: &Db, id: i64) -> Result<QuarantineRecord> {
        let record = store::get(db, id)?
            .ok_or_else(|| DawayaError::Other(format!("لا يوجد عنصر حجر بالمعرّف {id}")))?;
        if record.state != QuarantineState::Quarantined {
            return Err(DawayaError::Other("هذا العنصر ليس محجوراً حالياً".into()));
        }
        Ok(record)
    }

    /// يستعيد الملف إلى مساره الأصلي، أو إلى `destination` إن أُعطي.
    pub fn restore(
        &self,
        db: &Db,
        id: i64,
        destination: Option<&Path>,
        confirmed: bool,
    ) -> Result<PathBuf> {
        require_confirmation(confirmed, "الاستعادة")?;
        let record = self.load_active(db, id)?;
        let raw_target = destination
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from(&record.original_path));
        let target = protection::resolve(&raw_target)?;

        if is_protected(&target, &self.protected_roots) {
            return Err(DawayaError::Protected(target));
        }
        if target.exists() {
            return Err(DawayaError::Other(
                "يوجد ملف في المسار المطلوب؛ اختر مساراً آخر للاستعادة".into(),
            ));
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| DawayaError::io(parent, e))?;
        }

        let vault_path = self.vault_path(&record.vault_name)?;
        let partial = target.with_extension(format!("dawaya-restore-{}.partial", now_secs()));
        let mut out = File::create_new(&partial).map_err(|e| DawayaError::io(&partial, e))?;

        let result = crypto::decrypt_to(&vault_path, &mut out, &self.key).and_then(|(sha, _)| {
            if sha != record.sha256 {
                return Err(DawayaError::Integrity("البصمة بعد الفك لا تطابق السجل".into()));
            }
            out.sync_all().map_err(|e| DawayaError::io(&partial, e))?;
            drop(out);
            if target.exists() {
                return Err(DawayaError::Other("ظهر ملف في المسار المطلوب أثناء الاستعادة".into()));
            }
            fs::rename(&partial, &target).map_err(|e| DawayaError::io(&target, e))
        });
        if let Err(e) = result {
            let _ = fs::remove_file(&partial);
            return Err(e);
        }

        if let Err(e) = fs::remove_file(&vault_path) {
            tracing::warn!(target: "quarantine", id, "استُعيد الملف لكن تعذّر حذف نسخة الخزنة: {e}");
        }
        store::set_state(db, id, QuarantineState::Restored)?;
        tracing::info!(target: "quarantine", id, "تمت استعادة الملف");
        Ok(target)
    }

    /// يحذف نسخة الخزنة نهائياً. لا يلمس أي ملف خارج الخزنة.
    pub fn delete_permanently(&self, db: &Db, id: i64, confirmed: bool) -> Result<()> {
        require_confirmation(confirmed, "الحذف النهائي")?;
        let record = self.load_active(db, id)?;
        let vault_path = self.vault_path(&record.vault_name)?;
        fs::remove_file(&vault_path).map_err(|e| DawayaError::io(&vault_path, e))?;
        store::set_state(db, id, QuarantineState::Deleted)?;
        tracing::info!(target: "quarantine", id, "تم الحذف النهائي لنسخة الخزنة");
        Ok(())
    }

    pub fn list(&self, db: &Db) -> Result<Vec<QuarantineRecord>> {
        store::list(db)
    }

    /// يتحقق من سلامة نسخة محجورة دون استعادتها (يفك التشفير ويقارن البصمة).
    pub fn verify(&self, db: &Db, id: i64) -> Result<bool> {
        let record = store::get(db, id)?
            .ok_or_else(|| DawayaError::Other(format!("لا يوجد عنصر حجر بالمعرّف {id}")))?;
        let vault_path = self.vault_path(&record.vault_name)?;
        let (sha, _) = crypto::decrypt_to(&vault_path, &mut std::io::sink(), &self.key)?;
        Ok(sha == record.sha256)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Env {
        _dir: tempfile::TempDir,
        db: Db,
        vault: Vault,
        work: PathBuf,
    }

    fn env() -> Env {
        let dir = tempfile::tempdir().unwrap();
        let work = dir.path().join("downloads");
        fs::create_dir_all(&work).unwrap();
        let vault = Vault::new(dir.path().join("vault"), VaultKey::from_bytes([9u8; 32]), vec![]).unwrap();
        Env { _dir: dir, db: Db::open_in_memory().unwrap(), vault, work }
    }

    #[test]
    fn quarantine_requires_confirmation() {
        let e = env();
        let f = e.work.join("a.txt");
        fs::write(&f, b"x").unwrap();
        assert!(e.vault.quarantine(&e.db, &f, None, false).is_err());
        assert!(f.exists(), "الأصل يجب ألا يتأثر دون موافقة");
    }

    #[test]
    fn quarantine_then_restore_is_byte_identical() {
        let e = env();
        let f = e.work.join("doc.bin");
        let original: Vec<u8> = (0..300_000u32).map(|i| (i * 7 % 256) as u8).collect();
        fs::write(&f, &original).unwrap();

        let rec = e.vault.quarantine(&e.db, &f, Some("اختبار"), true).unwrap();
        assert!(!f.exists());
        assert_eq!(rec.state, QuarantineState::Quarantined);
        assert!(e.vault.verify(&e.db, rec.id).unwrap());

        let restored = e.vault.restore(&e.db, rec.id, None, true).unwrap();
        assert_eq!(restored, f);
        assert_eq!(fs::read(&f).unwrap(), original);
        assert_eq!(store::get(&e.db, rec.id).unwrap().unwrap().state, QuarantineState::Restored);
    }

    #[test]
    fn restore_refuses_to_overwrite_existing_file() {
        let e = env();
        let f = e.work.join("b.txt");
        fs::write(&f, b"first").unwrap();
        let rec = e.vault.quarantine(&e.db, &f, None, true).unwrap();
        fs::write(&f, b"someone else's").unwrap();
        assert!(e.vault.restore(&e.db, rec.id, None, true).is_err());
        assert_eq!(fs::read(&f).unwrap(), b"someone else's");
    }

    #[test]
    fn tampered_vault_restore_fails_and_leaves_no_file() {
        let e = env();
        let f = e.work.join("c.txt");
        fs::write(&f, b"precious bytes").unwrap();
        let rec = e.vault.quarantine(&e.db, &f, None, true).unwrap();
        let vault_path = e.vault.dir().join(&rec.vault_name);
        let mut bytes = fs::read(&vault_path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        fs::write(&vault_path, bytes).unwrap();

        assert!(e.vault.restore(&e.db, rec.id, None, true).is_err());
        assert!(!f.exists());
        assert_eq!(store::get(&e.db, rec.id).unwrap().unwrap().state, QuarantineState::Quarantined);
    }

    #[test]
    fn permanent_delete_removes_only_vault_copy() {
        let e = env();
        let f = e.work.join("d.txt");
        fs::write(&f, b"bye").unwrap();
        let rec = e.vault.quarantine(&e.db, &f, None, true).unwrap();
        let vault_path = e.vault.dir().join(&rec.vault_name);
        assert!(vault_path.exists());
        assert!(e.vault.delete_permanently(&e.db, rec.id, false).is_err());
        e.vault.delete_permanently(&e.db, rec.id, true).unwrap();
        assert!(!vault_path.exists());
        assert_eq!(store::get(&e.db, rec.id).unwrap().unwrap().state, QuarantineState::Deleted);
    }

    #[test]
    fn protected_paths_cannot_be_quarantined_or_restored_into() {
        let dir = tempfile::tempdir().unwrap();
        let protected_dir = dir.path().join("protected");
        fs::create_dir_all(&protected_dir).unwrap();
        let roots = vec![crate::protection::normalize(&protected_dir.to_string_lossy())];
        let vault = Vault::new(dir.path().join("vault"), VaultKey::from_bytes([3u8; 32]), roots).unwrap();
        let db = Db::open_in_memory().unwrap();

        let f = protected_dir.join("sys.dll");
        fs::write(&f, b"x").unwrap();
        let err = vault.quarantine(&db, &f, None, true).unwrap_err();
        assert!(matches!(err, DawayaError::Protected(_)));
        assert!(f.exists());
    }

    #[test]
    fn dotdot_path_into_protected_dir_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(dir.path()).unwrap();
        let protected_dir = base.join("protected");
        let work = base.join("downloads");
        fs::create_dir_all(&protected_dir).unwrap();
        fs::create_dir_all(&work).unwrap();
        let f = protected_dir.join("sys.dll");
        fs::write(&f, b"x").unwrap();
        let roots = vec![crate::protection::normalize(&protected_dir.to_string_lossy())];
        let vault = Vault::new(base.join("vault"), VaultKey::from_bytes([4u8; 32]), roots).unwrap();
        let db = Db::open_in_memory().unwrap();

        let sneaky = work.join("..").join("protected").join("sys.dll");
        let err = vault.quarantine(&db, &sneaky, None, true).unwrap_err();
        assert!(matches!(err, DawayaError::Protected(_)));
        assert!(f.exists(), "الملف المحمي يجب ألا يُمس عبر المسار الملتف");
    }

    #[test]
    fn vault_name_validation_blocks_traversal() {
        assert!(is_valid_vault_name(&format!("{}.dwq", "a".repeat(32))));
        assert!(!is_valid_vault_name("..\\..\\windows\\system32\\x.dwq"));
        assert!(!is_valid_vault_name(&format!("{}.exe", "a".repeat(32))));
    }
}
