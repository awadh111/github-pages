//! تجميع قائمة الملفات من الجذور. لا يتبع الروابط الرمزية لتفادي الحلقات والخروج عن النطاق.

use std::path::PathBuf;

use walkdir::WalkDir;

use super::control::ScanControl;

#[derive(Debug, Default)]
pub struct Collected {
    pub files: Vec<PathBuf>,
    pub walk_errors: u64,
}

pub fn collect_files(roots: &[PathBuf], control: &ScanControl) -> Collected {
    let mut out = Collected::default();
    'roots: for root in roots {
        for entry in WalkDir::new(root).follow_links(false) {
            if control.is_cancelled() {
                break 'roots;
            }
            match entry {
                Ok(e) if e.file_type().is_file() => out.files.push(e.into_path()),
                Ok(_) => {}
                Err(err) => {
                    out.walk_errors += 1;
                    tracing::warn!(target: "scanner", "تعذّر قراءة مدخل أثناء جمع الملفات: {err}");
                }
            }
        }
    }
    out
}
