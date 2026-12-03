//! أنواع الأخطاء المشتركة. لا يُستخدم `panic` في الكود الإنتاجي؛ كل خطأ يُعاد هنا ويُسجَّل.

use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum DawayaError {
    #[error("خطأ في الوصول إلى {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("خطأ في قاعدة البيانات: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("خطأ في قواعد YARA: {0}")]
    Yara(String),
    #[error("خطأ في قائمة البصمات: {0}")]
    Csv(#[from] csv::Error),
    #[error("المسار محمي ولا يمكن تنفيذ هذه العملية عليه: {0}")]
    Protected(PathBuf),
    #[error("فشل التشفير أو فك التشفير: {0}")]
    Crypto(String),
    #[error("تحقق من السلامة فشل: {0}")]
    Integrity(String),
    #[error("{0}")]
    Other(String),
}

pub type Result<T> = std::result::Result<T, DawayaError>;

impl DawayaError {
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io { path: path.into(), source }
    }
}
