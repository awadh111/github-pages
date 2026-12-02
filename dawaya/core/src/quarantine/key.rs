//! مفتاح الخزنة: 256 بت عشوائياً. يُحفظ مغلّفاً بـ DPAPI ولا يُكتب صريحاً على القرص.

use std::fmt;
use std::path::Path;

use crate::error::{DawayaError, Result};
use crate::platform::dpapi;

pub const KEY_LEN: usize = 32;

#[derive(Clone, PartialEq, Eq)]
pub struct VaultKey([u8; KEY_LEN]);

impl VaultKey {
    pub fn generate() -> Result<Self> {
        let mut bytes = [0u8; KEY_LEN];
        random_fill(&mut bytes)?;
        Ok(Self(bytes))
    }

    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl Drop for VaultKey {
    fn drop(&mut self) {
        // مسح بسيط للذاكرة قبل التحرير.
        self.0.iter_mut().for_each(|b| *b = 0);
    }
}

impl fmt::Debug for VaultKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VaultKey(<redacted>)")
    }
}

/// يحمّل المفتاح من الملف المغلّف، أو ينشئ مفتاحاً جديداً إن لم يوجد.
pub fn load_or_create(path: &Path) -> Result<VaultKey> {
    if path.exists() {
        let blob = std::fs::read(path).map_err(|e| DawayaError::io(path, e))?;
        let plain = dpapi::unprotect(&blob)?;
        let bytes: [u8; KEY_LEN] = plain
            .as_slice()
            .try_into()
            .map_err(|_| DawayaError::Crypto("طول مفتاح الخزنة غير صالح".into()))?;
        return Ok(VaultKey::from_bytes(bytes));
    }
    let key = VaultKey::generate()?;
    let blob = dpapi::protect(key.as_bytes())?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| DawayaError::io(parent, e))?;
    }
    std::fs::write(path, blob).map_err(|e| DawayaError::io(path, e))?;
    Ok(key)
}

/// عشوائية من نظام التشغيل.
pub fn random_fill(buf: &mut [u8]) -> Result<()> {
    getrandom::fill(buf).map_err(|e| DawayaError::Crypto(format!("تعذّر توليد عشوائية: {e}")))
}
