//! حالة التوقيع الرقمي لملف (WinVerifyTrust). للقراءة فقط ولا تُعدِّل الملف.

use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureState {
    /// موقّع وتوقيعه صالح وموثوق.
    Valid,
    /// موقّع لكن التوقيع غير صالح أو منتهٍ أو غير موثوق أو ملفه عُدّل.
    Invalid,
    /// لا يحمل توقيعاً رقمياً.
    Unsigned,
    /// تعذّر التحقق (غير ويندوز، أو خطأ في الوصول).
    Unknown,
}

impl SignatureState {
    pub fn label_ar(&self) -> &'static str {
        match self {
            Self::Valid => "موقّع وموثوق",
            Self::Invalid => "توقيع غير صالح",
            Self::Unsigned => "غير موقّع",
            Self::Unknown => "غير معروف",
        }
    }
}

#[cfg(windows)]
pub fn check_signature(path: &Path) -> SignatureState {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;

    use windows::Win32::Foundation::{CRYPT_E_NO_MATCH, HWND, TRUST_E_NOSIGNATURE};
    use windows::Win32::Security::WinTrust::{
        WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CHOICE_FILE,
        WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE, WinVerifyTrust,
    };
    use windows::core::{GUID, PCWSTR};

    if !path.exists() {
        return SignatureState::Unknown;
    }
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();

    // SAFETY: كل الهياكل المستخدمة تبقى حيّة طوال استدعاءات WinVerifyTrust، والمؤشرات صالحة.
    unsafe {
        let mut file_info: WINTRUST_FILE_INFO = std::mem::zeroed();
        file_info.cbStruct = std::mem::size_of::<WINTRUST_FILE_INFO>() as u32;
        file_info.pcwszFilePath = PCWSTR(wide.as_ptr());

        let mut data: WINTRUST_DATA = std::mem::zeroed();
        data.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
        data.dwUIChoice = WTD_UI_NONE;
        data.fdwRevocationChecks = WTD_REVOKE_NONE;
        data.dwUnionChoice = WTD_CHOICE_FILE;
        data.Anonymous = WINTRUST_DATA_0 { pFile: &mut file_info as *mut _ };
        data.dwStateAction = WTD_STATEACTION_VERIFY;

        let mut action: GUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let status = WinVerifyTrust(HWND::default(), &mut action, &mut data as *mut _ as *mut c_void);

        // إغلاق حالة التحقق لتحرير الموارد.
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(HWND::default(), &mut action, &mut data as *mut _ as *mut c_void);

        if status == 0 {
            SignatureState::Valid
        } else if status == TRUST_E_NOSIGNATURE.0 || status == CRYPT_E_NO_MATCH.0 {
            SignatureState::Unsigned
        } else {
            SignatureState::Invalid
        }
    }
}

#[cfg(not(windows))]
pub fn check_signature(_path: &Path) -> SignatureState {
    SignatureState::Unknown
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_file_is_unknown() {
        let p = Path::new("definitely-missing-file-xyz.exe");
        assert_eq!(check_signature(p), SignatureState::Unknown);
    }
}
