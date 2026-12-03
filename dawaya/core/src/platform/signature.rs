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

/// نتيجة فحص التوقيع: الحالة، واسم الناشر إن كان التوقيع صالحاً.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureInfo {
    pub state: SignatureState,
    pub publisher: Option<String>,
}

impl SignatureInfo {
    pub fn unknown() -> Self {
        Self { state: SignatureState::Unknown, publisher: None }
    }
}

#[cfg(windows)]
pub fn inspect_signature(path: &Path) -> SignatureInfo {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;

    use windows::Win32::Foundation::{CRYPT_E_NO_MATCH, HWND, TRUST_E_NOSIGNATURE};
    use windows::Win32::Security::Cryptography::{CERT_CONTEXT, CERT_NAME_SIMPLE_DISPLAY_TYPE};
    use windows::Win32::Security::WinTrust::{
        WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CHOICE_FILE,
        WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE, WTHelperGetProvCertFromChain,
        WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
    };
    use windows::core::{GUID, PCWSTR};

    if !path.exists() {
        return SignatureInfo::unknown();
    }
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();

    // SAFETY: كل الهياكل تبقى حيّة طوال استدعاءات WinVerifyTrust، والمؤشرات المعادة من
    // WTHelper* مرتبطة بحالة التحقق المفتوحة وتُفحص قبل الاستخدام.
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

        let state = if status == 0 {
            SignatureState::Valid
        } else if status == TRUST_E_NOSIGNATURE.0 || status == CRYPT_E_NO_MATCH.0 {
            SignatureState::Unsigned
        } else {
            SignatureState::Invalid
        };

        // اسم الناشر يُقرأ قبل إغلاق حالة التحقق.
        let mut publisher = None;
        if state == SignatureState::Valid {
            let prov = WTHelperProvDataFromStateData(data.hWVTStateData);
            if !prov.is_null() {
                let signer = WTHelperGetProvSignerFromChain(prov, 0, false, 0);
                if !signer.is_null() {
                    let cert = WTHelperGetProvCertFromChain(signer, 0);
                    if !cert.is_null() && !(*cert).pCert.is_null() {
                        publisher = cert_display_name((*cert).pCert as *const CERT_CONTEXT, CERT_NAME_SIMPLE_DISPLAY_TYPE);
                    }
                }
            }
        }

        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(HWND::default(), &mut action, &mut data as *mut _ as *mut c_void);

        SignatureInfo { state, publisher }
    }
}

#[cfg(windows)]
unsafe fn cert_display_name(
    ctx: *const windows::Win32::Security::Cryptography::CERT_CONTEXT,
    kind: u32,
) -> Option<String> {
    use windows::Win32::Security::Cryptography::CertGetNameStringW;
    // SAFETY: المؤشر صالح من حالة التحقق المفتوحة؛ الاستدعاء الأول يحسب الطول المطلوب.
    unsafe {
        let len = CertGetNameStringW(ctx, kind, 0, None, None);
        if len <= 1 {
            return None;
        }
        let mut buf = vec![0u16; len as usize];
        let written = CertGetNameStringW(ctx, kind, 0, None, Some(&mut buf));
        let n = (written as usize).saturating_sub(1).min(buf.len());
        let name = String::from_utf16_lossy(&buf[..n]).trim().to_string();
        (!name.is_empty()).then_some(name)
    }
}

#[cfg(not(windows))]
pub fn inspect_signature(_path: &Path) -> SignatureInfo {
    SignatureInfo::unknown()
}

/// الحالة فقط، للاستخدام حيث لا يلزم اسم الناشر.
pub fn check_signature(path: &Path) -> SignatureState {
    inspect_signature(path).state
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
