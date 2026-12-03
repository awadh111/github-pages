//! قراءة قيم السجل للفحوص. على غير Windows تُرجع كل القيم `None` فتصبح النتائج «غير معروفة».

use std::io;

use super::AuditItem;
use super::checks;

const FIREWALL_POLICY: &str = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy";
const DEFENDER_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection";
const UAC_POLICY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
const SMB_SERVER: &str = r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters";
const WU_AU_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU";

/// يقرأ قيمة DWORD من HKLM. المفتاح أو القيمة غير الموجودة تعطي `None` وليست خطأ.
#[cfg(windows)]
fn read_hklm_dword(path: &str, name: &str) -> io::Result<Option<u32>> {
    use winreg::RegKey;
    use winreg::enums::HKEY_LOCAL_MACHINE;

    let key = match RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(path) {
        Ok(key) => key,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    match key.get_value::<u32, _>(name) {
        Ok(value) => Ok(Some(value)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

#[cfg(not(windows))]
fn read_hklm_dword(_path: &str, _name: &str) -> io::Result<Option<u32>> {
    Ok(None)
}

/// يقرأ قيمة ويسجل أي خطأ في القائمة دون إيقاف الفحص.
fn read(path: &str, name: &str, errors: &mut Vec<String>) -> Option<u32> {
    match read_hklm_dword(path, name) {
        Ok(value) => value,
        Err(e) => {
            errors.push(format!("تعذّرت قراءة {path}\\{name}: {e}"));
            None
        }
    }
}

/// يجمع كل الفحوص بالترتيب، ويعيد النتائج مع الأخطاء.
pub fn collect() -> (Vec<AuditItem>, Vec<String>) {
    let mut errors = Vec::new();

    let firewall_states = [
        ("المجال", read_profile(FIREWALL_POLICY, "DomainProfile", &mut errors)),
        ("الخاص", read_profile(FIREWALL_POLICY, "StandardProfile", &mut errors)),
        ("العام", read_profile(FIREWALL_POLICY, "PublicProfile", &mut errors)),
    ];

    let items = vec![
        checks::firewall(firewall_states),
        checks::defender_realtime(read(DEFENDER_POLICY, "DisableRealtimeMonitoring", &mut errors)),
        checks::uac(read(UAC_POLICY, "EnableLUA", &mut errors)),
        checks::smb1(read(SMB_SERVER, "SMB1", &mut errors)),
        checks::windows_update(read(WU_AU_POLICY, "NoAutoUpdate", &mut errors)),
        checks::bitlocker(),
    ];
    (items, errors)
}

/// قيمة EnableFirewall لملف شبكة واحد.
fn read_profile(base: &str, profile: &str, errors: &mut Vec<String>) -> Option<u32> {
    read(&format!(r"{base}\{profile}"), "EnableFirewall", errors)
}
