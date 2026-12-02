//! التحليل السلوكي البسيط ودرجة الخطورة. دالة نقية بالكامل وقابلة للاختبار بلا نظام ملفات.
//!
//! قاعدة تقليل الإنذارات الكاذبة: مؤشرات Entropy وعدم التوقيع وحدها لا تكفي لبلوغ «خطر»،
//! لأن البرامج السليمة كثيراً ما تحملها.

use std::path::Path;

use super::Severity;
use crate::platform::signature::SignatureState;

pub const ENTROPY_THRESHOLD: f64 = 7.2;
/// لا تُحسب Entropy للملفات الصغيرة جداً، لأنها غير موثوقة فيها.
pub const MIN_SIZE_FOR_ENTROPY: u64 = 1024;
pub const DANGER_THRESHOLD: u32 = 70;
pub const WARNING_THRESHOLD: u32 = 30;

const DOUBLE_EXTENSION_SUFFIXES: &[&str] = &[
    ".pdf.exe", ".doc.exe", ".docx.exe", ".xls.exe", ".xlsx.exe", ".jpg.exe", ".jpeg.exe", ".png.exe",
    ".txt.exe", ".zip.exe", ".mp3.exe", ".mp4.exe", ".pdf.scr", ".doc.scr", ".jpg.scr", ".pdf.bat",
    ".pdf.cmd", ".pdf.com", ".pdf.pif", ".pdf.msi", ".txt.scr", ".jpg.bat",
];

const EXECUTABLE_EXTENSIONS: &[&str] = &["exe", "dll", "scr", "com", "pif", "msi"];

#[derive(Debug, Clone, PartialEq)]
pub struct YaraHit {
    pub rule: String,
    pub severity: Severity,
}

/// الحقائق المستخلصة من الملف، والتي تُمرَّر إلى `assess`.
#[derive(Debug, Clone)]
pub struct FileFacts<'a> {
    pub path: &'a Path,
    pub size: u64,
    pub entropy: f64,
    pub is_pe: bool,
    pub signature: SignatureState,
    pub hash_hit: bool,
    pub yara_hits: &'a [YaraHit],
}

#[derive(Debug, Clone, PartialEq)]
pub struct Assessment {
    pub score: u32,
    pub severity: Severity,
    pub reasons: Vec<String>,
}

/// Shannon entropy بوحدة البت لكل بايت (بين 0 و8).
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

/// تحقّق من ترويسة PE: `MZ` ثم المؤشر `e_lfanew` يشير إلى `PE\0\0`.
pub fn is_pe(data: &[u8]) -> bool {
    if data.len() < 0x40 || &data[0..2] != b"MZ" {
        return false;
    }
    let offset = u32::from_le_bytes([data[0x3c], data[0x3d], data[0x3e], data[0x3f]]) as usize;
    data.get(offset..offset + 4).is_some_and(|sig| sig == b"PE\0\0")
}

fn file_name_lower(path: &Path) -> String {
    path.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()).unwrap_or_default()
}

pub fn has_double_extension(path: &Path) -> bool {
    let name = file_name_lower(path);
    DOUBLE_EXTENSION_SUFFIXES.iter().any(|suffix| name.ends_with(suffix))
}

pub fn is_in_temp_or_appdata(path: &Path) -> bool {
    let normalized = path.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
    normalized.contains("\\temp\\") || normalized.contains("\\tmp\\") || normalized.contains("\\appdata\\")
}

pub fn is_executable(path: &Path, is_pe: bool) -> bool {
    if is_pe {
        return true;
    }
    path.extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .is_some_and(|e| EXECUTABLE_EXTENSIONS.contains(&e.as_str()))
}

pub fn severity_for_score(score: u32) -> Severity {
    if score >= DANGER_THRESHOLD {
        Severity::Danger
    } else if score >= WARNING_THRESHOLD {
        Severity::Warning
    } else {
        Severity::Safe
    }
}

pub fn assess(facts: &FileFacts<'_>) -> Assessment {
    let mut score = 0u32;
    let mut reasons = Vec::new();

    if facts.hash_hit {
        score += 100;
        reasons.push("تطابق مع قائمة البصمات المعروفة للبرمجيات الخبيثة".to_string());
    }

    // مساهمة YARA تُؤخذ من أعلى تطابق واحد، لا مجموع كل القواعد، لتفادي المبالغة.
    let yara_points = facts
        .yara_hits
        .iter()
        .map(|h| match h.severity {
            Severity::Danger => 80,
            Severity::Warning => 40,
            Severity::Safe => 0,
        })
        .max()
        .unwrap_or(0);
    if yara_points > 0 {
        score += yara_points;
        let names: Vec<&str> = facts.yara_hits.iter().map(|h| h.rule.as_str()).collect();
        reasons.push(format!("تطابق قواعد YARA: {}", names.join("، ")));
    }

    let executable = is_executable(facts.path, facts.is_pe);
    if executable && is_in_temp_or_appdata(facts.path) {
        score += 25;
        reasons.push("ملف تنفيذي داخل مجلد Temp أو AppData".to_string());
    }

    if has_double_extension(facts.path) {
        score += 30;
        reasons.push("امتداد مزدوج مشبوه (مثل .pdf.exe) يخفي نوع الملف الحقيقي".to_string());
    }

    if facts.size >= MIN_SIZE_FOR_ENTROPY && facts.entropy > ENTROPY_THRESHOLD {
        score += 15;
        reasons.push(format!(
            "محتوى عشوائي المظهر (Entropy = {:.2}) يدل غالباً على تشفير أو ضغط",
            facts.entropy
        ));
    }

    if facts.is_pe {
        match facts.signature {
            SignatureState::Unsigned => {
                score += 10;
                reasons.push("ملف تنفيذي غير موقّع رقمياً".to_string());
            }
            SignatureState::Invalid => {
                score += 10;
                reasons.push("ملف تنفيذي يحمل توقيعاً غير صالح أو منتهياً".to_string());
            }
            SignatureState::Valid | SignatureState::Unknown => {}
        }
    }

    Assessment { score, severity: severity_for_score(score), reasons }
}

/// يرفع التقييم عند فشل الفحص الجزئي: لا يُعاد الملف «آمناً» لمجرد أن أحد المحركات فشل.
pub fn mark_incomplete(assessment: &mut Assessment, reason: &str) {
    assessment.reasons.push(format!("الفحص غير مكتمل: {reason}"));
    assessment.score = assessment.score.max(WARNING_THRESHOLD);
    assessment.severity = severity_for_score(assessment.score);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incomplete_scan_is_never_reported_safe() {
        let mut a = Assessment { score: 0, severity: Severity::Safe, reasons: vec![] };
        mark_incomplete(&mut a, "timeout");
        assert_eq!(a.severity, Severity::Warning);
        assert!(a.reasons[0].contains("timeout"));
    }

    #[test]
    fn incomplete_scan_keeps_higher_danger() {
        let mut a = Assessment { score: 100, severity: Severity::Danger, reasons: vec![] };
        mark_incomplete(&mut a, "timeout");
        assert_eq!(a.severity, Severity::Danger);
    }

    fn facts<'a>(path: &'a Path, hits: &'a [YaraHit]) -> FileFacts<'a> {
        FileFacts {
            path,
            size: 10_000,
            entropy: 4.0,
            is_pe: false,
            signature: SignatureState::Unknown,
            hash_hit: false,
            yara_hits: hits,
        }
    }

    #[test]
    fn plain_document_is_safe() {
        let p = Path::new(r"C:\Users\me\Documents\report.docx");
        let a = assess(&facts(p, &[]));
        assert_eq!(a.severity, Severity::Safe);
        assert_eq!(a.score, 0);
    }

    #[test]
    fn entropy_and_unsigned_alone_do_not_reach_danger() {
        // 15 + 10 = 25 فقط: لا يجب أن يبلغ «خطر» ولا حتى «تحذير».
        let p = Path::new(r"C:\Users\me\Downloads\installer.exe");
        let mut f = facts(p, &[]);
        f.size = 50_000;
        f.entropy = 7.9;
        f.is_pe = true;
        f.signature = SignatureState::Unsigned;
        let a = assess(&f);
        assert_eq!(a.score, 25);
        assert_eq!(a.severity, Severity::Safe);
    }

    #[test]
    fn unsigned_exe_in_temp_with_high_entropy_is_warning() {
        let p = Path::new(r"C:\Users\me\AppData\Local\Temp\x.exe");
        let mut f = facts(p, &[]);
        f.size = 50_000;
        f.entropy = 7.9;
        f.is_pe = true;
        f.signature = SignatureState::Unsigned;
        let a = assess(&f);
        assert_eq!(a.score, 50);
        assert_eq!(a.severity, Severity::Warning);
    }

    #[test]
    fn double_extension_in_temp_is_danger_with_all_indicators() {
        let p = Path::new(r"C:\Users\me\AppData\Local\Temp\invoice.pdf.exe");
        let mut f = facts(p, &[]);
        f.size = 50_000;
        f.entropy = 7.9;
        f.is_pe = true;
        f.signature = SignatureState::Unsigned;
        let a = assess(&f);
        assert_eq!(a.score, 80);
        assert_eq!(a.severity, Severity::Danger);
    }

    #[test]
    fn hash_hit_is_danger() {
        let p = Path::new(r"C:\Users\me\Downloads\a.bin");
        let mut f = facts(p, &[]);
        f.hash_hit = true;
        assert_eq!(assess(&f).severity, Severity::Danger);
    }

    #[test]
    fn yara_warning_hit_is_warning_not_danger() {
        let p = Path::new(r"C:\Users\me\Downloads\a.bin");
        let hits = [YaraHit { rule: "weak".into(), severity: Severity::Warning }];
        let a = assess(&facts(p, &hits));
        assert_eq!(a.severity, Severity::Warning);
    }

    #[test]
    fn entropy_of_uniform_bytes_is_eight_and_constant_is_zero() {
        let all: Vec<u8> = (0..=255u8).cycle().take(256 * 16).collect();
        assert!((shannon_entropy(&all) - 8.0).abs() < 1e-9);
        assert_eq!(shannon_entropy(&[7u8; 100]), 0.0);
    }

    #[test]
    fn pe_detection_checks_signature_at_lfanew() {
        let mut data = vec![0u8; 0x100];
        data[0] = b'M';
        data[1] = b'Z';
        data[0x3c] = 0x80;
        data[0x80..0x84].copy_from_slice(b"PE\0\0");
        assert!(is_pe(&data));
        data[0x80] = b'X';
        assert!(!is_pe(&data));
        assert!(!is_pe(b"MZ"));
    }

    #[test]
    fn double_extension_detection() {
        assert!(has_double_extension(Path::new("Invoice.PDF.exe")));
        assert!(!has_double_extension(Path::new("setup.exe")));
        assert!(!has_double_extension(Path::new("archive.tar.gz")));
    }
}
