//! تقييم خطورة عنصر تشغيل تلقائي. دالة نقية.
//!
//! العناصر الموقّعة من Microsoft تُستبعد قبل التقييم. الأوزان ابتدائية وقابلة للضبط.

use std::path::Path;

use crate::platform::signature::SignatureState;
use crate::scanner::Severity;
use crate::scanner::heuristics::{Assessment, severity_for_score};

const SUSPICIOUS_ARGUMENT_MARKERS: &[&str] = &[
    "-encodedcommand",
    " -enc ",
    "-windowstyle hidden",
    " -w hidden",
    "bypass",
    "mshta",
    "javascript:",
    "vbscript:",
    "/i:http",
];

pub struct PersistenceFacts<'a> {
    /// المسار الفعلي للملف التنفيذي (بعد توسيع البيئة)، إن أمكن تحديده.
    pub executable: Option<&'a Path>,
    pub exists: bool,
    pub signature: SignatureState,
    pub publisher: Option<&'a str>,
    pub arguments: &'a str,
}

/// أسماء الناشر الرسمية لـ Microsoft كما يعرضها ويندوز. مطابقة تامة، لا بالبادئة.
const MICROSOFT_PUBLISHERS: &[&str] = &["Microsoft Corporation", "Microsoft Windows", "Microsoft Windows Publisher"];

pub fn is_microsoft_publisher(publisher: Option<&str>) -> bool {
    publisher.is_some_and(|p| MICROSOFT_PUBLISHERS.iter().any(|known| p.eq_ignore_ascii_case(known)))
}

fn runs_from_user_writable_location(path: &Path) -> bool {
    let normalized = path.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
    ["\\temp\\", "\\appdata\\", "\\downloads\\", "\\desktop\\", "\\users\\public\\", "\\programdata\\"]
        .iter()
        .any(|marker| normalized.contains(marker))
}

pub fn assess(facts: &PersistenceFacts<'_>) -> Assessment {
    let mut score = 0u32;
    let mut reasons = Vec::new();

    if facts.executable.is_some_and(runs_from_user_writable_location) {
        score += 30;
        reasons.push("يعمل من مجلد يسهل الكتابة فيه (Temp أو AppData أو Downloads أو Public)".to_string());
    }
    if facts.executable.is_some() && !facts.exists {
        score += 15;
        reasons.push("الملف التنفيذي المشار إليه غير موجود".to_string());
    }
    match facts.signature {
        SignatureState::Unsigned => {
            score += 20;
            reasons.push("الملف التنفيذي غير موقّع رقمياً".to_string());
        }
        SignatureState::Invalid => {
            score += 20;
            reasons.push("توقيع الملف التنفيذي غير صالح أو منتهٍ".to_string());
        }
        SignatureState::Valid | SignatureState::Unknown => {}
    }

    let lowered_args = format!(" {} ", facts.arguments.to_ascii_lowercase());
    if let Some(marker) = SUSPICIOUS_ARGUMENT_MARKERS.iter().find(|m| lowered_args.contains(*m)) {
        score += 40;
        reasons.push(format!("معاملات مشبوهة تدل على تنفيذ مخفي أو مشفّر (\"{}\")", marker.trim()));
    }

    Assessment { score, severity: severity_for_score(score), reasons }
}

pub fn severity_of(assessment: &Assessment) -> Severity {
    assessment.severity
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn facts<'a>(exe: Option<&'a Path>, exists: bool, sig: SignatureState, args: &'a str) -> PersistenceFacts<'a> {
        PersistenceFacts { executable: exe, exists, signature: sig, publisher: None, arguments: args }
    }

    #[test]
    fn signed_program_in_program_files_is_safe() {
        let p = PathBuf::from(r"C:\Program Files\Acme\acme.exe");
        let a = assess(&facts(Some(&p), true, SignatureState::Valid, "--tray"));
        assert_eq!(a.severity, Severity::Safe);
    }

    #[test]
    fn unsigned_from_temp_is_warning() {
        let p = PathBuf::from(r"C:\Users\me\AppData\Local\Temp\x.exe");
        let a = assess(&facts(Some(&p), true, SignatureState::Unsigned, ""));
        assert_eq!(a.score, 50);
        assert_eq!(a.severity, Severity::Warning);
    }

    #[test]
    fn hidden_encoded_powershell_from_temp_unsigned_is_danger() {
        let p = PathBuf::from(r"C:\Users\me\AppData\Local\Temp\ps.exe");
        let a = assess(&facts(Some(&p), true, SignatureState::Unsigned, "-w hidden -EncodedCommand SQBFAFgA"));
        assert_eq!(a.severity, Severity::Danger);
    }

    #[test]
    fn missing_target_is_flagged() {
        let p = PathBuf::from(r"C:\Users\me\Downloads\gone.exe");
        let a = assess(&facts(Some(&p), false, SignatureState::Unknown, ""));
        assert_eq!(a.score, 45);
        assert_eq!(a.severity, Severity::Warning);
    }

    #[test]
    fn microsoft_publisher_detection() {
        assert!(is_microsoft_publisher(Some("Microsoft Windows")));
        assert!(!is_microsoft_publisher(Some("Acme Corp")));
        assert!(!is_microsoft_publisher(Some("Microsoft Corp Evil Ltd")));
        assert!(!is_microsoft_publisher(None));
    }
}
