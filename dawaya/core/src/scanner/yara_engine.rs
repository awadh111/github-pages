//! تحميل قواعد YARA من مجلد وتطبيقها. يستخدم yara-x (ترخيص BSD-3-Clause).
//!
//! كل ملف `.yar` يُترجَم بشكل مستقل: الملف المعطوب يُسجَّل ويُتخطى ولا يُسقط بقية القواعد.
//! يُقرأ مستوى الخطورة من حقل `severity` في metadata القاعدة (`danger` أو `warning` أو `safe`)،
//! والافتراضي `warning` حتى لا تتحول قاعدة غير مُعايَرة إلى إنذار «خطر» تلقائياً.

use std::path::{Path, PathBuf};
use std::time::Duration;

use yara_x::{Compiler, MetaValue, Rules, Scanner};

use super::Severity;
use crate::error::{DawayaError, Result};
use crate::scanner::heuristics::YaraHit;

/// أقصى زمن لفحص ملف واحد بقواعد YARA، حماية من القواعد الثقيلة.
pub const YARA_TIMEOUT: Duration = Duration::from_secs(10);

pub struct YaraEngine {
    rules: Rules,
    loaded_files: usize,
    load_errors: Vec<String>,
}

impl YaraEngine {
    /// يترجم كل ملفات `.yar` و`.yara` في المجلد. يعيد محركاً حتى لو فشل بعض الملفات.
    pub fn load_dir(dir: &Path) -> Result<Self> {
        let entries = std::fs::read_dir(dir).map_err(|e| DawayaError::io(dir, e))?;
        let mut paths: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| {
                p.extension()
                    .map(|x| x.eq_ignore_ascii_case("yar") || x.eq_ignore_ascii_case("yara"))
                    .unwrap_or(false)
            })
            .collect();
        paths.sort();

        let mut compiler = Compiler::new();
        let mut loaded_files = 0usize;
        let mut load_errors = Vec::new();

        for path in paths {
            let source = match std::fs::read_to_string(&path) {
                Ok(s) => s,
                Err(e) => {
                    load_errors.push(format!("{}: {e}", path.display()));
                    continue;
                }
            };
            match compiler.add_source(source.as_str()) {
                Ok(_) => loaded_files += 1,
                Err(e) => load_errors.push(format!("{}: {e}", path.display())),
            }
        }
        for err in load_errors.iter() {
            tracing::warn!(target: "yara", "تخطي ملف قواعد معطوب: {err}");
        }

        Ok(Self { rules: compiler.build(), loaded_files, load_errors })
    }

    pub fn rules(&self) -> &Rules {
        &self.rules
    }

    pub fn loaded_files(&self) -> usize {
        self.loaded_files
    }

    pub fn load_errors(&self) -> &[String] {
        &self.load_errors
    }
}

/// يطبّق القواعد على بيانات في الذاكرة باستخدام ماسح يخص الخيط الحالي.
pub fn scan_bytes(scanner: &mut Scanner<'_>, data: &[u8]) -> Result<Vec<YaraHit>> {
    let results = scanner.scan(data).map_err(|e| DawayaError::Yara(e.to_string()))?;
    Ok(results
        .matching_rules()
        .map(|rule| YaraHit {
            rule: rule.identifier().to_string(),
            severity: severity_of(&rule),
        })
        .collect())
}

pub fn new_scanner(rules: &Rules) -> Scanner<'_> {
    let mut scanner = Scanner::new(rules);
    scanner.set_timeout(YARA_TIMEOUT);
    scanner
}

fn severity_of(rule: &yara_x::Rule<'_, '_>) -> Severity {
    for (key, value) in rule.metadata() {
        if let (true, MetaValue::String(s)) = (key.eq_ignore_ascii_case("severity"), value) {
            return match s.trim().to_ascii_lowercase().as_str() {
                "danger" => Severity::Danger,
                "safe" => Severity::Safe,
                _ => Severity::Warning,
            };
        }
    }
    Severity::Warning
}
