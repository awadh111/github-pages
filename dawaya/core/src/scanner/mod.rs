//! محرك الفحص عند الطلب: جمع الملفات، بصمة SHA-256، مطابقة القائمة، قواعد YARA،
//! التحليل السلوكي، وفحص متوازٍ مع إيقاف مؤقت وإلغاء.
//!
//! المحرك لا يكتب ولا يحذف أي ملف. النتائج فقط.

pub mod blocklist;
pub mod control;
pub mod hash;
pub mod heuristics;
pub mod walk;
pub mod yara_engine;

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::error::{DawayaError, Result};
use crate::platform::signature::{SignatureState, check_signature};
use crate::protection::is_protected;
use control::ScanControl;
use hash::sha256_hex;
use heuristics::{FileFacts, assess, is_pe, shannon_entropy};
use yara_engine::{YaraEngine, new_scanner, scan_bytes};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Safe,
    Warning,
    Danger,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ScanKind {
    Quick,
    Full,
    Custom,
}

impl ScanKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            ScanKind::Quick => "quick",
            ScanKind::Full => "full",
            ScanKind::Custom => "custom",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ScanStatus {
    Completed,
    Cancelled,
}

/// نتيجة لملف مشبوه (تحذير أو خطر). الملفات الآمنة لا تُسجَّل.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Finding {
    pub path: String,
    pub sha256: String,
    pub size: u64,
    pub severity: Severity,
    pub score: u32,
    pub reasons: Vec<String>,
    /// هل يُسمح بحجر هذا الملف؟ المسارات المحمية تُفحص ولا تُحجر.
    pub can_quarantine: bool,
}

#[derive(Debug, Clone)]
pub struct ScanRequest {
    pub kind: ScanKind,
    pub roots: Vec<PathBuf>,
    pub max_file_size: u64,
    pub threads: usize,
}

/// الموارد المشتركة التي يحتاجها الفحص. تُبنى مرة واحدة قبل بدء الفحص.
pub struct ScanContext<'a> {
    pub blocklist: &'a HashSet<String>,
    pub yara: Option<&'a YaraEngine>,
    pub protected_roots: &'a [String],
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct Progress {
    pub done: u64,
    pub total: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanSummary {
    pub kind: ScanKind,
    pub status: ScanStatus,
    pub files_found: u64,
    pub files_scanned: u64,
    pub skipped_too_large: u64,
    pub errors: u64,
    pub findings: Vec<Finding>,
}

const PROGRESS_INTERVAL: Duration = Duration::from_millis(250);

enum Outcome {
    Clean,
    Finding(Finding),
    TooLarge,
}

#[derive(Default)]
struct WorkerResult {
    findings: Vec<Finding>,
    scanned: u64,
    skipped: u64,
    errors: u64,
}

fn process_file(
    path: &Path,
    max_file_size: u64,
    ctx: &ScanContext<'_>,
    yara: &mut Option<yara_x::Scanner<'_>>,
) -> Result<Outcome> {
    let size = std::fs::metadata(path).map_err(|e| DawayaError::io(path, e))?.len();
    if size > max_file_size {
        return Ok(Outcome::TooLarge);
    }
    let data = std::fs::read(path).map_err(|e| DawayaError::io(path, e))?;

    let sha256 = sha256_hex(&data);
    let hash_hit = ctx.blocklist.contains(&sha256);
    let entropy = shannon_entropy(&data);
    let pe = is_pe(&data);
    let yara_hits = match yara.as_mut() {
        Some(scanner) => scan_bytes(scanner, &data)?,
        None => Vec::new(),
    };
    let signature = if pe { check_signature(path) } else { SignatureState::Unknown };

    let assessment = assess(&FileFacts {
        path,
        size,
        entropy,
        is_pe: pe,
        signature,
        hash_hit,
        yara_hits: &yara_hits,
    });

    if assessment.severity == Severity::Safe {
        return Ok(Outcome::Clean);
    }
    Ok(Outcome::Finding(Finding {
        path: path.display().to_string(),
        sha256,
        size,
        severity: assessment.severity,
        score: assessment.score,
        reasons: assessment.reasons,
        can_quarantine: !is_protected(path, ctx.protected_roots),
    }))
}

#[allow(clippy::too_many_arguments)]
fn worker(
    files: &[PathBuf],
    next: &AtomicUsize,
    done: &AtomicU64,
    req: &ScanRequest,
    ctx: &ScanContext<'_>,
    control: &ScanControl,
    on_progress: &(dyn Fn(Progress) + Sync),
    last_emit: &Mutex<Instant>,
) -> WorkerResult {
    let mut local = WorkerResult::default();
    let mut yara = ctx.yara.map(|engine| new_scanner(engine.rules()));
    let total = files.len() as u64;

    loop {
        if !control.wait_if_paused() {
            break;
        }
        let index = next.fetch_add(1, Ordering::Relaxed);
        if index >= files.len() {
            break;
        }
        let path = &files[index];

        // عزل أي panic داخل معالجة ملف واحد حتى لا يُسقط الفحص كله.
        let attempt = catch_unwind(AssertUnwindSafe(|| {
            process_file(path, req.max_file_size, ctx, &mut yara)
        }));
        match attempt {
            Ok(Ok(Outcome::Clean)) => local.scanned += 1,
            Ok(Ok(Outcome::Finding(f))) => {
                local.scanned += 1;
                local.findings.push(f);
            }
            Ok(Ok(Outcome::TooLarge)) => local.skipped += 1,
            Ok(Err(err)) => {
                local.errors += 1;
                tracing::warn!(target: "scanner", path = %path.display(), "تعذّر فحص الملف: {err}");
            }
            Err(_) => {
                local.errors += 1;
                tracing::error!(target: "scanner", path = %path.display(), "انهيار داخلي أثناء فحص الملف");
            }
        }

        let finished = done.fetch_add(1, Ordering::Relaxed) + 1;
        let mut last = last_emit.lock().unwrap_or_else(|e| e.into_inner());
        if finished == total || last.elapsed() >= PROGRESS_INTERVAL {
            *last = Instant::now();
            drop(last);
            on_progress(Progress { done: finished, total });
        }
    }
    local
}

/// ينفذ الفحص. يعيد ملخصاً دائماً حتى عند الإلغاء أو الأخطاء الجزئية.
pub fn run_scan(
    req: &ScanRequest,
    ctx: &ScanContext<'_>,
    control: &ScanControl,
    on_progress: &(dyn Fn(Progress) + Sync),
) -> ScanSummary {
    let collected = walk::collect_files(&req.roots, control);
    let files = &collected.files;
    let next = AtomicUsize::new(0);
    let done = AtomicU64::new(0);
    let last_emit = Mutex::new(Instant::now() - PROGRESS_INTERVAL);
    let threads = req.threads.max(1);

    let mut summary = ScanSummary {
        kind: req.kind,
        status: ScanStatus::Completed,
        files_found: files.len() as u64,
        files_scanned: 0,
        skipped_too_large: 0,
        errors: collected.walk_errors,
        findings: Vec::new(),
    };

    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..threads)
            .map(|_| {
                scope.spawn(|| {
                    worker(files, &next, &done, req, ctx, control, on_progress, &last_emit)
                })
            })
            .collect();
        for handle in handles {
            match handle.join() {
                Ok(local) => {
                    summary.files_scanned += local.scanned;
                    summary.skipped_too_large += local.skipped;
                    summary.errors += local.errors;
                    summary.findings.extend(local.findings);
                }
                Err(_) => {
                    summary.errors += 1;
                    tracing::error!(target: "scanner", "انهار أحد خيوط الفحص");
                }
            }
        }
    });

    if control.is_cancelled() {
        summary.status = ScanStatus::Cancelled;
    }
    summary.findings.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.path.cmp(&b.path)));
    summary
}

fn is_under(child: &Path, parent: &Path) -> bool {
    child.starts_with(parent) && child != parent
}

/// مجلدات الفحص السريع. تُحذف المجلدات غير الموجودة والمتداخلة لتفادي فحص الملف مرتين.
pub fn quick_scan_roots() -> Vec<PathBuf> {
    let env = |key: &str| std::env::var_os(key).map(PathBuf::from);
    let mut roots = Vec::new();
    if let Some(profile) = env("USERPROFILE") {
        roots.push(profile.join("Downloads"));
        roots.push(profile.join("Desktop"));
    }
    if let Some(temp) = env("TEMP") {
        roots.push(temp);
    }
    if let Some(appdata) = env("APPDATA") {
        roots.push(appdata.join(r"Microsoft\Windows\Start Menu\Programs\Startup"));
        roots.push(appdata);
    }
    if let Some(local) = env("LOCALAPPDATA") {
        roots.push(local);
    }
    if let Some(program_data) = env("ProgramData") {
        roots.push(program_data.join(r"Microsoft\Windows\Start Menu\Programs\StartUp"));
    }
    normalize_roots(roots)
}

/// كل محركات الأقراص الموجودة بصيغة `X:\`.
pub fn full_scan_roots() -> Vec<PathBuf> {
    (b'A'..=b'Z')
        .map(|letter| PathBuf::from(format!("{}:\\", letter as char)))
        .filter(|p| p.exists())
        .collect()
}

/// يزيل المكررات والمجلدات المتداخلة داخل مجلدات أخرى مطلوبة.
pub fn normalize_roots(mut roots: Vec<PathBuf>) -> Vec<PathBuf> {
    roots.retain(|p| p.exists());
    roots.sort();
    roots.dedup();
    let snapshot = roots.clone();
    roots.retain(|candidate| !snapshot.iter().any(|other| is_under(candidate, other)));
    roots
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_roots_are_removed() {
        let dir = tempfile::tempdir().unwrap();
        let outer = dir.path().join("outer");
        let inner = outer.join("inner");
        std::fs::create_dir_all(&inner).unwrap();
        let result = normalize_roots(vec![inner.clone(), outer.clone(), outer.clone()]);
        assert_eq!(result, vec![outer]);
    }

    #[test]
    fn missing_roots_are_dropped() {
        let result = normalize_roots(vec![PathBuf::from("/definitely/not/here/xyz")]);
        assert!(result.is_empty());
    }

    #[test]
    fn cancelled_scan_reports_cancelled_status() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.txt"), b"hello").unwrap();
        let blocklist = HashSet::new();
        let protected: Vec<String> = Vec::new();
        let ctx = ScanContext { blocklist: &blocklist, yara: None, protected_roots: &protected };
        let req = ScanRequest {
            kind: ScanKind::Custom,
            roots: vec![dir.path().to_path_buf()],
            max_file_size: 1024,
            threads: 2,
        };
        let control = ScanControl::new();
        control.cancel();
        let summary = run_scan(&req, &ctx, &control, &|_| {});
        assert_eq!(summary.status, ScanStatus::Cancelled);
        assert_eq!(summary.files_scanned, 0);
    }
}
