//! اختبار end-to-end لملف EICAR: كشف، حجر، استعادة، تطابق بايت لبايت.
//! الملف غير ضار ويُبنى من أجزاء داخل الاختبار حتى لا يحمل المستودع النص نفسه.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use dawaya_core::db::Db;
use dawaya_core::protection::normalize;
use dawaya_core::quarantine::key::VaultKey;
use dawaya_core::quarantine::{QuarantineState, Vault};
use dawaya_core::scanner::control::ScanControl;
use dawaya_core::scanner::hash::sha256_hex;
use dawaya_core::scanner::yara_engine::YaraEngine;
use dawaya_core::scanner::{ScanContext, ScanKind, ScanRequest, Severity, run_scan};

fn eicar_bytes() -> Vec<u8> {
    let parts = [
        "X5O!P%@AP[4\\PZX54(P^)7CC)7}$",
        "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!",
        "$H+H*",
    ];
    parts.concat().into_bytes()
}

fn rules_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../rules")
}

#[test]
fn eicar_is_detected_quarantined_and_restored() {
    let work = tempfile::tempdir().unwrap();
    let app = tempfile::tempdir().unwrap();
    let downloads = work.path().join("Downloads");
    std::fs::create_dir_all(&downloads).unwrap();
    let sample = downloads.join("invoice.com");
    let original = eicar_bytes();
    std::fs::write(&sample, &original).unwrap();

    // البصمة معروفة لنا: نضيفها إلى قائمة البصمات كما يفعل الاستيراد الحقيقي.
    let mut blocklist = HashSet::new();
    blocklist.insert(sha256_hex(&original));
    let yara = YaraEngine::load_dir(&rules_dir()).unwrap();
    assert!(yara.load_errors().is_empty(), "قواعد EICAR يجب أن تُترجم: {:?}", yara.load_errors());
    assert!(yara.loaded_files() >= 1);

    let protected: Vec<String> = vec![];
    let ctx = ScanContext { blocklist: &blocklist, yara: Some(&yara), protected_roots: &protected };
    let req = ScanRequest {
        kind: ScanKind::Custom,
        roots: vec![downloads.clone()],
        max_file_size: 10 * 1024 * 1024,
        threads: 2,
    };
    let summary = run_scan(&req, &ctx, &ScanControl::new(), &|_| {});
    assert_eq!(summary.findings.len(), 1, "يجب كشف ملف EICAR واحد");
    let finding = &summary.findings[0];
    assert_eq!(finding.severity, Severity::Danger);
    assert!(finding.can_quarantine);
    assert!(finding.reasons.iter().any(|r| r.contains("EICAR_Test_File")));

    // 1) الحجر
    let db = Db::open_in_memory().unwrap();
    let vault = Vault::new(app.path().join("vault"), VaultKey::from_bytes([5u8; 32]), vec![]).unwrap();
    let record = vault.quarantine(&db, &sample, Some("EICAR"), true).unwrap();
    assert!(!sample.exists(), "يجب أن يختفي الأصل من مكانه بعد الحجر");
    assert_eq!(record.state, QuarantineState::Quarantined);
    assert!(vault.verify(&db, record.id).unwrap());

    // 2) الاستعادة بتطابق بايت لبايت
    let restored = vault.restore(&db, record.id, None, true).unwrap();
    assert_eq!(restored, sample);
    assert_eq!(std::fs::read(&sample).unwrap(), original);
}

#[test]
fn clean_files_produce_no_findings() {
    let work = tempfile::tempdir().unwrap();
    std::fs::write(work.path().join("notes.txt"), b"ordinary notes").unwrap();
    std::fs::write(work.path().join("photo.jpg"), vec![0xffu8, 0xd8, 0xff, 0xe0, 1, 2, 3]).unwrap();

    let blocklist = HashSet::new();
    let protected: Vec<String> = vec![normalize(r"C:\Windows")];
    let ctx = ScanContext { blocklist: &blocklist, yara: None, protected_roots: &protected };
    let req = ScanRequest {
        kind: ScanKind::Custom,
        roots: vec![work.path().to_path_buf()],
        max_file_size: 1024 * 1024,
        threads: 4,
    };
    let summary = run_scan(&req, &ctx, &ScanControl::new(), &|_| {});
    assert_eq!(summary.files_scanned, 2);
    assert!(summary.findings.is_empty());
    assert_eq!(summary.errors, 0);
}

#[test]
fn oversized_files_are_skipped_not_failed() {
    let work = tempfile::tempdir().unwrap();
    std::fs::write(work.path().join("big.bin"), vec![1u8; 5000]).unwrap();
    let blocklist = HashSet::new();
    let ctx = ScanContext { blocklist: &blocklist, yara: None, protected_roots: &[] };
    let req = ScanRequest {
        kind: ScanKind::Custom,
        roots: vec![work.path().to_path_buf()],
        max_file_size: 1000,
        threads: 1,
    };
    let summary = run_scan(&req, &ctx, &ScanControl::new(), &|_| {});
    assert_eq!(summary.skipped_too_large, 1);
    assert_eq!(summary.errors, 0);
}

#[test]
fn eicar_hash_constant_matches_reference() {
    // البصمة المرجعية المعروفة لملف EICAR القياسي (68 بايت).
    assert_eq!(
        sha256_hex(&eicar_bytes()),
        "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
    );
}

#[cfg(windows)]
#[test]
fn program_files_has_no_danger_false_positives() {
    // اختبار الإنذارات الكاذبة: مجلد Program Files فيه برامج سليمة شائعة.
    let blocklist = HashSet::new();
    let yara = YaraEngine::load_dir(&rules_dir()).unwrap();
    let ctx = ScanContext { blocklist: &blocklist, yara: Some(&yara), protected_roots: &[] };
    let req = ScanRequest {
        kind: ScanKind::Custom,
        roots: vec![PathBuf::from(r"C:\Program Files")],
        max_file_size: 20 * 1024 * 1024,
        threads: 4,
    };
    let summary = run_scan(&req, &ctx, &ScanControl::new(), &|_| {});
    let danger: Vec<_> = summary.findings.iter().filter(|f| f.severity == Severity::Danger).collect();
    assert!(danger.is_empty(), "إنذارات خطر كاذبة: {:?}", danger.iter().map(|f| &f.path).collect::<Vec<_>>());
}
