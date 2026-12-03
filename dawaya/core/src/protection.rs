//! قائمة المسارات المحمية الثابتة. هذه القائمة مرجعها الكود نفسه ولا تُعدَّل من الواجهة.
//! تُفرض داخل وحدة الحجر والحذف، فلا يمكن تجاوزها من طبقة العرض.

use std::path::{Component, Path, PathBuf};

use crate::error::{DawayaError, Result};

/// يحوّل المسار إلى موقعه الفعلي: يحل `..` والروابط والـ junctions عبر canonicalize.
/// للمسارات غير الموجودة يُحل أقرب أب موجود ثم تُلحق بقية المكونات.
/// يفشل بإغلاق آمن (Err) إن كان فيه `..` لا يمكن حله.
pub fn resolve(path: &Path) -> Result<PathBuf> {
    if let Ok(real) = std::fs::canonicalize(path) {
        return Ok(strip_verbatim(real));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(DawayaError::Protected(path.to_path_buf()));
    }
    match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) if !parent.as_os_str().is_empty() => Ok(resolve(parent)?.join(name)),
        _ => Err(DawayaError::Other(format!("تعذّر تحديد المسار الفعلي: {}", path.display()))),
    }
}

/// يزيل بادئة `\\?\` التي يضيفها canonicalize على ويندوز حتى تطابق المقارنة النصية.
fn strip_verbatim(path: PathBuf) -> PathBuf {
    let text = path.to_string_lossy().into_owned();
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = text.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        path
    }
}

/// يحوّل المسار إلى صيغة موحّدة للمقارنة: فواصل ويندوز، أحرف صغيرة، بلا لاحقة.
pub fn normalize(path: &str) -> String {
    path.replace('/', "\\").trim_end_matches('\\').to_lowercase()
}

/// المسارات المحمية الافتراضية، مع مسار بيانات التطبيق المعطى.
pub fn default_protected_roots(app_data_dir: Option<&Path>) -> Vec<String> {
    let env_or = |key: &str, fallback: &str| std::env::var(key).unwrap_or_else(|_| fallback.to_string());

    let system_root = env_or("SystemRoot", r"C:\Windows");
    let program_files = env_or("ProgramFiles", r"C:\Program Files");
    let program_files_x86 = env_or("ProgramFiles(x86)", r"C:\Program Files (x86)");
    let program_data = env_or("ProgramData", r"C:\ProgramData");

    let mut roots = vec![
        system_root,
        r"C:\Windows".to_string(),
        program_files,
        program_files_x86,
        format!(r"{program_data}\Microsoft"),
    ];
    if let Some(dir) = app_data_dir {
        roots.push(dir.to_string_lossy().into_owned());
    }
    roots.into_iter().map(|r| normalize(&r)).collect()
}

/// هل المسار يقع داخل أي مسار محمي (بما فيه المسار نفسه)؟
pub fn is_protected(path: &Path, roots: &[String]) -> bool {
    let candidate = normalize(&path.to_string_lossy());
    roots.iter().any(|root| {
        candidate == *root || candidate.starts_with(&format!("{root}\\"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roots() -> Vec<String> {
        vec![normalize(r"C:\Windows"), normalize(r"C:\Program Files")]
    }

    #[test]
    fn system32_is_protected() {
        assert!(is_protected(Path::new(r"C:\Windows\System32\kernel32.dll"), &roots()));
    }

    #[test]
    fn comparison_is_case_insensitive() {
        assert!(is_protected(Path::new(r"c:\WINDOWS\system32\x.dll"), &roots()));
    }

    #[test]
    fn program_files_is_protected() {
        assert!(is_protected(Path::new(r"C:\Program Files\App\app.exe"), &roots()));
    }

    #[test]
    fn similar_prefix_is_not_protected() {
        // "WindowsApps" ليس داخل "Windows"
        assert!(!is_protected(Path::new(r"C:\WindowsApps\x.exe"), &roots()));
    }

    #[test]
    fn resolve_collapses_parent_segments() {
        let dir = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::create_dir_all(base.join("a")).unwrap();
        std::fs::write(base.join("a").join("f.txt"), b"x").unwrap();
        let tricky = base.join("a").join("..").join("a").join("f.txt");
        assert_eq!(resolve(&tricky).unwrap(), base.join("a").join("f.txt"));
    }

    #[test]
    fn resolve_handles_missing_tail_and_refuses_unresolvable_parent_segments() {
        let dir = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(dir.path()).unwrap();
        let missing = base.join("new-dir").join("x.bin");
        assert_eq!(resolve(&missing).unwrap(), base.join("new-dir").join("x.bin"));
        let bad = base.join("nope").join("..").join("..").join("x.bin");
        assert!(resolve(&bad).is_err());
    }

    #[test]
    fn user_downloads_is_not_protected() {
        assert!(!is_protected(Path::new(r"C:\Users\me\Downloads\setup.exe"), &roots()));
    }
}
