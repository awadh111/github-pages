//! قائمة المسارات المحمية الثابتة. هذه القائمة مرجعها الكود نفسه ولا تُعدَّل من الواجهة.
//! تُفرض داخل وحدة الحجر والحذف، فلا يمكن تجاوزها من طبقة العرض.

use std::path::Path;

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
    fn user_downloads_is_not_protected() {
        assert!(!is_protected(Path::new(r"C:\Users\me\Downloads\setup.exe"), &roots()));
    }
}
