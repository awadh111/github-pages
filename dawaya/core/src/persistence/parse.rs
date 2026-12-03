//! تحليل نصوص الأوامر: فصل الملف التنفيذي عن المعاملات، توسيع متغيرات البيئة،
//! وقراءة ملفات المهام المجدولة (XML بترميز UTF-16 غالباً). كلها دوال نقية.

const EXECUTABLE_EXTENSIONS: &[&str] = &[".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".msi", ".scr", ".com"];

/// يفصل الأمر إلى (الملف التنفيذي، المعاملات).
/// يدعم: `"C:\Program Files\x\a.exe" -s`، و`C:\Program Files\x\a.exe -s`، و`rundll32 x.dll,Fn`.
pub fn split_command(command: &str) -> (String, String) {
    let trimmed = command.trim();
    if let Some(rest) = trimmed.strip_prefix('"') {
        return match rest.find('"') {
            Some(end) => (rest[..end].to_string(), rest[end + 1..].trim().to_string()),
            None => (rest.to_string(), String::new()),
        };
    }

    let lower = trimmed.to_ascii_lowercase();
    let mut best_end: Option<usize> = None;
    for ext in EXECUTABLE_EXTENSIONS {
        let mut from = 0;
        while let Some(pos) = lower[from..].find(ext) {
            let end = from + pos + ext.len();
            let boundary = lower[end..].chars().next().is_none_or(|c| c.is_whitespace() || c == ',');
            if boundary {
                best_end = Some(best_end.map_or(end, |b: usize| b.min(end)));
                break;
            }
            from = end;
        }
    }
    match best_end {
        Some(end) => (trimmed[..end].to_string(), trimmed[end..].trim().to_string()),
        None => match trimmed.split_once(char::is_whitespace) {
            Some((exe, args)) => (exe.to_string(), args.trim().to_string()),
            None => (trimmed.to_string(), String::new()),
        },
    }
}

/// يوسّع `%NAME%` باستخدام الدالة المعطاة. المتغير غير المعروف يبقى كما هو.
pub fn expand_env(input: &str, lookup: impl Fn(&str) -> Option<String>) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('%') {
            Some(end) if end > 0 => {
                let name = &after[..end];
                match lookup(name) {
                    Some(value) => out.push_str(&value),
                    None => {
                        out.push('%');
                        out.push_str(name);
                        out.push('%');
                    }
                }
                rest = &after[end + 1..];
            }
            _ => {
                out.push('%');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// يفك ترميز بايتات ملف XML: يدعم UTF-16 LE مع BOM (الشائع في مهام ويندوز) وUTF-8.
pub fn decode_xml_bytes(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        let units: Vec<u16> = bytes[2..].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        return String::from_utf16_lossy(&units);
    }
    if bytes.len() >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF {
        let units: Vec<u16> = bytes[2..].chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
        return String::from_utf16_lossy(&units);
    }
    String::from_utf8_lossy(bytes).into_owned()
}

/// يعيد نص أول عنصر بالاسم المعطى، مع فك أشهر كيانات XML.
pub fn xml_tag_text(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = start + xml[start..].find(&close)?;
    let raw = xml[start..end].trim();
    Some(
        raw.replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&apos;", "'")
            .replace("&amp;", "&"),
    )
}

/// معلومات مختصرة من ملف مهمة مجدولة.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskInfo {
    pub command: String,
    pub arguments: String,
    pub author: Option<String>,
}

/// يحلّل ملف مهمة. يعيد `None` للمهام المعطلة أو التي لا تنفّذ أمراً (مثل معالجات COM).
pub fn parse_task_xml(xml: &str) -> Option<TaskInfo> {
    if xml_tag_text(xml, "Enabled").is_some_and(|v| v.eq_ignore_ascii_case("false")) {
        return None;
    }
    let command = xml_tag_text(xml, "Command")?;
    Some(TaskInfo {
        command,
        arguments: xml_tag_text(xml, "Arguments").unwrap_or_default(),
        author: xml_tag_text(xml, "Author"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoted_command_with_arguments() {
        let (exe, args) = split_command(r#""C:\Program Files\App\app.exe" --minimized"#);
        assert_eq!(exe, r"C:\Program Files\App\app.exe");
        assert_eq!(args, "--minimized");
    }

    #[test]
    fn unquoted_path_with_spaces_splits_at_extension() {
        let (exe, args) = split_command(r"C:\Program Files\App\app.exe -s");
        assert_eq!(exe, r"C:\Program Files\App\app.exe");
        assert_eq!(args, "-s");
    }

    #[test]
    fn rundll32_style_command() {
        let (exe, args) = split_command("rundll32.exe shell32.dll,Control_RunDLL");
        assert_eq!(exe, "rundll32.exe");
        assert_eq!(args, "shell32.dll,Control_RunDLL");
    }

    #[test]
    fn bare_name_without_extension() {
        let (exe, args) = split_command("powershell -enc AAAA");
        assert_eq!(exe, "powershell");
        assert_eq!(args, "-enc AAAA");
    }

    #[test]
    fn env_expansion_known_and_unknown() {
        let lookup = |name: &str| (name == "SystemRoot").then(|| r"C:\Windows".to_string());
        assert_eq!(expand_env(r"%SystemRoot%\x.exe", lookup), r"C:\Windows\x.exe");
        assert_eq!(expand_env(r"%Nope%\x.exe", lookup), r"%Nope%\x.exe");
        assert_eq!(expand_env("100% sure", lookup), "100% sure");
    }

    #[test]
    fn utf16_task_xml_is_decoded_and_parsed() {
        let xml = "<?xml version=\"1.0\"?><Task><RegistrationInfo><Author>Acme Corp</Author></RegistrationInfo>\
                   <Actions><Exec><Command>C:\\Users\\me\\AppData\\up.exe</Command><Arguments>/q &amp; go</Arguments></Exec></Actions></Task>";
        let mut bytes = vec![0xFF, 0xFE];
        for unit in xml.encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        let info = parse_task_xml(&decode_xml_bytes(&bytes)).unwrap();
        assert_eq!(info.command, r"C:\Users\me\AppData\up.exe");
        assert_eq!(info.arguments, "/q & go");
        assert_eq!(info.author.as_deref(), Some("Acme Corp"));
    }

    #[test]
    fn disabled_task_is_ignored() {
        let xml = "<Task><Settings><Enabled>false</Enabled></Settings><Exec><Command>x.exe</Command></Exec></Task>";
        assert!(parse_task_xml(xml).is_none());
    }
}
