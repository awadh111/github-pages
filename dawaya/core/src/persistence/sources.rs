//! مصادر التشغيل التلقائي: السجل، والخدمات، ومجلدات Startup، ومجلد المهام المجدولة.
//! كلها قراءة فقط. الأخطاء تُجمع في قائمة ولا توقف الفحص.

use std::path::PathBuf;

use super::{PersistenceKind, RawEntry};

#[cfg(windows)]
const RUN_SUBKEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
#[cfg(windows)]
const RUNONCE_SUBKEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce";
#[cfg(windows)]
const WOW_RUN_SUBKEY: &str = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run";
#[cfg(windows)]
const WOW_RUNONCE_SUBKEY: &str = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce";

fn system_root() -> PathBuf {
    std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
}

/// مجلدات Startup للمستخدم الحالي ولكل المستخدمين.
fn startup_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(appdata) = std::env::var_os("APPDATA") {
        dirs.push(PathBuf::from(appdata).join(r"Microsoft\Windows\Start Menu\Programs\Startup"));
    }
    if let Some(program_data) = std::env::var_os("ProgramData") {
        dirs.push(PathBuf::from(program_data).join(r"Microsoft\Windows\Start Menu\Programs\StartUp"));
    }
    dirs
}

pub fn startup_folder_entries(out: &mut Vec<RawEntry>, errors: &mut Vec<String>) {
    for dir in startup_dirs() {
        let read = match std::fs::read_dir(&dir) {
            Ok(read) => read,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                errors.push(format!("{}: {e}", dir.display()));
                continue;
            }
        };
        for entry in read.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if !path.is_file() || name.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            out.push(RawEntry {
                kind: PersistenceKind::Startup,
                location: path.display().to_string(),
                name,
                command: path.display().to_string(),
                explicit_executable: Some(path),
            });
        }
    }
}

pub fn scheduled_task_entries(out: &mut Vec<RawEntry>, errors: &mut Vec<String>) {
    let root = system_root().join("System32").join("Tasks");
    if !root.exists() {
        return;
    }
    for entry in walkdir::WalkDir::new(&root).follow_links(false) {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                errors.push(format!("مهام مجدولة: {e}"));
                continue;
            }
        };
        if !entry.file_type().is_file() {
            continue;
        }
        let relative = entry.path().strip_prefix(&root).unwrap_or(entry.path()).to_path_buf();
        // مهام Microsoft الداخلية تُستبعد من الفحص.
        if relative
            .components()
            .next()
            .is_some_and(|c| c.as_os_str().eq_ignore_ascii_case("Microsoft"))
        {
            continue;
        }
        let bytes = match std::fs::read(entry.path()) {
            Ok(b) => b,
            Err(e) => {
                errors.push(format!("{}: {e}", entry.path().display()));
                continue;
            }
        };
        let xml = super::parse::decode_xml_bytes(&bytes);
        let Some(task) = super::parse::parse_task_xml(&xml) else {
            continue;
        };
        let command = if task.arguments.is_empty() {
            task.command
        } else {
            format!("{} {}", task.command, task.arguments)
        };
        out.push(RawEntry {
            kind: PersistenceKind::ScheduledTask,
            location: entry.path().display().to_string(),
            name: relative.display().to_string(),
            command,
            explicit_executable: None,
        });
    }
}

#[cfg(windows)]
pub fn registry_run_entries(out: &mut Vec<RawEntry>, errors: &mut Vec<String>) {
    use winreg::RegKey;
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

    let sources = [
        (HKEY_LOCAL_MACHINE, "HKLM", RUN_SUBKEY, PersistenceKind::Run),
        (HKEY_LOCAL_MACHINE, "HKLM", RUNONCE_SUBKEY, PersistenceKind::RunOnce),
        (HKEY_LOCAL_MACHINE, "HKLM", WOW_RUN_SUBKEY, PersistenceKind::Run),
        (HKEY_LOCAL_MACHINE, "HKLM", WOW_RUNONCE_SUBKEY, PersistenceKind::RunOnce),
        (HKEY_CURRENT_USER, "HKCU", RUN_SUBKEY, PersistenceKind::Run),
        (HKEY_CURRENT_USER, "HKCU", RUNONCE_SUBKEY, PersistenceKind::RunOnce),
    ];

    for (hive, hive_name, subkey, kind) in sources {
        let key = match RegKey::predef(hive).open_subkey(subkey) {
            Ok(key) => key,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                errors.push(format!("{hive_name}\\{subkey}: {e}"));
                continue;
            }
        };
        for (name, _) in key.enum_values().flatten() {
            match key.get_value::<String, _>(&name) {
                Ok(command) => out.push(RawEntry {
                    kind,
                    location: format!("{hive_name}\\{subkey}"),
                    name,
                    command,
                    explicit_executable: None,
                }),
                Err(e) => errors.push(format!("{hive_name}\\{subkey}\\{name}: {e}")),
            }
        }
    }
}

#[cfg(not(windows))]
pub fn registry_run_entries(_out: &mut Vec<RawEntry>, _errors: &mut Vec<String>) {}

#[cfg(windows)]
pub fn service_entries(out: &mut Vec<RawEntry>, errors: &mut Vec<String>) {
    use winreg::RegKey;
    use winreg::enums::HKEY_LOCAL_MACHINE;

    const SERVICES: &str = r"SYSTEM\CurrentControlSet\Services";
    let services = match RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(SERVICES) {
        Ok(key) => key,
        Err(e) => {
            errors.push(format!("HKLM\\{SERVICES}: {e}"));
            return;
        }
    };
    for name in services.enum_keys().flatten() {
        let Ok(svc) = services.open_subkey(&name) else {
            continue;
        };
        let start: u32 = svc.get_value("Start").unwrap_or(3);
        if start == 4 {
            continue; // معطلة
        }
        let service_type: u32 = svc.get_value("Type").unwrap_or(0);
        // 0x10 و0x20 = خدمة Win32؛ المُشغّلات (drivers) خارج النطاق في هذه النسخة.
        if service_type & 0x30 == 0 {
            continue;
        }
        let Ok(image) = svc.get_value::<String, _>("ImagePath") else {
            continue;
        };
        out.push(RawEntry {
            kind: PersistenceKind::Service,
            location: format!(r"HKLM\{SERVICES}\{name}"),
            name,
            command: image,
            explicit_executable: None,
        });
    }
}

#[cfg(not(windows))]
pub fn service_entries(_out: &mut Vec<RawEntry>, _errors: &mut Vec<String>) {}
