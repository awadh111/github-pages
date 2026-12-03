//! تقييم كل فحص. دوال نقية: تستقبل القيم المقروءة وتعيد النتيجة، فتُختبر على أي منصة.
//! القيمة `None` تعني أن المفتاح غير موجود أو تعذّرت قراءته، وتعطي حالة «غير معروف».

use super::{AuditItem, CheckStatus};

/// جدار الحماية لكل ملف شبكة: (اسم الملف، EnableFirewall).
pub fn firewall(profiles: [(&'static str, Option<u32>); 3]) -> AuditItem {
    let known = profiles.iter().filter(|(_, v)| v.is_some()).count();
    let disabled: Vec<&str> = profiles
        .iter()
        .filter(|(_, v)| *v == Some(0))
        .map(|(name, _)| *name)
        .collect();

    let (status, details) = if known == 0 {
        (CheckStatus::Unknown, "تعذّرت قراءة إعدادات جدار الحماية.".to_string())
    } else if disabled.is_empty() {
        (CheckStatus::Ok, "جدار الحماية مفعّل في الملفات التي تمت قراءتها.".to_string())
    } else if disabled.len() == profiles.len() {
        (CheckStatus::Danger, "جدار الحماية معطّل في كل ملفات الشبكة.".to_string())
    } else {
        (
            CheckStatus::Warning,
            format!("جدار الحماية معطّل في: {}.", disabled.join("، ")),
        )
    };

    AuditItem {
        key: "firewall",
        title: "جدار الحماية",
        status,
        details,
        risk: "بدون جدار الحماية تصبح الخدمات المفتوحة على الشبكة أسهل في الاستغلال من أي جهاز قريب أو عام.",
        fix_steps: if status == CheckStatus::Ok {
            Vec::new()
        } else {
            vec![
                "افتح إعدادات Windows ثم الأمان ثم جدار الحماية وحماية الشبكة.",
                "فعّل جدار Microsoft Defender لكل ملفات الشبكة (المجال، الخاص، العام).",
            ]
        },
    }
}

/// الحماية الفورية من Microsoft Defender. القيمة 1 في سياسة `DisableRealtimeMonitoring` تعني أنها معطّلة.
pub fn defender_realtime(disable_realtime: Option<u32>) -> AuditItem {
    let (status, details) = match disable_realtime {
        Some(0) => (CheckStatus::Ok, "الحماية الفورية غير معطّلة بسياسة."),
        Some(_) => (
            CheckStatus::Danger,
            "سياسة النظام تعطّل الحماية الفورية من Microsoft Defender.",
        ),
        None => (
            CheckStatus::Unknown,
            "لا توجد سياسة تحدد الحماية الفورية، وحالتها الفعلية تحتاج فحص WMI.",
        ),
    };
    AuditItem {
        key: "defender_realtime",
        title: "الحماية الفورية (Microsoft Defender)",
        status,
        details: details.to_string(),
        risk: "بدون الحماية الفورية لا يُكتشف البرنامج الخبيث عند تشغيله أو تنزيله.",
        fix_steps: if status == CheckStatus::Ok {
            Vec::new()
        } else {
            vec![
                "افتح Windows Security ثم حماية من الفيروسات والتهديدات.",
                "فعّل الحماية في الوقت الفعلي، وأزل أي سياسة تعطلها إن لم تكن مقصودة.",
            ]
        },
    }
}

/// التحكم في حساب المستخدم (UAC). القيمة EnableLUA = 1 تعني أنه مفعّل.
pub fn uac(enable_lua: Option<u32>) -> AuditItem {
    let (status, details) = match enable_lua {
        Some(1) => (CheckStatus::Ok, "التحكم في حساب المستخدم مفعّل."),
        Some(_) => (CheckStatus::Danger, "التحكم في حساب المستخدم (UAC) معطّل."),
        None => (CheckStatus::Unknown, "تعذّرت قراءة إعداد UAC."),
    };
    AuditItem {
        key: "uac",
        title: "التحكم في حساب المستخدم (UAC)",
        status,
        details: details.to_string(),
        risk: "بدون UAC تُنفَّذ البرامج بصلاحيات المسؤول دون تنبيه المستخدم.",
        fix_steps: if status == CheckStatus::Ok {
            Vec::new()
        } else {
            vec![
                "ابحث في قائمة ابدأ عن «تغيير إعدادات التحكم في حساب المستخدم».",
                "حرّك المنزلق إلى المستوى الافتراضي أو أعلى منه ثم أعد تشغيل الجهاز.",
            ]
        },
    }
}

/// بروتوكول SMBv1 القديم. القيمة 0 تعني معطّل، وهو الآمن.
pub fn smb1(smb1: Option<u32>) -> AuditItem {
    let (status, details) = match smb1 {
        Some(0) => (CheckStatus::Ok, "بروتوكول SMBv1 معطّل."),
        Some(_) => (CheckStatus::Danger, "بروتوكول SMBv1 مفعّل، وهو قديم وثغراته معروفة."),
        None => (
            CheckStatus::Unknown,
            "لا يوجد إعداد صريح لـ SMBv1، وحالته الفعلية تحتاج فحص الميزات الاختيارية.",
        ),
    };
    AuditItem {
        key: "smb1",
        title: "بروتوكول SMBv1",
        status,
        details: details.to_string(),
        risk: "SMBv1 هو الثغرة التي استغلتها برمجيات الفدية مثل WannaCry، ويجب ألا يكون مفعّلاً.",
        fix_steps: if status == CheckStatus::Ok {
            Vec::new()
        } else {
            vec![
                "افتح PowerShell كمسؤول ونفّذ: Set-SmbServerConfiguration -EnableSMB1Protocol $false",
                "أو من ميزات Windows الاختيارية أزل «دعم مشاركة ملفات SMB 1.0/CIFS».",
            ]
        },
    }
}

/// تحديثات Windows. سياسة NoAutoUpdate = 1 تعطّل التحديث التلقائي.
pub fn windows_update(no_auto_update: Option<u32>) -> AuditItem {
    let (status, details) = match no_auto_update {
        Some(1) => (
            CheckStatus::Warning,
            "سياسة النظام تعطّل التحديث التلقائي لـ Windows.",
        ),
        _ => (CheckStatus::Ok, "لا توجد سياسة تعطّل التحديث التلقائي."),
    };
    AuditItem {
        key: "windows_update",
        title: "تحديثات Windows",
        status,
        details: details.to_string(),
        risk: "التحديثات الغائبة تترك ثغرات معروفة مفتوحة للاستغلال.",
        fix_steps: if status == CheckStatus::Ok {
            Vec::new()
        } else {
            vec![
                "افتح الإعدادات ثم Windows Update وفعّل التحديث التلقائي.",
                "راجع سياسة المجموعة إن كانت الشركة أو المدرسة تديرها.",
            ]
        },
    }
}

/// BitLocker لا يُفحص في هذه النسخة: قراءته تحتاج صلاحيات المسؤول عبر WMI.
/// يُعرض دائماً كـ«غير معروف» مع خطوات التحقق اليدوي.
pub fn bitlocker() -> AuditItem {
    AuditItem {
        key: "bitlocker",
        title: "تشفير القرص (BitLocker)",
        status: CheckStatus::Unknown,
        details: "هذا الفحص يحتاج صلاحيات المسؤول، ولم يُنفَّذ في هذه النسخة.".to_string(),
        risk: "بدون تشفير القرص يمكن قراءة الملفات مباشرة إذا سُرق الجهاز.",
        fix_steps: vec![
            "افتح PowerShell كمسؤول ونفّذ: manage-bde -status",
            "إن لم يكن محمياً فعّل BitLocker من إعدادات Windows أو لوحة التحكم.",
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firewall_states() {
        let on = [("المجال", Some(1)), ("الخاص", Some(1)), ("العام", Some(1))];
        assert_eq!(firewall(on).status, CheckStatus::Ok);

        let all_off = [("المجال", Some(0)), ("الخاص", Some(0)), ("العام", Some(0))];
        assert_eq!(firewall(all_off).status, CheckStatus::Danger);

        let one_off = [("المجال", Some(1)), ("الخاص", Some(0)), ("العام", Some(1))];
        let item = firewall(one_off);
        assert_eq!(item.status, CheckStatus::Warning);
        assert!(item.details.contains("الخاص"));

        let none = [("المجال", None), ("الخاص", None), ("العام", None)];
        assert_eq!(firewall(none).status, CheckStatus::Unknown);
    }

    #[test]
    fn uac_states() {
        assert_eq!(uac(Some(1)).status, CheckStatus::Ok);
        assert_eq!(uac(Some(0)).status, CheckStatus::Danger);
        assert_eq!(uac(None).status, CheckStatus::Unknown);
    }

    #[test]
    fn smb1_states() {
        assert_eq!(smb1(Some(0)).status, CheckStatus::Ok);
        assert_eq!(smb1(Some(1)).status, CheckStatus::Danger);
        assert_eq!(smb1(None).status, CheckStatus::Unknown);
    }

    #[test]
    fn defender_states() {
        assert_eq!(defender_realtime(Some(0)).status, CheckStatus::Ok);
        assert_eq!(defender_realtime(Some(1)).status, CheckStatus::Danger);
        assert_eq!(defender_realtime(None).status, CheckStatus::Unknown);
    }

    #[test]
    fn windows_update_states() {
        assert_eq!(windows_update(Some(1)).status, CheckStatus::Warning);
        assert_eq!(windows_update(Some(0)).status, CheckStatus::Ok);
        assert_eq!(windows_update(None).status, CheckStatus::Ok);
    }

    #[test]
    fn bitlocker_is_unknown_with_manual_steps() {
        let item = bitlocker();
        assert_eq!(item.status, CheckStatus::Unknown);
        assert!(!item.fix_steps.is_empty());
    }

    #[test]
    fn every_problem_has_fix_steps_and_arabic_risk() {
        let problems = vec![
            firewall([("المجال", Some(0)), ("الخاص", Some(0)), ("العام", Some(0))]),
            defender_realtime(Some(1)),
            uac(Some(0)),
            smb1(Some(1)),
            windows_update(Some(1)),
            bitlocker(),
        ];
        for item in problems {
            assert_ne!(item.status, CheckStatus::Ok, "{}", item.key);
            assert!(!item.fix_steps.is_empty(), "{}", item.key);
            assert!(!item.risk.is_empty(), "{}", item.key);
        }
    }

    #[test]
    fn ok_items_have_no_fix_steps() {
        assert!(uac(Some(1)).fix_steps.is_empty());
        assert!(smb1(Some(0)).fix_steps.is_empty());
    }
}
