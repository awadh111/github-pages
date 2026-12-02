//! ملف السجل الدوّار، وتسجيل الـ panic إن حدث.

use std::path::Path;

use tracing_appender::non_blocking::WorkerGuard;

/// يهيّئ السجل إلى `dawaya.log` داخل المجلد المعطى. يجب الاحتفاظ بالـ guard طوال عمر التطبيق.
pub fn init(log_dir: &Path) -> std::io::Result<WorkerGuard> {
    std::fs::create_dir_all(log_dir)?;
    let appender = tracing_appender::rolling::daily(log_dir, "dawaya.log");
    let (writer, guard) = tracing_appender::non_blocking(appender);

    let subscriber = tracing_subscriber::fmt()
        .with_writer(writer)
        .with_ansi(false)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .finish();
    // إن كان هناك subscriber مسجّل مسبقاً (مثلاً في الاختبارات) نتجاهل الخطأ.
    let _ = tracing::subscriber::set_global_default(subscriber);

    std::panic::set_hook(Box::new(|info| {
        tracing::error!(target: "panic", "panic في الكود الداخلي: {info}");
    }));
    Ok(guard)
}
