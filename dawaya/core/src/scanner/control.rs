//! التحكم في الفحص الجاري: إيقاف مؤقت، استئناف، إلغاء. بلا تعطّل حتى عند تسمم القفل.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex, PoisonError};

#[derive(Default)]
pub struct ScanControl {
    cancelled: AtomicBool,
    paused: Mutex<bool>,
    resume: Condvar,
}

impl ScanControl {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn pause(&self) {
        *self.paused.lock().unwrap_or_else(PoisonError::into_inner) = true;
    }

    pub fn resume(&self) {
        let mut paused = self.paused.lock().unwrap_or_else(PoisonError::into_inner);
        *paused = false;
        self.resume.notify_all();
    }

    pub fn cancel(&self) {
        // القفل يمنع سباق: العامل يفحص الراية والانتظار تحت القفل نفسه.
        let _guard = self.paused.lock().unwrap_or_else(PoisonError::into_inner);
        self.cancelled.store(true, Ordering::SeqCst);
        self.resume.notify_all();
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    /// يحجب الخيط طالما الفحص موقوف مؤقتاً. يعيد `false` إذا أُلغي الفحص.
    pub fn wait_if_paused(&self) -> bool {
        let mut paused = self.paused.lock().unwrap_or_else(PoisonError::into_inner);
        while *paused && !self.is_cancelled() {
            paused = self.resume.wait(paused).unwrap_or_else(PoisonError::into_inner);
        }
        !self.is_cancelled()
    }
}
