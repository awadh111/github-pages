//! «الدوايا» — محرك الحماية المحلي. يعمل بالكامل على الجهاز ولا يرسل بيانات خارجه.

pub mod db;
pub mod error;
pub mod logging;
pub mod persistence;
pub mod platform;
pub mod protection;
pub mod quarantine;
pub mod scanner;
pub mod security_audit;

pub use error::{DawayaError, Result};
