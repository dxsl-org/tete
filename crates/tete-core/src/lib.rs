//! Platform-neutral core engine, detection analyzers, YARA-lite, file IOC scanner,
//! SQLite ledger, logging, banner, and OS abstraction traits for Tete Security.
//!
//! Zero `windows` crate dependencies.

pub mod banner;
pub mod behavior;
pub mod db;
pub mod engine;
pub mod filescan;
pub mod intrusion;
pub mod logging;
pub mod path_util;
pub mod platform;
pub mod threat_intel;
pub mod trust_types;
pub mod types;
pub mod yara;
