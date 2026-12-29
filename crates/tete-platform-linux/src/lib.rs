//! Linux platform adapter implementing `tete-core`'s 5 Platform Traits.
//!
//! Pure parsers and ruleset generators (`proc_net`, `nftables`, `trust`, `persistence`,
//! `vault_paths`) compile and unit-test on both Windows and Linux. Live Linux syscalls
//! (`/proc`, `nft`, `dpkg`/`rpm`/`pacman`, Unix Domain Socket `SO_PEERCRED`) are gated
//! under `#[cfg(target_os = "linux")]`.

pub mod host;
#[cfg(target_os = "linux")]
pub mod ipc_unix;
pub mod nftables;
pub mod persistence;
pub mod proc_net;
pub mod telemetry;
pub mod trust;
pub mod vault_paths;

pub use host::{build_linux_platform_bundle, register_linux_platform_hooks, LinuxHostPlatform};
pub use nftables::{purge_all_tete_nft_tables, render_nft_ruleset, LinuxFirewallBackend};
pub use persistence::LinuxPersistenceScanner;
pub use telemetry::LinuxTelemetrySource;
pub use trust::LinuxTrustVerifier;
pub use vault_paths::classify_linux_sensitive_path;
