//! Re-exports platform-neutral intrusion detectors from `tete_core::intrusion`
//! alongside Windows IP Helper collectors from `crate::net_platform`.

pub use crate::net_platform::{
    collect_protected_infrastructure_ips, collect_system_arp_and_gateways,
};
pub use tete_core::intrusion::*;
