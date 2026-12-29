//! Platform-neutral trust and risk assessment data types.

use firewall_ipc::TrustLevel;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureStatus {
    Pending,
    Signed {
        publisher: String,
        is_microsoft: bool,
        thumbprint: Option<String>,
    },
    Unsigned,
    Invalid {
        code: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RiskAssessment {
    pub trust_level: TrustLevel,
    pub publisher: Option<String>,
    pub risk_score: u8,
    pub risk_reasons: Vec<String>,
}
