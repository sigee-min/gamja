#![forbid(unsafe_code)]
//! Canonical Workload OIDC JWT signature algorithm allowlist (SSOT).

use model::{Error, Result};

macro_rules! algorithms {
    ($($variant:ident => $name:literal,)+) => {
        crate::enum_names::wire_enum! {
            /// Canonical asymmetric JWT signature algorithms accepted for Workload OIDC tokens.
            ///
            /// Single Source of Truth for wire names shared between `contracts` validation and
            /// `auth` runtime JWT verification.
            pub enum WorkloadOidcAlgorithm { $($variant => $name,)+ }
        }

        impl WorkloadOidcAlgorithm {
            /// Exhaustive canonical list of accepted Workload OIDC JWT algorithms.
            pub const ALL: &'static [Self] = &[$(Self::$variant,)+];
        }
    };
}

algorithms! {
    RS256 => "RS256",
    RS384 => "RS384",
    RS512 => "RS512",
    ES256 => "ES256",
    ES384 => "ES384",
    EdDSA => "EdDSA",
}

impl WorkloadOidcAlgorithm {
    /// Parse a canonical wire algorithm name (exact case-sensitive match).
    pub fn parse(raw: &str) -> Result<Self> {
        let found = Self::ALL.iter().find(|alg| alg.as_str() == raw);
        found.copied().ok_or_else(|| {
            Error::InvalidArgument("unsupported workload OIDC allowed algorithm".into())
        })
    }
}

/// Maximum number of allowed algorithms per Workload OIDC issuer (bounded by the canonical allowlist).
pub const MAX_WORKLOAD_OIDC_ALGORITHMS: usize = WorkloadOidcAlgorithm::ALL.len();
