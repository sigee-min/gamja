#![forbid(unsafe_code)]
//! Webhook delivery, event routing, preset formatting, circuit breaking, DLQ, and HMAC signing.

mod circuit;
mod engine;
mod format;
mod secret;

pub use circuit::{CircuitBreakerConfig, CircuitState};
pub use engine::{
    DeliveryProgress, HookDispatchReport, HookDispatcherConfig, HookEngine,
    validate_resolved_secret,
};
pub use format::{derive_dedup_key, format_hook_payload_with_secret};
pub use model::{Error, Result};
pub use secret::{GAMJA_SIGNATURE_HEADER, sign_hmac_sha256, verify_hmac_sha256};
