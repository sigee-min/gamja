#![forbid(unsafe_code)]
//! Webhook delivery, event routing, preset formatting, circuit breaking, DLQ, and HMAC signing.

mod circuit;
pub mod engine;
mod format;
mod secret;

pub use circuit::{CircuitBreakerConfig, CircuitState};
pub use engine::{HookDispatchReport, HookDispatcherConfig, HookEngine};
pub use format::{derive_dedup_key, format_hook_payload_with_secret};
pub use model::{Error, Result};
pub use secret::{GAMJA_SIGNATURE_HEADER, sign_hmac_sha256, verify_hmac_sha256};
