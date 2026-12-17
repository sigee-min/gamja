#![forbid(unsafe_code)]
//! Shared `serde(default = "...")` value providers used across Gamja contracts,
//! adapters, and daemon configuration schemas.

/// Serde default helper returning `true`.
pub const fn default_true() -> bool {
    true
}

/// Default HTTP public origin (`https://gamja.local`).
pub fn default_public_origin() -> String {
    "https://gamja.local".to_owned()
}

