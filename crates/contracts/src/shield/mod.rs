#![forbid(unsafe_code)]
//! Zero-ms Ransomware Entropy Kill-Switch, Immutable WORM Snapshot contracts, and lock-free burst detector.

pub mod codec;
pub mod detector;
pub mod types;

pub(crate) use codec::SHIELD_QUARANTINE_REVISION_ATTR;
pub use codec::*;
pub use detector::*;
pub use types::*;

use model::{Error, Result};
use std::cell::RefCell;

/// Maximum byte length of a verified caller principal propagated via `x-gamja-principal`.
pub(crate) const MAX_CALLER_PRINCIPAL_BYTES: usize = 256;

std::thread_local! {
    static CALLER_PRINCIPAL: RefCell<Option<String>> = const { RefCell::new(None) };
}

/// Validate a verified caller principal string carried across mTLS `:7000` RPC boundaries.
pub fn validate_caller_principal(principal: &str) -> Result<()> {
    if principal.is_empty()
        || principal.len() > MAX_CALLER_PRINCIPAL_BYTES
        || !principal.bytes().all(|b| (0x21..=0x7e).contains(&b))
    {
        return Err(Error::InvalidArgument(
            "invalid x-gamja-principal header".into(),
        ));
    }
    Ok(())
}

/// Bind an optional `principal_id` on the current thread (no-op when `None` and no prior slot).
pub fn with_optional_caller_principal<T>(principal_id: Option<&str>, f: impl FnOnce() -> T) -> T {
    struct Reset(Option<String>);
    impl Drop for Reset {
        fn drop(&mut self) {
            let prev = self.0.take();
            CALLER_PRINCIPAL.with(|slot| *slot.borrow_mut() = prev);
        }
    }
    let Some(next) = principal_id.filter(|s| !s.is_empty()) else {
        return f();
    };
    let prev = CALLER_PRINCIPAL.with(|slot| slot.borrow_mut().replace(next.to_owned()));
    let _reset = Reset(prev);
    f()
}

/// Read the active verified caller principal bound on the current thread, if any.
pub fn current_caller_principal() -> Option<String> {
    CALLER_PRINCIPAL.with(|slot| slot.borrow().clone())
}
