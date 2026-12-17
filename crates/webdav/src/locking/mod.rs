//! Bounded persistent DAV locks. They govern DAV clients; NFS keeps its own locking protocol.
mod store;
mod system;

use crate::request::Scope;
use std::sync::Arc;

#[derive(Clone)]
pub(crate) struct Locks {
    pub(super) scope: Arc<Scope>,
    pub(super) scope_key: Arc<str>,
}

impl std::fmt::Debug for Locks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NativeDavLocks")
    }
}

impl Locks {
    pub(crate) fn new(scope: Arc<Scope>) -> Self {
        let scope_key: Arc<str> = model::encoding::uri_encode(scope.binding().id.as_bytes()).into();
        Self {
            scope,
            scope_key,
        }
    }
}

