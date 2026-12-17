//! Unified hexagonal `ExtentRootVisitor` port for `SlabFabric` GC tracing and reverse-scrubbing.
//!
//! Every storage domain that references [`ExtentPtr`]s (`Objects`, `Files`, `Block`, `Branch`,
//! `Worm`, `Table`, `Rdb`, `Sqs`) implements [`ExtentRootVisitor`] so `OnlineGcEngine` and
//! reverse-scrubbing audit 100% of live slab extents without upward crate dependencies.

use super::ExtentPtr;
use model::Result;
use parking_lot::RwLock;
use std::sync::Arc;

/// Authoritative storage subsystem owning a traced live [`ExtentPtr`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ExtentRootDomain {
    Objects,
    Files,
    Block,
    Branch,
    Worm,
    Table,
    Rdb,
    Sqs,
}

impl ExtentRootDomain {
    /// Complete list of all 8 authoritative slab-owning domains.
    pub const ALL: [Self; 8] = [
        Self::Objects,
        Self::Files,
        Self::Block,
        Self::Branch,
        Self::Worm,
        Self::Table,
        Self::Rdb,
        Self::Sqs,
    ];

    /// Canonical lowercase label for logs, metrics, and audit reports.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Objects => "objects",
            Self::Files => "files",
            Self::Block => "block",
            Self::Branch => "branch",
            Self::Worm => "worm",
            Self::Table => "table",
            Self::Rdb => "rdb",
            Self::Sqs => "sqs",
        }
    }
}

/// A single live [`ExtentPtr`] reference discovered during GC root tracing or reverse-scrubbing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TracedExtentRoot {
    pub domain: ExtentRootDomain,
    pub ptr: ExtentPtr,
}

/// Sink receiving traced live [`ExtentPtr`] roots.
pub trait ExtentRootSink {
    fn visit_extent(&mut self, root: TracedExtentRoot) -> Result<()>;
}

impl<F> ExtentRootSink for F
where
    F: FnMut(TracedExtentRoot) -> Result<()>,
{
    fn visit_extent(&mut self, root: TracedExtentRoot) -> Result<()> {
        self(root)
    }
}

/// Hexagonal port implemented by every storage domain that holds live `SlabFabric` [`ExtentPtr`]s.
///
/// When `store_id` is `Some(id)`, visitors bound to specific `volume::Store` instances MUST
/// trace only roots belonging to `id` (returning `Ok(())` immediately if they do not own `id`).
/// When `store_id` is `None`, visitors trace across all stores they manage.
pub trait ExtentRootVisitor: Send + Sync {
    /// Storage domain reported for every traced root.
    fn domain(&self) -> ExtentRootDomain;

    /// Stream every live [`ExtentPtr`] owned by this domain into `sink`.
    fn visit_extent_roots(
        &self,
        store_id: Option<[u8; 16]>,
        sink: &mut dyn ExtentRootSink,
    ) -> Result<()>;
}

/// Thread-safe registry of [`ExtentRootVisitor`] adapters wired into `OnlineGcEngine`
/// and reverse-scrubbing audits.
#[derive(Default)]
pub struct ExtentRootRegistry {
    visitors: RwLock<Vec<Arc<dyn ExtentRootVisitor>>>,
}

impl ExtentRootRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a domain visitor.
    pub fn register(&self, visitor: Arc<dyn ExtentRootVisitor>) {
        self.visitors.write().push(visitor);
    }

    /// Snapshot currently registered visitors.
    pub fn snapshot(&self) -> Vec<Arc<dyn ExtentRootVisitor>> {
        self.visitors.read().clone()
    }

    /// Run all registered visitors (optionally scoped to `store_id`), streaming every live
    /// [`TracedExtentRoot`] into `sink` and returning total traced extents.
    pub fn visit_all(
        &self,
        store_id: Option<[u8; 16]>,
        sink: &mut dyn ExtentRootSink,
    ) -> Result<u64> {
        let visitors = self.snapshot();
        let mut count = 0u64;
        for visitor in &visitors {
            visitor.visit_extent_roots(store_id, &mut |root| {
                count = count.saturating_add(1);
                sink.visit_extent(root)
            })?;
        }
        Ok(count)
    }
}

