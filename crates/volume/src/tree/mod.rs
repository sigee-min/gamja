//! Immutable copy-on-write B+Tree with bounded page paths and explicit overflow values.
//! Updates only append pages; callers publish the returned root in their volume transaction.

#[forbid(unsafe_code)]
mod batch;
#[forbid(unsafe_code)]
mod bulk;
#[forbid(unsafe_code)]
mod delta;
pub(crate) mod demand;
pub use bulk::BulkBuilder;
pub use demand::Growth;
#[forbid(unsafe_code)]
mod estimate;
pub use estimate::{BulkEstimate, max_appended_pages};
#[forbid(unsafe_code)]
pub(crate) mod codec;
#[forbid(unsafe_code)]
pub(crate) mod filter;
#[forbid(unsafe_code)]
mod mutate;
#[forbid(unsafe_code)]
pub(crate) mod node;
#[forbid(unsafe_code)]
mod overflow;
#[forbid(unsafe_code)]
mod path;
#[forbid(unsafe_code)]
mod point;
#[forbid(unsafe_code)]
mod read;
#[forbid(unsafe_code)]
mod relocate;
mod simd;

use crate::{Address, Error, Result, page::PageRead};
pub use batch::Mutation;
#[cfg(any(test, feature = "test-fast-sync"))]
pub use node::{overflow_value_reads, value_materializations};
pub(crate) use read::{CURSOR_WORKING_BYTES, prefix_successor};
pub use read::{Cursor, PageCursor, PageVisit};

/// A resolved key with its value still in the tree's leaf representation.
pub(crate) struct RowCandidate {
    pub(crate) key: Vec<u8>,
    value: node::Value,
}

impl RowCandidate {
    pub(crate) fn value_len(&self) -> usize {
        self.value.len()
    }

    pub(crate) fn materialize(
        self,
        reader: &(impl PageRead + ?Sized),
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        Ok((self.key, self.value.into_vec(reader)?))
    }
}

pub const MAX_DEPTH: usize = 64;
pub use model::MAX_TREE_KEY_BYTES as MAX_KEY_BYTES;
pub const MAX_VALUE_BYTES: usize = 65536;
/// Maximum value byte length stored inline inside a 4 KiB B+Tree leaf page (`GAMJAT02`).
///
/// Any value larger than `WISK_KEY_INLINE_MAX_BYTES` (256 bytes, strictly below the
/// `PAGE_BYTES = 4096` leaf page budget) is stored out-of-line via a physical `Address`
/// descriptor (`Value::Packed` for exact 4 KiB pages or `Value::External` overflow chains
/// for all other values, including 8 KiB payloads), while small metadata headers
/// (`Stage`, `SharedManifest`, `<= 256` bytes) remain inline so
/// `visit_prefix_value_headers` and `visit_inline_sorted` read them without extra I/O.
pub const WISK_KEY_INLINE_MAX_BYTES: usize = node::INLINE;
pub const MAX_SCAN: usize = 128;
pub const MAX_INLINE_LOOKUPS: usize = 64;

const _: () = assert!(WISK_KEY_INLINE_MAX_BYTES <= crate::PAGE_BYTES);
const _: () = assert!(WISK_KEY_INLINE_MAX_BYTES == 256);
/// Conservative requested-heap work allowance; excludes caller input, returned values, backend buffers,
/// allocator overhead, and a backend-owned cache. It is not a whole-process RSS claim.
pub const WORKING_BYTES: usize = 2 * 1024 * 1024;
/// Point-lookup requested heap scratch, excluding returned values and backend buffers/cache.
pub const POINT_WORKING_BYTES: usize = 32 * 1024;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tree {
    root: Option<Address>,
}

const INLINE_POINT_OVERFLOW: &str = "inline point query found an overflow value";

/// Identify an out-of-line value reported by the inline reader.
/// Callers must exclude errors returned by their own visitor first.
pub fn is_inline_point_overflow(error: &Error) -> bool {
    matches!(error, Error::Corruption(message) if message == INLINE_POINT_OVERFLOW)
}

pub(crate) enum SortedValue<'a> {
    Missing,
    Inline(&'a [u8]),
    Overflow,
}

impl Tree {
    pub(crate) fn inline_batch_working_bytes(queries: usize) -> Result<usize> {
        if queries > MAX_INLINE_LOOKUPS {
            return Err(Error::InvalidArgument(
                "too many inline point lookups".into(),
            ));
        }
        Ok(point::batch_working_bytes(queries))
    }

    /// Visit inline values in key order, validating shared pages once.
    pub fn visit_inline_sorted<R: crate::page::PageRead + ?Sized>(
        &self,
        reader: &R,
        keys: &[&[u8]],
        mut visit: impl FnMut(usize, Option<&[u8]>) -> Result<()>,
    ) -> Result<()> {
        self.visit_sorted(reader, keys, |index, value| match value {
            SortedValue::Missing => visit(index, None),
            SortedValue::Inline(bytes) => visit(index, Some(bytes)),
            SortedValue::Overflow => Err(Error::corruption(INLINE_POINT_OVERFLOW)),
        })
    }

    pub(crate) fn visit_sorted<R: crate::page::PageRead + ?Sized>(
        &self,
        reader: &R,
        keys: &[&[u8]],
        mut visit: impl FnMut(usize, SortedValue<'_>) -> Result<()>,
    ) -> Result<()> {
        Self::inline_batch_working_bytes(keys.len())?;
        for key in keys {
            validate_key(key)?;
        }
        if keys.windows(2).any(|pair| pair[0] > pair[1]) {
            return Err(Error::InvalidArgument(
                "inline lookup keys must be sorted".into(),
            ));
        }
        if keys.is_empty() {
            return Ok(());
        }
        match self.root {
            Some(root) => point::visit_sorted(reader, root, keys, visit),
            None => {
                for index in 0..keys.len() {
                    visit(index, SortedValue::Missing)?;
                }
                Ok(())
            }
        }
    }

    pub const fn new(root: Option<Address>) -> Self {
        Self { root }
    }
    pub const fn empty() -> Self {
        Self { root: None }
    }
    pub const fn root(&self) -> Option<Address> {
        self.root
    }
}
#[derive(Debug, PartialEq, Eq)]
pub struct ScanPage {
    pub entries: Vec<(Vec<u8>, Vec<u8>)>,
    /// Exclusive cursor for another page in the chosen forward/reverse direction.
    pub next_cursor: Option<Vec<u8>>,
}
fn validate_key(key: &[u8]) -> Result<()> {
    if key.len() > MAX_KEY_BYTES {
        Err(Error::InvalidArgument("tree key exceeds 8192 bytes".into()))
    } else {
        Ok(())
    }
}
