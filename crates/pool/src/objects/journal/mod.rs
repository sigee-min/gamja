//! Native S3 publication and bounded recovery projection.
pub mod approval;
mod entry;

/// Binary magic tag identifying Native S3 publication records in the approval journal.
const OBJ2_MAGIC: &[u8] = model::binary::Magic::PoolObjectJournal.as_bytes();
