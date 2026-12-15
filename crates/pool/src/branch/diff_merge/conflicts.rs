use contracts::branch::{BranchDiffEntry, DiffKey, MAX_BRANCH_DIFF_LIMIT};
use contracts::table::{MAX_ITEM_BYTES, validated_item_bytes};
use model::Result;

// One report spans all scan pages. Bound both entry overhead and logical key bytes
// independently of the scan size, so changing pagination cannot change the outcome.
pub(super) const MAX_CONFLICT_KEY_BYTES: usize = 256 * 1024;

#[derive(Default)]
pub(super) struct Conflicts {
    pub(super) entries: Vec<BranchDiffEntry>,
    key_bytes: usize,
}

impl Conflicts {
    pub(super) fn retain(&mut self, entry: BranchDiffEntry) -> Result<bool> {
        if self.entries.len() >= MAX_BRANCH_DIFF_LIMIT {
            return Ok(false);
        }
        let bytes = match &entry.key {
            DiffKey::S3 {
                bucket,
                key,
                version_id,
            } => bucket.len() + key.len() + version_id.as_ref().map_or(0, String::len),
            DiffKey::Table { table, pk } => table.len() + validated_item_bytes(pk, MAX_ITEM_BYTES)?,
            DiffKey::Kv {
                cluster,
                key,
                r#type,
                ..
            } => cluster.len() + key.len() + r#type.len(),
            DiffKey::Rdb { .. } | DiffKey::RdbSchema { .. } => {
                return Err(model::Error::InvalidArgument(
                    "database conflicts require the RDB branch adapter".into(),
                ));
            }
        };
        if bytes > MAX_CONFLICT_KEY_BYTES - self.key_bytes {
            return Ok(false);
        }
        self.key_bytes += bytes;
        self.entries.push(entry);
        Ok(true)
    }
}
