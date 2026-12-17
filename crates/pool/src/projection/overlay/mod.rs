#![forbid(unsafe_code)]
//! Virtual POSIX metadata lookup, `readdir`, and `CowBranchOverlay` mutation isolation.

mod read;
mod write;

use branch::MAX_MERGED_SCAN;
use model::{Error, Result};

pub(super) use read::{list_dir, list_dir_page, load_inode, lookup_child, verify_readable};
pub(super) use write::{
    OverlayRename, OverlayStoreContext, OverlayWriteContext, create_entry_overlay,
    rename_entry_overlay, resume_receipt_retirements, unlink_entry_overlay, write_file_overlay,
};

pub(super) fn decode_inode_id(bytes: &[u8]) -> Result<u64> {
    model::binary::read_u64_be(bytes)
        .map_err(|_| Error::Corruption("invalid projected inode id".into()))
}

