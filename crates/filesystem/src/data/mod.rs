pub mod atomic;
mod intent;
mod read;
mod sync;
mod truncate;
mod write;

use crate::{directory::node_in, format::*, model::*};

fn mutation_node(tx: &volume::kv::WriteTransaction, inode: u64) -> Result<Node> {
    let node = node_in(tx, inode)?;
    if node.attrs.nlink == 0
        && tx
            .open_table(STAGES)
            .map_err(backend)?
            .get(inode)
            .map_err(backend)?
            .is_none()
    {
        return Err(Error::Stale);
    }
    Ok(node)
}
