use super::super::mark::{self as gc_mark, OnlineMarks};
use super::super::*;
use crate::roots::RootReference;
use model::{DatasetId, OperationId};

pub(super) fn mark_root_receipt(
    source: &Snapshot,
    marks: &mut OnlineMarks,
    root: RootReference,
    stats: &mut Stats,
) -> Result<()> {
    if let Some((dataset, id, stage)) = resolve_live_root_stage(source, root)? {
        mark_operation(source, marks, dataset, id, &stage, stats)?;
    }
    Ok(())
}

pub(super) fn mark_operation(
    source: &Snapshot,
    marks: &mut OnlineMarks,
    dataset: DatasetId,
    id: OperationId,
    stage: &native::Stage,
    stats: &mut Stats,
) -> Result<()> {
    if !marks.insert(&gc_mark::operation(dataset, id), 1)? {
        return Ok(());
    }
    stats.record_marked_operation()?;
    let body = stage.manifest_id(id);
    let shared = source
        .get(&native::shared_manifest(dataset, body))?
        .map(|value| native::SharedManifest::decode(&value))
        .transpose()?;
    if let Some(shared) = shared {
        // A header owns canonical blocks independently of the original operation's lifetime.
        // Check every referencing stage even when another alias already marked the same body.
        shared.check_stage(stage)?;
        if !marks.insert(&gc_mark::manifest(dataset, body), 1)? {
            return Ok(());
        }
        stats.record_marked_shared_manifest()?;
    } else if stage.shared.is_some() {
        return Err(Error::corruption(
            "live shared Manifest has no independent header",
        ));
    }
    Ok(())
}
