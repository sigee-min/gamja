use super::super::mark::{self as gc_mark, OnlineMarks};
use super::super::*;
use crate::roots::RootReference;
use model::{DatasetId, OperationId};

pub(in crate::gc) fn mark_root_receipt(
    source: &Snapshot,
    marks: &mut OnlineMarks,
    root: RootReference,
) -> Result<()> {
    let (dataset, id, stage) = resolve_live_root_stage(source, root)?;
    mark_operation(source, marks, dataset, id, &stage)
}

pub(super) fn mark_operation(
    source: &Snapshot,
    marks: &mut OnlineMarks,
    dataset: DatasetId,
    id: OperationId,
    stage: &native::Stage,
) -> Result<()> {
    marks.insert(&gc_mark::operation(dataset, id), 1)?;
    let body = stage.manifest_id(id);
    let shared = source
        .get(&native::shared_manifest(dataset, body))?
        .map(|value| native::SharedManifest::decode(&value))
        .transpose()?;
    if let Some(shared) = shared {
        // A header owns canonical blocks independently of the original operation's lifetime.
        // Check every referencing stage even when another alias already marked the same body.
        shared.check_stage(stage)?;
        marks.insert(&gc_mark::manifest(dataset, body), 1)?;
    } else if stage.shared.is_some() {
        return Err(Error::corruption(
            "live shared Manifest has no independent header",
        ));
    }
    Ok(())
}
