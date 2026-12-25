use super::super::mark::OnlineMarks;
use super::super::*;
use super::mark::{mark_operation, mark_root_receipt};
use contracts::slab::ExtentRootVisitor;
use std::sync::Arc;

pub(crate) struct TracePolicy<'a> {
    pub extent_visitors: &'a [Arc<dyn ExtentRootVisitor>],
    pub check: &'a dyn Fn() -> Result<()>,
}

/// Single authoritative live-set tracing pass for online GC.
pub(crate) fn live_set(
    source: &Snapshot,
    marks: &mut OnlineMarks,
    policy: TracePolicy<'_>,
    stats: &mut Stats,
) -> Result<()> {
    // 1. Trace all authoritative live receipts (Objects, Files, Protocol state, Branches, WORM),
    //    including committed base stages retained by branch/WORM pins in one shared stage scan.
    crate::roots::visit_live_receipts(source, &mut |root| {
        (policy.check)()?;
        mark_root_receipt(source, marks, root, stats)
    })?;

    // 2. Retain in-flight Pending & Prepared blob stages.
    let stage_prefix = native::kind_prefix(native::STAGE);
    let mut stages = source.try_clone()?.export(Some(&stage_prefix))?;
    while let Some(row) = stages.next_row()? {
        (policy.check)()?;
        if !row.key().starts_with(&stage_prefix) {
            break;
        }
        let (dataset, id) = native::decode_stage(row.key())?;
        let stage = native::Stage::decode(row.value())?;
        if matches!(
            stage.kind,
            native::StageKind::Pending | native::StageKind::Prepared
        ) {
            if native::retired(source, dataset, id)?.is_some() {
                return Err(Error::corruption("pending/prepared operation is retired"));
            }
            mark_operation(source, marks, dataset, id, &stage, stats)?;
        }
    }
    drop(stages);

    // 3. Trace registered external `ExtentRootVisitor` domains (Table, RDB, SQS, etc.)
    //    so GC and reverse-scrubbing validate 100% of live `SlabPort` `ExtentPtr` roots.
    let store_id = Some(source.id());
    for visitor in policy.extent_visitors {
        visitor.visit_extent_roots(store_id, &mut |root: contracts::slab::TracedExtentRoot| {
            (policy.check)()?;
            root.ptr.validate()?;
            stats.traced_extent_roots = stats.traced_extent_roots.saturating_add(1);
            Ok(())
        })?;
    }

    Ok(())
}
