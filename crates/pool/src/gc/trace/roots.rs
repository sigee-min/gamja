use super::super::mark::OnlineMarks;
use super::super::*;
use super::mark::mark_operation;
pub(crate) fn mark_stage(
    source: &Snapshot,
    marks: &mut OnlineMarks,
    key: &[u8],
    value: &[u8],
) -> Result<()> {
    let (dataset, id) = native::decode_stage(key)?;
    let stage = native::Stage::decode(value)?;
    if matches!(
        stage.kind,
        native::StageKind::Pending | native::StageKind::Prepared
    ) {
        if native::retired(source, dataset, id)?.is_some() {
            return Err(Error::corruption("pending/prepared operation is retired"));
        }
        mark_operation(source, marks, dataset, id, &stage)?;
    }
    // A shared body can only disappear after all aliases have projected retirement.
    if stage.kind == native::StageKind::Committed && native::retired(source, dataset, id)?.is_none()
    {
        let body = stage.manifest_id(id);
        if stage.shared.is_some()
            || source
                .get(&native::shared_manifest(dataset, body))?
                .is_some()
        {
            marks.insert(&mark::manifest(dataset, body), 1)?;
        }
    }
    Ok(())
}
