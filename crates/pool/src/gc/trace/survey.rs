use super::super::*;

#[derive(Default)]
pub(crate) struct Survey {
    pub rows: u64,
    pub stages: u64,
    pub shared_manifests: u64,
    pub block_references: u64,
    pub branch_pins: u64,
}

impl Survey {
    pub(crate) fn mark_bound(&self, slack: u64) -> Result<u64> {
        self.stages
            .checked_add(self.shared_manifests)
            .and_then(|c| c.checked_add(self.block_references))
            .and_then(|c| c.checked_add(self.branch_pins))
            .and_then(|c| c.checked_add(slack))
            .ok_or(Error::InvalidArgument("GC mark bound overflow".into()))
    }
}

/// Single authoritative snapshot survey bounding the online GC exact mark table.
pub(crate) fn survey_snapshot(source: &Snapshot, check: &dyn Fn() -> Result<()>) -> Result<Survey> {
    let mut survey = Survey::default();
    let mut rows = source.try_clone()?.export(None)?;
    while let Some(row) = rows.next_row()? {
        if survey.rows.is_multiple_of(256) {
            check()?;
        }
        add(&mut survey.rows, 1)?;
        if crate::block::approval::checkpointed_reference(row.key(), row.value())?.is_some() {
            add(&mut survey.block_references, 1)?;
        }
        if row.key().starts_with(contracts::branch_cow::pins::PREFIX)
            || row.key().starts_with(crate::backup::WORM_PIN_PREFIX)
        {
            add(&mut survey.branch_pins, 1)?;
        }
        if let Some(kind) = row
            .key()
            .strip_prefix(native::PREFIX)
            .and_then(|key| key.first())
            .copied()
        {
            match kind {
                native::SHARED_MANIFEST => add(&mut survey.shared_manifests, 1)?,
                native::STAGE => add(&mut survey.stages, 1)?,
                _ => {}
            }
        }
    }
    Ok(survey)
}
