use super::super::*;

#[derive(Default)]
pub(crate) struct Survey {
    pub rows: u64,
    pub stages: u64,
    pub shared_manifests: u64,
    pub branch_pins: u64,
}

impl Survey {
    pub(crate) fn mark_bound(&self, slack: u64) -> Result<u64> {
        self.stages
            .checked_add(self.shared_manifests)
            .and_then(|c| c.checked_add(self.branch_pins))
            .and_then(|c| c.checked_add(slack))
            .ok_or(Error::InvalidArgument("GC mark bound overflow".into()))
    }
}

impl Survey {
    pub(crate) fn observe(&mut self, key: &[u8]) -> Result<()> {
        use branch::keys;
        if key.starts_with(keys::HIST) {
            keys::decode_branch_hist_key(key)?;
        }
        if key.starts_with(keys::OHIST) {
            keys::decode_branch_ohist_key(key)?;
        }
        add(&mut self.rows, 1)?;
        if key.starts_with(contracts::branch_cow::pins::PREFIX)
            || key.starts_with(crate::backup::WORM_PIN_PREFIX)
        {
            add(&mut self.branch_pins, 1)?;
        }
        match key
            .strip_prefix(native::PREFIX)
            .and_then(|k| k.first())
            .copied()
        {
            Some(native::SHARED_MANIFEST) => add(&mut self.shared_manifests, 1)?,
            Some(native::STAGE) => add(&mut self.stages, 1)?,
            _ => {}
        }
        Ok(())
    }
}
