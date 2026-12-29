//! Row ownership follows the physical descriptor, including a preimage
//! transferred into retained history. Never reconstruct it from the CAS.
use super::{StagedValue, Staging, TableWriteTx, WRITE_OP_LIMIT_ERROR};
use crate::engine::codec::{ROW_TAG_SLAB, ROW_TAG_SLAB_MULTI, decode_slab_row_ptrs};
use branch::keys as br;
use contracts::{
    slab::acquisition::{Acquisition, row},
    table::TableKvOp,
};
use model::{Error, Result};
use std::collections::BTreeSet;

pub(super) struct Release {
    source: Option<(Vec<u8>, Vec<u8>)>,
    key: Vec<u8>,
    value: Vec<u8>,
}

impl Staging {
    pub(in crate::engine) fn rebind_import(
        &self,
        raw: Vec<u8>,
        ptrs: &[contracts::slab::ExtentPtr],
    ) -> Result<Vec<u8>> {
        if let Some(group) = self.groups.first() {
            return row::encode(group.references());
        }
        if !row::owned(&raw) {
            return Ok(raw);
        }
        // An unreplicated destination acquired ordinary local pins.
        let mut value = vec![ROW_TAG_SLAB];
        if ptrs.len() > 1 {
            value[0] = ROW_TAG_SLAB_MULTI;
            value.extend_from_slice(&(ptrs.len() as u16).to_be_bytes());
        }
        for ptr in ptrs {
            ptr.encode_into(&mut value)?;
        }
        Ok(value)
    }
}

fn stored_row(key: &[u8]) -> Result<Option<bool>> {
    let Some(inner) = br::versioned_user_key(key)? else {
        return Ok(contracts::slab::acquisition::row::descriptor_key(key).then_some(false));
    };
    Ok(crate::keys::is_stored_row(&inner).then_some(true))
}

fn payload(nested: bool, raw: &[u8]) -> Result<&[u8]> {
    if !nested {
        return Ok(raw);
    }
    match br::decode_overlay_history_value(raw)? {
        br::OverlayHistoryEntry::Live(value) => Ok(value),
        _ => Ok(&[]),
    }
}

impl TableWriteTx {
    pub(in crate::engine) fn retire_descriptor(&mut self, raw: &[u8]) -> Result<()> {
        self.bound_releases.extend(
            row::decode(raw)?
                .into_iter()
                .map(|(id, ptr)| (id.token(), ptr)),
        );
        Ok(())
    }

    pub(in crate::engine) fn bind_row(&self, raw: Vec<u8>) -> Result<Vec<u8>> {
        if self.manifest.is_some() || self.publication.is_some() {
            return Ok(raw);
        }
        if self.sizing_only && self.staged_extents.bridge.configured() {
            let items = decode_slab_row_ptrs(&raw)?
                .into_iter()
                .enumerate()
                .map(|(i, p)| (Acquisition::table([0; 32], i as u32, p), p))
                .collect::<Vec<_>>();
            return row::encode(&items);
        }
        let Some(group) = self.staged_extents.groups.first() else {
            return Ok(raw);
        };
        let ptrs = decode_slab_row_ptrs(&raw)?;
        let refs = group.references();
        let start = refs
            .len()
            .checked_sub(ptrs.len())
            .ok_or_else(|| Error::corruption("missing row acquisitions"))?;
        let acquired = &refs[start..];
        if !acquired.iter().map(|item| item.1).eq(ptrs) {
            return Err(Error::corruption("row pointer and acquisition disagree"));
        }
        row::encode(acquired)
    }

    // A visibility-only change (TTL) keeps the live descriptor. A captured
    // history value must then have an independent acquisition.
    pub(in crate::engine) fn history_value(&mut self, key: &[u8], value: &[u8]) -> Result<Vec<u8>> {
        if crate::keys::is_stored_row(key)
            && let br::OverlayEntry::Live(raw) = br::decode_overlay_value(value)?
            && row::owned(raw)
            && let Some(next) = self.staged.get(key).and_then(StagedValue::as_slice)
            && next.get(1..) == raw.get(1..)
        {
            let ptrs = decode_slab_row_ptrs(raw)?;
            self.staged_extents.pin_batch(&ptrs)?;
            let group = self
                .staged_extents
                .groups
                .first()
                .ok_or_else(|| Error::Conflict("missing history acquisition".into()))?;
            let refs = group.references();
            let mut copy = row::encode(&refs[refs.len() - ptrs.len()..])?;
            copy[0] = raw[0];
            return br::encode_live_value(&copy);
        }
        Ok(value.to_vec())
    }

    pub(super) fn track_row(
        &mut self,
        key: &[u8],
        next: &StagedValue,
        preimage: Option<&super::RowPreimage>,
    ) -> Result<()> {
        if !self.staged_extents.bridge.configured() {
            return Ok(());
        }
        let Some(nested) = stored_row(key)? else {
            return Ok(());
        };
        let spilled = |v: &[u8]| -> Result<Option<Vec<u8>>> {
            let body = payload(nested, v)?;
            Ok(matches!(
                body.first().map(|t| t & !row::EXPIRED),
                Some(ROW_TAG_SLAB | ROW_TAG_SLAB_MULTI | row::TAG)
            )
            .then(|| v.to_vec()))
        };
        let previous = match (self.staged.get(key), preimage) {
            (Some(entry), _) => entry.as_slice().map(spilled).transpose()?.flatten(),
            // Projection already decoded the physical row, including expired rows.
            (None, Some(old)) => old.descriptor.clone(),
            (None, None) => {
                let snapshot = self
                    .snapshot_ref()
                    .ok_or(contracts::table::TableConflict::SnapshotReleased)?;
                // Main history is appended under the next write generation. Only
                // pruning or rewriting an existing generation can displace a pin.
                if next.as_slice().is_some()
                    && key.starts_with(br::HIST)
                    && br::decode_branch_hist_key(key)?.1 > snapshot.generation()
                {
                    return Ok(());
                }
                snapshot.get_with(key, spilled)?.flatten()
            }
        };
        let Some(previous) = previous else {
            return Ok(());
        };
        let old = payload(nested, &previous)?;
        if let Some(raw) = next.as_slice() {
            let new = payload(nested, raw)?;
            if new.len() == old.len()
                && new[1..] == old[1..]
                && (old[0] ^ new[0]) & !row::EXPIRED == 0
            {
                return Ok(());
            }
        }
        // Prepare must prove the same ownership as commit. Opening the group
        // selects the authority without putting chunks or pinning extents.
        self.staged_extents.open()?;
        if self.staged_extents.groups.is_empty() {
            if row::owned(old) {
                return Err(Error::Conflict(
                    "missing table acquisition authority".into(),
                ));
            }
            return Ok(());
        }
        if !row::owned(old) {
            return Err(Error::Conflict(
                "unresolved legacy slab row acquisition".into(),
            ));
        }
        let id = row::references(old)?[0].0;
        let value = old.to_vec();
        let source = (!self.staged.contains_key(key)).then(|| (key.to_vec(), previous));
        let release = Release {
            source,
            key: row::release_key(id),
            value,
        };
        let cost = release.cost();
        if self
            .table_op_limit
            .is_some_and(|limit| self.tx_ops + cost.0 >= limit)
        {
            return Err(Error::InvalidArgument(WRITE_OP_LIMIT_ERROR.into()));
        }
        self.tx_ops += cost.0;
        self.estimated_bytes += cost.1;
        self.row_releases.push(release);
        Ok(())
    }

    pub(in crate::engine) fn charge_releases(
        &self,
        mut charge: impl FnMut(usize, usize) -> Result<()>,
    ) -> Result<()> {
        for release in &self.row_releases {
            if let Some((key, raw)) = &release.source {
                charge(key.len(), raw.len())?;
            }
            charge(release.key.len(), release.value.len())?;
        }
        Ok(())
    }

    pub(super) fn append_row_releases<'a>(&'a self, ops: &mut Vec<TableKvOp<'a>>) -> Result<()> {
        if self.row_releases.is_empty() {
            return Ok(());
        }
        let mut retained = BTreeSet::new();
        for (key, value) in &self.staged {
            if (key.starts_with(br::HIST) || key.starts_with(br::OHIST))
                && let Some(raw) = value.as_slice()
                && stored_row(key)? == Some(true)
            {
                let inner = payload(true, raw)?;
                if row::owned(inner) {
                    retained.insert(row::release_key(row::references(inner)?[0].0));
                }
            }
        }
        for release in &self.row_releases {
            if let Some((key, expected)) = &release.source {
                ops.push(TableKvOp::AssertEq(key, expected));
            }
            if !retained.contains(&release.key) {
                ops.push(TableKvOp::Put(&release.key, &release.value));
            }
        }
        Ok(())
    }
}

impl Release {
    fn cost(&self) -> (usize, usize) {
        let guard = self
            .source
            .as_ref()
            .map_or(0, |(k, v)| 9 + k.len() + v.len());
        (
            1 + usize::from(self.source.is_some()),
            guard + 9 + self.key.len() + self.value.len(),
        )
    }
}
