//! Replay-safe releases serialized with pin application and checkpoints.
use super::*;
use contracts::slab::acquisition::PinSettlement;

// Keep negative decisions separate from ordinary idempotent release tokens.
pub(super) fn absent_key(token: [u8; 32]) -> [u8; 32] {
    model::ChunkId::from_bytes(&[b"slab/absent/v1".as_slice(), &token].concat()).0
}

impl MetaWal {
    pub(in crate::slab) fn fence_local_acquisition(
        &self,
        cas: &CasIndex,
        token: &[u8; 32],
    ) -> Result<Option<ExtentPtr>> {
        let mut st = self.state.lock();
        self.ensure_not_fenced()?;
        if let Some(ptr) = cas.acquisitions.lock().get(token).copied() {
            return Ok(Some(ptr));
        }
        let token = absent_key(*token);
        let mut applied = cas.release_tokens.lock();
        if !applied.contains(&token) {
            let mut w = BinaryWriter::with_capacity(96);
            encode_frame_with(&mut w, &mut HashSet::new(), |w, _| {
                w.write_u32_be(1);
                crate::slab::wal_codec::encode_release_token(w, &token);
                Ok(())
            })?;
            self.write_and_sync(&mut st, w.as_bytes())?;
            applied.insert(token);
        }
        Ok(None)
    }

    /// Atomically applies replay-safe idempotent releases under the canonical lock order
    /// (`wal.state` -> `cas.release_tokens`), matching `checkpoint_if_needed` so concurrent
    /// WAL checkpoints and idempotent releases can never deadlock or observe torn state.
    pub(in crate::slab) fn apply_idempotent_releases(
        &self,
        cas: &CasIndex,
        items: &[([u8; 32], ExtentPtr)],
    ) -> Result<()> {
        self.release_checked(cas, items, None).map(|_| ())
    }

    pub(in crate::slab) fn release_checked(
        &self,
        cas: &CasIndex,
        items: &[([u8; 32], ExtentPtr)],
        item: Option<[u8; 32]>,
    ) -> Result<PinSettlement> {
        let mut st = self.state.lock();
        self.ensure_not_fenced()?;
        let markers = item.is_some().then(|| cas.acquisitions.lock());
        let mut applied = cas.release_tokens.lock();
        let mut batch_seen = HashSet::with_capacity(items.len());
        let mut to_apply: Vec<([u8; 32], ExtentPtr)> = Vec::with_capacity(items.len());
        for &(token, ptr) in items {
            if let Some(markers) = &markers {
                match markers.get(&token) {
                    Some(original) if *original == ptr => {}
                    None if applied.contains(&absent_key(token)) => {
                        return Ok(PinSettlement::ProvenAbsent);
                    }
                    _ => {
                        return Err(Error::corruption(
                            "unknown local pin; retain release and restore acquisition evidence",
                        ));
                    }
                }
                if let Some(item) = item
                    && (item == token
                        || applied.contains(&token) != applied.contains(&item)
                        || (applied.contains(&token)
                            && cas.settlements.lock().get(&token) != Some(&item)))
                {
                    return Err(Error::conflict("release item and acquisition disagree"));
                }
            }
            if !applied.contains(&token) && batch_seen.insert(token) {
                if item.is_some() && ptr.codec != Codec::Zero {
                    let live = if cas.is_profile_slab(ptr.slab_id) {
                        cas.lookup_profile_live_ptr(&ptr)
                    } else {
                        cas.lookup_live_ptr(ptr.content_id)
                    };
                    if live.is_none_or(|live| live.raw_len != ptr.raw_len) {
                        return Err(Error::corruption("acquired extent has no live local pin"));
                    }
                }
                to_apply.push((token, ptr));
            }
        }
        if to_apply.is_empty() {
            return Ok(PinSettlement::AlreadyReleased);
        }
        let frame = encode_idempotent_releases_frame(&to_apply, item)?;
        // Sync WAL before mutating CAS so a WAL error leaves CAS untouched for retry.
        self.write_and_sync(&mut st, &frame)?;
        let ptrs: Vec<ExtentPtr> = to_apply.iter().map(|(_, p)| *p).collect();
        cas.release_batch(&ptrs)?;
        for (token, _) in to_apply {
            applied.insert(token);
            if let Some(item) = item {
                cas.settlements.lock().insert(token, item);
                applied.insert(item);
            }
        }
        Ok(PinSettlement::Released)
    }
}
