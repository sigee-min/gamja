//! Replay-safe releases serialized with pin application and checkpoints.
use super::*;
use contracts::slab::acquisition::PinSettlement;

// Keep negative decisions separate from ordinary idempotent release tokens.
pub(super) fn absent_key(token: [u8; 32]) -> [u8; 32] {
    model::ChunkId::from_bytes(&[b"slab/absent/v1".as_slice(), &token].concat()).0
}

// Under wal.state, reserve the counts belonging to unsettled acquisition
// tokens. A caller may drop an independent staging pin on identical bytes.
pub(super) fn check_unbound(
    cas: &CasIndex,
    markers: &HashMap<[u8; 32], ExtentPtr>,
    applied: &HashSet<[u8; 32]>,
    ptrs: impl Iterator<Item = ExtentPtr>,
) -> Result<()> {
    if markers.is_empty() {
        return Ok(());
    }
    let mut requested = HashMap::new();
    let place = |p: ExtentPtr| (p.slab_id, p.byte_offset, p.content_id, p.raw_len);
    for ptr in ptrs {
        if !ptr.slab_id.is_zero() {
            *requested.entry(place(ptr)).or_insert(0u64) += 1;
        }
    }
    if requested.is_empty() {
        return Ok(());
    }
    let moves = cas.forwards.read();
    for (token, ptr) in markers {
        if !applied.contains(token)
            && let Some(total) = requested.get_mut(&place(moves.resolve(*ptr)))
        {
            *total += 1;
            if *total > cas.refcount_of(ptr.content_id).unwrap_or_default() {
                return Err(Error::conflict("release requires the acquisition token"));
            }
        }
    }
    Ok(())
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
        self.settle_token(&mut st, cas, absent_key(*token))?;
        Ok(None)
    }

    /// Settle a pin without a debit: its count stays with the row.
    pub(in crate::slab) fn hand_over(&self, cas: &CasIndex, token: &[u8; 32]) -> Result<()> {
        let mut st = self.state.lock();
        self.ensure_not_fenced()?;
        if !cas.acquisitions.lock().contains_key(token) {
            return Err(Error::corruption("published pin has no local acquisition"));
        }
        self.settle_token(&mut st, cas, *token)
    }

    fn settle_token(&self, st: &mut MetaWalState, cas: &CasIndex, token: [u8; 32]) -> Result<()> {
        let mut applied = cas.release_tokens.lock();
        if !applied.contains(&token) {
            let mut w = BinaryWriter::with_capacity(96);
            encode_frame_with(&mut w, &mut HashSet::new(), |w, _| {
                w.write_u32_be(1);
                crate::slab::wal_codec::encode_release_token(w, &token);
                Ok(())
            })?;
            self.write_and_sync(st, w.as_bytes())?;
            applied.insert(token);
        }
        Ok(())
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
        let markers = cas.acquisitions.lock();
        let mut applied = cas.release_tokens.lock();
        let mut batch_seen = HashSet::with_capacity(items.len());
        let mut to_apply: Vec<([u8; 32], ExtentPtr)> = Vec::with_capacity(items.len());
        for &(token, ptr) in items {
            if item.is_some() || markers.contains_key(&token) {
                match markers.get(&token) {
                    Some(original) if *original == ptr => {}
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
                let ptr = cas.forwards.read().resolve(ptr);
                if item.is_some() && ptr.codec != Codec::Zero {
                    let live = if cas.is_profile_slab(ptr.slab_id) {
                        cas.lookup_profile_live_ptr(&ptr)
                    } else {
                        cas.lookup_live_ptr(ptr.content_id)
                    };
                    if live.is_none_or(|live| {
                        (live.slab_id, live.byte_offset, live.raw_len)
                            != (ptr.slab_id, ptr.byte_offset, ptr.raw_len)
                    }) {
                        return Err(Error::corruption("acquired extent has no live local pin"));
                    }
                }
                to_apply.push((token, ptr));
            }
        }
        if to_apply.is_empty() {
            return Ok(PinSettlement::AlreadyReleased);
        }
        if item.is_none() {
            check_unbound(
                cas,
                &markers,
                &applied,
                to_apply
                    .iter()
                    .filter_map(|(token, p)| (!markers.contains_key(token)).then_some(*p)),
            )?;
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

impl CasIndex {
    // Only under wal.state or during single-threaded recovery. An ordered
    // release can disappear only after the release itself reached disk.
    pub(in crate::slab) fn forget_settled(&self, token: &[u8; 32]) -> Result<()> {
        let mut markers = self.acquisitions.lock();
        let mut applied = self.release_tokens.lock();
        self.unreceipted.lock().remove(token);
        if !applied.remove(token) || markers.remove(token).is_none() {
            return Err(Error::corruption("unsettled acquisition at floor"));
        }
        if let Some(item) = self.settlements.lock().remove(token)
            && !applied.remove(&item)
        {
            return Err(Error::corruption("missing settlement at floor"));
        }
        Ok(())
    }
}
impl MetaWal {
    pub(in crate::slab) fn forget_settled(
        &self,
        cas: &CasIndex,
        items: &[([u8; 32], ExtentPtr)],
    ) -> Result<()> {
        let mut st = self.state.lock();
        self.ensure_not_fenced()?;
        let mut w = BinaryWriter::with_capacity(items.len() * 33 + 64);
        encode_frame_with(&mut w, &mut HashSet::new(), |w, _| {
            w.write_u32_be(checked_op_count(items.len())?);
            for (token, _) in items {
                w.write_u8(crate::slab::wal_codec::OP_FORGET);
                w.write_bytes(token);
            }
            Ok(())
        })?;
        self.write_and_sync(&mut st, w.as_bytes())?;
        items
            .iter()
            .try_for_each(|(token, _)| cas.forget_settled(token))
    }
}
