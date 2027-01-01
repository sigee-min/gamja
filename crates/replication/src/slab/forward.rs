//! One resolver from a stored pointer to the bytes, fed by the ledger's move
//! rows, and the one place a decided move is applied to a member.
use super::{cas::place, store::SlabFabric};
use contracts::{
    replication::ReplicaId,
    slab::{
        ContentId, ExtentPtr, ShardLoc, SlabLoc, SlabRef,
        forward::{
            CLOSED_KEY, MoveLedger, OPEN_PREFIX, PAGE_BYTES, PREFIX, Piece, Plan, RETIRED_KEY,
            ROW_PIECES, RowKey, SEALED_PREFIX, Write, decode_closed, decode_row, encode_row,
            open_bit, open_key, open_page, parse_row_key, retired_after, retired_version, row_key,
            sealed_key, sealed_page,
        },
    },
};
use model::{Error, Result};
use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, Weak},
};

pub(super) type Lanes = Vec<(Arc<dyn MoveLedger>, Plan)>;

#[derive(Default)]
pub(super) struct Forwards {
    /// Pieces of a row are in source offset order.
    rows: BTreeMap<RowKey, Vec<Piece>>,
    open: Bits,
    sealed: Bits,
    /// Projected retirement version.
    retired: Vec<u8>,
    /// Slabs some lane closed, each with the newest version a closing names;
    pub(super) closed: HashMap<SlabRef, u64>,
}

/// Pages of one bit a slab, cleared by an ordered decision.
#[derive(Default)]
struct Bits(HashMap<SlabRef, Vec<u8>>);

impl Bits {
    fn cleared(&self, slab: SlabRef) -> bool {
        let (page, bit) = open_bit(slab);
        self.0
            .get(&page)
            .is_some_and(|bits| bits[bit / 8] & (1 << (bit % 8)) == 0)
    }

    /// The rows that clear the bits of `slabs`.
    fn clear(&self, slabs: &[SlabRef], key: fn(SlabRef) -> Vec<u8>) -> Vec<Write> {
        let mut pages = BTreeMap::new();
        for &slab in slabs {
            let (page, bit) = open_bit(slab);
            let bits = pages.entry(page).or_insert_with(|| {
                let held = self.0.get(&page).cloned();
                held.unwrap_or_else(|| vec![0xff; PAGE_BYTES])
            });
            bits[bit / 8] &= !(1 << (bit % 8));
        }
        pages
            .into_iter()
            .map(|(page, bits)| Write {
                key: key(page),
                before: self.0.get(&page).cloned(),
                after: Some(bits),
            })
            .collect()
    }

    /// A delayed snapshot must never set a bit again.
    fn project(&mut self, page: SlabRef, list: &[u8]) -> Result<()> {
        if list.len() != PAGE_BYTES {
            return Err(Error::corruption("bad slab bit page"));
        }
        let bits = self.0.entry(page).or_insert_with(|| vec![0xff; PAGE_BYTES]);
        for (held, projected) in bits.iter_mut().zip(list) {
            *held &= projected;
        }
        Ok(())
    }
}

impl Forwards {
    /// The row is the last one at or below the offset.
    fn place(&self, slab: SlabRef, offset: u32, content: ContentId) -> Option<(SlabRef, u32)> {
        let (&(source, _), pieces) = self.rows.range(..=(slab, offset)).next_back()?;
        let at = pieces.binary_search_by_key(&offset, |piece| piece.from);
        let piece = pieces.get(at.ok()?)?;
        (source == slab && piece.content == content).then_some((piece.to, piece.at))
    }

    /// The address after every move of it. A finished move has rewritten the
    /// rows that pointed into its source, so one row answers; a move still
    /// being decided leaves one more to follow.
    fn follow(&self, mut at: (SlabRef, u32), content: ContentId) -> (SlabRef, u32) {
        while let Some(to) = self.place(at.0, at.1, content) {
            at = to;
        }
        at
    }

    /// Without moves this is one emptiness check.
    pub(super) fn resolve(&self, mut ptr: ExtentPtr) -> ExtentPtr {
        if self.rows.is_empty() {
            return ptr;
        }
        (ptr.slab_id, ptr.byte_offset) =
            self.follow((ptr.slab_id, ptr.byte_offset), ptr.content_id);
        if let Some(base) = &mut ptr.delta_base {
            (base.slab_id, base.byte_offset) =
                self.follow((base.slab_id, base.byte_offset), base.content_id);
        }
        ptr
    }

    pub(super) fn retired_list(&self) -> Vec<u8> {
        self.retired.clone()
    }

    /// The rows a move of `source` writes: new rows for the moved
    /// chunks in source offset order, however many stripes held them (a row per
    /// stripe outgrows one decision), every row that points into `source` rewritten to follow, and the
    /// retired list with `source` added. A chunk that is no longer live drops
    /// out, and an empty row is deleted.
    pub(super) fn plan(
        &self,
        listed: Vec<u8>,
        source: SlabRef,
        moved_chunks: &[(ExtentPtr, ExtentPtr)],
    ) -> Vec<Write> {
        let mut writes = Vec::new();
        for chunk in moved_chunks.chunks(ROW_PIECES) {
            let pieces: Vec<Piece> = chunk
                .iter()
                .map(|(old, new)| Piece {
                    content: old.content_id,
                    from: old.byte_offset,
                    to: new.slab_id,
                    at: new.byte_offset,
                })
                .collect();
            writes.push(Write {
                key: row_key((source, pieces[0].from)),
                before: None,
                after: Some(encode_row(&pieces)),
            });
        }
        let moved: HashMap<_, _> = moved_chunks
            .iter()
            .map(|(old, new)| (old.byte_offset, *new))
            .collect();
        for (&key, pieces) in &self.rows {
            if !pieces.iter().any(|piece| piece.to == source) {
                continue;
            }
            let follow = |piece: &Piece| {
                if piece.to != source {
                    return Some(*piece);
                }
                // An earlier pass of this move may have decided the chunk.
                let (to, at) = match moved.get(&piece.at) {
                    Some(new) => (new.slab_id, new.byte_offset),
                    None => self.place(source, piece.at, piece.content)?,
                };
                Some(Piece { to, at, ..*piece })
            };
            let after: Vec<Piece> = pieces.iter().filter_map(follow).collect();
            writes.push(Write {
                key: row_key(key),
                before: Some(encode_row(pieces)),
                after: (!after.is_empty()).then(|| encode_row(&after)),
            });
        }
        writes.extend(self.retire(listed, &[source]));
        writes
    }

    /// Whether a pass that closed a slab may still retire it.
    fn stands(&self, planned: u64) -> bool {
        planned >= retired_version(&self.retired)
    }
}

impl Forwards {
    pub(super) fn retired(&self, slab: SlabRef) -> bool {
        self.open.cleared(slab)
    }

    /// Whether no new stripe may be added to the slab.
    pub(super) fn sealed(&self, slab: SlabRef) -> bool {
        self.sealed.cleared(slab) || self.retired(slab)
    }

    fn retire(&self, listed: Vec<u8>, retired: &[SlabRef]) -> Vec<Write> {
        let mut rows = self.open.clear(retired, open_key);
        rows.push(Write {
            key: RETIRED_KEY.to_vec(),
            after: Some(retired_after(&listed)),
            before: (!listed.is_empty()).then_some(listed),
        });
        rows
    }
}

impl SlabFabric {
    /// Where the bytes a stored pointer names lie now.
    pub fn resolve(&self, ptr: &ExtentPtr) -> ExtentPtr {
        self.cas.forwards.read().resolve(*ptr)
    }

    /// Before admitting a writer, restore missing counts from all lanes sharing
    /// this CAS. Unclassified local pins are never subtracted by a recount.
    pub fn restore_body_counts(&self) -> Result<()> {
        // What the lists showed before this takeover proves nothing now.
        self.forget_listing();
        let lanes: Vec<_> = self.ledgers.lock().values().cloned().collect();
        let mut owners = HashMap::<ExtentPtr, u64>::new();
        for lane in lanes {
            lane.upgrade()
                .ok_or_else(|| Error::conflict("missing slab owner lane"))?
                .visit_owners(&mut |ptr| {
                    if !ptr.slab_id.is_zero() {
                        *owners.entry(self.resolve(&ptr)).or_default() += 1;
                    }
                    Ok(())
                })?;
        }
        // Count each delta edge once, regardless of its number of owners.
        let bases: Vec<_> = owners.keys().filter_map(|p| p.delta_base).collect();
        for base in bases {
            *owners.entry(base.into_ptr()).or_default() += 1;
        }
        let Some(wal) = &self.wal else {
            return Ok(());
        };
        // Restore missing delta edges before comparing the counts of bases.
        let mut inserts = Vec::new();
        let mut hits = Vec::new();
        for delta in [true, false] {
            for (&ptr, &needed) in &owners {
                if ptr.delta_base.is_some() != delta
                    || self.cas.forwards.read().retired(ptr.slab_id)
                {
                    continue;
                }
                let mut current = self.cas.refs_at(place(&ptr));
                if current == 0 {
                    inserts.push(ptr);
                    current = 1;
                    if delta || inserts.len() == 256 {
                        self.checkpoint_wal_if_needed()?;
                        wal.apply_pins(&self.cas, &inserts, true)?;
                        inserts.clear();
                    }
                }
                if needed > current {
                    hits.push((0, ptr, needed - current));
                }
            }
        }
        if !inserts.is_empty() {
            self.checkpoint_wal_if_needed()?;
            wal.apply_pins(&self.cas, &inserts, true)?;
        }
        for batch in hits.chunks(256) {
            self.checkpoint_wal_if_needed()?;
            if !wal.apply_pin_hits(&self.cas, batch)?.1.is_empty() {
                return Err(Error::conflict("slab changed during owner recovery"));
            }
        }
        Ok(())
    }

    /// Order no new stripe into `slabs`, in the order that moves and retires
    /// them. Without one nothing is sealed.
    pub(super) fn seal(&self, slabs: &[SlabRef]) -> Result<()> {
        let rows = {
            let forwards = self.cas.forwards.read();
            let open = slabs.iter().copied();
            let open: Vec<_> = open.filter(|&slab| !forwards.sealed(slab)).collect();
            forwards.sealed.clear(&open, sealed_key)
        };
        if rows.is_empty() {
            return Ok(());
        }
        match self.move_plan()? {
            Some(lanes) => lanes[0].0.decide(&lanes[0].1, &rows),
            None => Ok(()),
        }
    }

    /// Every lane that shares this fabric adds its order. Without one nothing
    /// moves and nothing is retired.
    pub fn install_ledger(&self, shard: u32, ledger: Weak<dyn MoveLedger>) {
        self.ledgers.lock().insert(shard, ledger);
    }

    /// Every lane in shard order, the first deciding a move. References of all
    /// lanes live in one CAS, so `None` unless this member leads every one; a
    /// lane whose ledger is gone is not led.
    pub(super) fn move_plan(&self) -> Result<Option<Lanes>> {
        let ledgers: Vec<_> = self.ledgers.lock().values().cloned().collect();
        let mut lanes = BTreeMap::new();
        for ledger in ledgers {
            let Some(lane) = ledger.upgrade() else {
                return Ok(None);
            };
            let Some(plan) = lane.plan()? else {
                return Ok(None);
            };
            lanes.insert(plan.epoch.shard, (lane, plan));
        }
        let first = lanes.contains_key(&0);
        Ok(first.then(|| lanes.into_values().collect()))
    }

    /// A writer that found no live copy of a chunk being moved waits for the
    /// move to end.
    pub(super) fn settled(&self, content: ContentId) -> Result<()> {
        match self.cas.moving_ptr(content) {
            Some(_) => Err(Error::Conflict("chunk is being moved".into())),
            None => Ok(()),
        }
    }

    /// While a pass may still retire a slab it takes no new reference, except
    /// from a member that leads every lane and so sees them all. A retired one
    /// takes none.
    pub(super) fn writable(&self, slab: SlabRef) -> Result<()> {
        let open = {
            let forwards = self.cas.forwards.read();
            if forwards.retired(slab) {
                return Err(Error::conflict("slab is retired"));
            }
            match forwards.closed.get(&slab) {
                None => return Ok(()),
                Some(&closing) => !forwards.stands(closing),
            }
        };
        match open {
            true => Ok(()),
            false if self.move_plan()?.is_some() => Ok(()),
            _ => Err(Error::Conflict("slab is closed to new references".into())),
        }
    }

    /// Lane 0 gives up every pass that closed a slab and did not retire it, so
    /// no refusal outlasts its pass, and retires what writes here abandoned. A
    /// pass running here is left alone.
    pub fn end_closings(&self) -> Result<()> {
        match self.passes.try_lock() {
            Some(_idle) => self.give_up_passes(),
            None => Ok(()),
        }
    }

    /// The caller holds `passes`.
    pub(super) fn give_up_passes(&self) -> Result<()> {
        let abandoned = self.unheld_abandoned();
        let listed = {
            let forwards = self.cas.forwards.read();
            let mut closings = forwards.closed.values();
            if abandoned.is_empty() && !closings.any(|&planned| forwards.stands(planned)) {
                return Ok(());
            }
            forwards.retired_list()
        };
        let first = self.ledgers.lock().get(&0).and_then(Weak::upgrade);
        let Some(first) = first else {
            return Ok(());
        };
        let Some(plan) = first.plan()? else {
            return Ok(());
        };
        let rows = self.cas.forwards.read().retire(listed, &abandoned);
        first.decide(&plan, &rows)
    }

    /// Project the whole ledger: on open, and after a checkpoint install.
    pub fn load_forwards(&self) -> Result<()> {
        let Some(store) = self.config.read().volume_store.clone() else {
            return Ok(());
        };
        let snapshot = store.snapshot()?;
        let mut rows = Vec::new();
        for prefix in [PREFIX, OPEN_PREFIX, SEALED_PREFIX] {
            let mut after = None;
            loop {
                let page = snapshot.scan_prefix(prefix, after.as_deref(), 128)?;
                let held = page.entries.iter();
                rows.extend(held.map(|(key, value)| (key.to_vec(), Some(value.to_vec()))));
                after = page.next_cursor.clone();
                if after.is_none() {
                    break;
                }
            }
        }
        let listed = snapshot.get(RETIRED_KEY)?;
        rows.extend(listed.map(|held| (RETIRED_KEY.to_vec(), Some(held.to_vec()))));
        let lanes: Vec<_> = self.ledgers.lock().values().cloned().collect();
        for lane in lanes.iter().filter_map(Weak::upgrade) {
            let closed = lane.closed()?;
            rows.extend(closed.map(|held| (CLOSED_KEY.to_vec(), Some(held))));
        }
        self.project_moves(&rows)
    }

    /// Apply what the ledger holds on this member: the resolver and the entries
    /// follow the rows, then this member drops its own fragments of the retired
    /// slabs. Applying it again changes nothing.
    pub fn project_moves(&self, rows: &[(Vec<u8>, Option<Vec<u8>>)]) -> Result<()> {
        let mut relocations = Vec::new();
        let mut sources = Vec::new();
        {
            let mut forwards = self.cas.forwards.write();
            for (key, value) in rows {
                let list = value.as_deref().unwrap_or_default();
                if key == CLOSED_KEY {
                    for (slab, planned) in decode_closed(list)? {
                        let closing = forwards.closed.entry(slab).or_default();
                        *closing = planned.max(*closing);
                    }
                    continue;
                }
                if let Some(page) = open_page(key) {
                    forwards.open.project(page, list)?;
                    continue;
                }
                if let Some(page) = sealed_page(key) {
                    forwards.sealed.project(page, list)?;
                    continue;
                }
                if key == RETIRED_KEY {
                    if list.len() != 8 {
                        return Err(Error::corruption("bad retirement version"));
                    }
                    if retired_version(list) < retired_version(&forwards.retired) {
                        continue;
                    }
                    forwards.retired = list.to_vec();
                    forwards.closed.retain(|_, v| *v >= retired_version(list));
                    continue;
                }
                let key = parse_row_key(key)?;
                let Some(value) = value else {
                    forwards.rows.remove(&key);
                    continue;
                };
                let pieces = decode_row(value)?;
                sources.extend(pieces.iter().map(|p| (key.0, p.from, p.content)));
                forwards.rows.insert(key, pieces);
            }
            // Against every row just read: a member that projects several
            // moves at once takes an entry to its last place.
            for (slab, from, content) in sources {
                if let Some(old) = self.cas.entry_at((content, slab, from)) {
                    let mut new = old;
                    (new.slab_id, new.byte_offset) = forwards.follow((slab, from), content);
                    relocations.push((old, new));
                }
            }
        }
        // A slab is retired only once no entry here names it, so the entries
        // move first.
        self.apply_moves(&relocations, &[])?;
        self.retire_listed()
    }

    /// The one removal of a fragment: this member drops its own, of every slab
    /// its projected ledger lists as retired. A slab something here still names
    /// or pins is left for a later call.
    pub fn retire_listed(&self) -> Result<()> {
        let retired = self.own_fragments()?;
        self.apply_moves(&[], &retired)?;
        for (slab, loc) in retired {
            self.delta_index.invalidate_slab(slab);
            self.abandoned_slabs.lock().remove(&slab);
            if loc.is_some() {
                self.retired_slabs.write().insert(slab);
                // A delete that fails stays queued for the next pass.
                if let Some(claim) = self.cas.try_claim_pending_delete(slab) {
                    let _ = self.execute_pending_slab_delete(slab, claim, false);
                }
            }
            self.slab_plans.lock().remove(&slab);
            self.forget_unsized(slab);
        }
        Ok(())
    }

    /// What this member still holds of each listed slab, claimed for retirement.
    fn own_fragments(&self) -> Result<Vec<(SlabRef, Option<Arc<SlabLoc>>)>> {
        if self.cas.forwards.read().open.0.is_empty() {
            return Ok(Vec::new());
        }
        let local = self.transport.list_local_shards()?;
        let mut listed: std::collections::BTreeSet<_> = self
            .directory
            .list_slab_ids(None, self.directory.slab_count())
            .into_iter()
            .collect();
        listed.extend(local.iter().map(|entry| entry.slab_id));
        listed.extend(self.abandoned_slabs.lock().keys().copied());
        listed.retain(|&slab| self.cas.forwards.read().retired(slab));
        let retired = |slab| self.cas.forwards.read().retired(slab);
        listed.extend(self.cas.counted_where(retired));
        let targets = self.targets_snapshot();
        // A location names the node of its disk; an unlisted disk is still ours.
        let node = |replica| {
            let target = targets.iter().find(|target| target.replica == replica);
            target.map_or_else(|| "local".to_owned(), |target| target.node.clone())
        };
        let shard = |index, replica: ReplicaId| ShardLoc {
            index,
            replica: replica.0,
            node: node(replica),
        };
        let mut own = Vec::new();
        for slab in listed {
            if self.pending_deletes.lock().contains_key(&slab) {
                continue;
            }
            let held = local.iter().filter(|entry| entry.slab_id == slab);
            let mut shards: Vec<ShardLoc> = held
                .map(|entry| shard(entry.shard_index, entry.replica))
                .collect();
            let known = self.directory.locate(slab);
            for known in known.iter().flat_map(|loc| &loc.shards) {
                let replica = ReplicaId(known.replica);
                if self.transport.is_local_disk(replica)
                    && !shards
                        .iter()
                        .any(|s| (s.index, s.replica) == (known.index, known.replica))
                {
                    shards.push(shard(known.index, replica));
                }
            }
            // An abandoned slab holds a reservation, which its retirement resolves.
            let nothing_left = shards.is_empty()
                && known.is_none()
                && self.cas.slab_live_extents(slab).is_none()
                && !self.abandoned_slabs.lock().contains_key(&slab);
            if nothing_left || !self.cas.claim_retirement(slab) {
                continue;
            }
            let primary = shards
                .first()
                .map(|shard| (shard.node.clone(), shard.replica));
            let loc = primary.map(|(primary_node, primary_replica)| {
                Arc::new(SlabLoc {
                    slab_id: slab,
                    primary_node,
                    primary_replica,
                    shards,
                })
            });
            own.push((slab, loc));
        }
        Ok(own)
    }

    fn apply_moves(
        &self,
        relocations: &[(ExtentPtr, ExtentPtr)],
        retired: &[(SlabRef, Option<Arc<SlabLoc>>)],
    ) -> Result<()> {
        if relocations.is_empty() && retired.is_empty() {
            return Ok(());
        }
        if let Some(wal) = &self.wal {
            self.checkpoint_wal_if_needed()?;
            wal.apply_moves(
                &self.directory,
                &self.cas,
                &self.pending_deletes,
                relocations,
                retired,
            )?;
            return self.checkpoint_wal_if_needed();
        }
        for (old, new) in relocations {
            self.cas.commit_relocated(old, *new)?;
        }
        for (slab, loc) in retired {
            self.directory.remove_slab(*slab);
            self.cas.mark_slab_retired(*slab);
            if let Some(loc) = loc {
                self.pending_deletes.lock().insert(*slab, Arc::clone(loc));
            }
        }
        Ok(())
    }
}
