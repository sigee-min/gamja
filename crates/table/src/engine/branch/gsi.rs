//! Branch indexes inherit main at the index owner. Each base owner contributes
//! only its ordered COW delta. A page uses one optimistic revision vector.
use crate::{
    engine::{
        TableEngine,
        codec::{decode_row_from_snapshot, row_is_expired},
        projection::{
            GsiCandidate, GsiOwner, GsiPage, current_gsi_projection, enforce_split_range_snapshot,
        },
        scanner::{
            PageCollector, PreparedQuery, ResolvedIndex, gsi_sk_bounds, secondary_start_after,
        },
    },
    keys,
};
use branch::{ScanRange, View};
use contracts::{
    branch::BranchSelector,
    table::{
        BranchGsiData, BranchGsiOp, BranchGsiPin, BranchGsiReply, BranchGsiRequest,
        GlobalSecondaryIndex, Item, KeyScalar, MAX_BATCH_GET_ITEMS, MAX_WIRE_FRAME_BYTES,
        PartitionDirectorySnapshot, QueryReq, ReplicaGroupId, TableKey, TableSchema,
    },
};
use model::{Error, Result};
use std::collections::BTreeMap;

fn stale() -> Error {
    Error::conflict("branch GSI fork, revision or placement changed")
}
fn incomplete() -> Error {
    Error::corruption("incomplete or invalid branch GSI owner response")
}

fn pin(snap: &volume::Snapshot, view: &View, selector: &BranchSelector) -> Result<BranchGsiPin> {
    let mut pin = BranchGsiPin {
        fork_ms: selector.as_of_ms.unwrap_or_default(),
        created_ms: 0,
        base: view.as_of_gen,
        overlay: 0,
    };
    if let Some(id) = view.chain.first() {
        let meta = branch::get_branch_from_snapshot(snap, id)?;
        pin.created_ms = meta.created_at_ms;
        pin.fork_ms = meta.base_timestamp_ms;
        pin.overlay = branch::view::read_branch_state_snap(snap, id)?
            .unwrap_or_default()
            .last_overlay_gen;
    }
    Ok(pin)
}

fn batch_size(schema: &TableSchema) -> usize {
    (MAX_WIRE_FRAME_BYTES / 2 / schema.max_item_bytes()).clamp(1, MAX_BATCH_GET_ITEMS)
}

impl TableEngine {
    /// One non-recursive owner operation. Fence the primary before opening
    /// the exact snapshot that supplies both the data and its revision.
    pub fn branch_gsi_owner(&self, req: &BranchGsiRequest) -> Result<BranchGsiReply> {
        let schema = self.get_table_schema(req.table)?;
        let route = self.gsi_route(&schema, GsiOwner::Group(req.group))?;
        let directory = route.branch_directory(self, req.table)?;
        GsiOwner::Group(req.group).locate(&directory)?;
        let reply = self.read_branch_owner(req, &directory, &schema)?;
        route.revalidate()?;
        Ok(reply)
    }

    fn read_branch_owner(
        &self,
        req: &BranchGsiRequest,
        dir: &PartitionDirectorySnapshot,
        schema: &TableSchema,
    ) -> Result<BranchGsiReply> {
        if req.selector.is_main_latest()
            || req.epoch != dir.epoch
            || req.schema != schema.incarnation_fingerprint()
        {
            return Err(stale());
        }
        self.bridge.read_fence(req.table, None)?;
        let snap = self.store.snapshot()?;
        crate::engine::split::gsi::check_epoch(&snap, req.table, dir.epoch)?;
        self.validate_plan(&snap, schema)?;
        let view = View::open(&snap, &req.selector)?;
        let pin = pin(&snap, &view, &req.selector)?;
        let data = match &req.op {
            BranchGsiOp::Pin => BranchGsiData::Pin,
            BranchGsiOp::Delta { query, limit } => {
                if query.table_id != req.table || !(1..=MAX_BATCH_GET_ITEMS).contains(limit) {
                    return Err(incomplete());
                }
                let plan = self.prepare_query(query)?;
                if *plan.schema != *schema {
                    return Err(stale());
                }
                let ResolvedIndex::Gsi(index) = plan.index() else {
                    return Err(incomplete());
                };
                let inherited = GsiOwner::Index(&index.name, &plan.parsed.pk)
                    .locate(dir)?
                    .group_id
                    == req.group;
                owner_window(&snap, &view, query, &plan, index, *limit, inherited)?
            }
            BranchGsiOp::Rows(keys) => {
                if keys.is_empty() || keys.len() > batch_size(schema) {
                    return Err(incomplete());
                }
                let mut rows = Vec::with_capacity(keys.len());
                for key in keys {
                    if GsiOwner::Base(key).locate(dir)?.group_id != req.group {
                        return Err(stale());
                    }
                    enforce_split_range_snapshot(&snap, req.table, &key.pk)?;
                    let raw = view.get_key(&snap, &keys::row_key(req.table, key)?)?;
                    rows.push(
                        raw.filter(|raw| !row_is_expired(raw))
                            .map(|raw| {
                                decode_row_from_snapshot(&snap, self.slab_port().as_ref(), &raw)
                            })
                            .transpose()?,
                    );
                }
                BranchGsiData::Rows(rows)
            }
        };
        Ok(BranchGsiReply {
            group: req.group,
            pin,
            data,
        })
    }
}

fn owner_window(
    snap: &volume::Snapshot,
    view: &View,
    query: &QueryReq,
    plan: &PreparedQuery<'_>,
    index: &GlobalSecondaryIndex,
    limit: usize,
    inherited: bool,
) -> Result<BranchGsiData> {
    let id = keys::deterministic_index_id(&index.name);
    let prefix = keys::gsi_pk_prefix(query.table_id, id, &plan.parsed.pk)?;
    let (start, end) = gsi_sk_bounds(&prefix, plan.parsed.sk.as_ref())?;
    let after = secondary_start_after(query, plan, id)?;
    let mut entries = Vec::with_capacity(limit);
    let mut exhausted = true;
    let mut push = |k: &[u8], live: bool| {
        if entries.len() == limit {
            exhausted = false;
            return Ok(false);
        }
        entries.push((k.to_vec(), live));
        Ok(true)
    };
    if inherited {
        // The index owner can merge its own delta directly at the fork.
        view.scan_merged_range(
            snap,
            &start,
            end.as_deref(),
            after,
            query.scan_index_forward,
            |k, _| push(k, true),
        )?;
    } else {
        branch::iter::scan_delta(
            snap,
            view,
            ScanRange {
                start_inclusive: &start,
                end_exclusive: end.as_deref(),
                after_exclusive: after,
                forward: query.scan_index_forward,
            },
            |k, v| push(k, v.is_some()),
        )?;
    }
    Ok(BranchGsiData::Delta { entries, exhausted })
}

struct Merge<'a> {
    engine: &'a TableEngine,
    route: &'a dyn GsiPage,
    dir: PartitionDirectorySnapshot,
    schema: &'a TableSchema,
    selector: &'a BranchSelector,
    pins: BTreeMap<ReplicaGroupId, BranchGsiPin>,
    index_group: ReplicaGroupId,
    index_id: u32,
}

impl Merge<'_> {
    fn call(&self, group: ReplicaGroupId, op: BranchGsiOp) -> Result<BranchGsiReply> {
        let req = BranchGsiRequest {
            table: self.schema.id,
            schema: self.schema.incarnation_fingerprint(),
            selector: self.selector.clone(),
            group,
            epoch: self.dir.epoch,
            op,
        };
        let reply = self.route.branch_call(&req, &|| {
            self.engine.read_branch_owner(&req, &self.dir, self.schema)
        })?;
        if reply.group != group || self.pins.get(&group).is_some_and(|pin| *pin != reply.pin) {
            return Err(stale());
        }
        Ok(reply)
    }

    fn capture(&mut self, forward: bool) -> Result<blake3::Hash> {
        let mut hash = blake3::Hasher::new();
        hash.update(self.selector.encode_envelope("")?.as_bytes())
            .update(&[u8::from(forward)])
            .update(&self.schema.incarnation_fingerprint().to_be_bytes())
            .update(&self.dir.epoch.to_be_bytes());
        for range in &self.dir.partitions {
            let group = range.group_id;
            if self.pins.contains_key(&group) {
                continue;
            }
            let reply = self.call(group, BranchGsiOp::Pin)?;
            if reply.data != BranchGsiData::Pin {
                return Err(incomplete());
            }
            let pin = reply.pin;
            if self
                .pins
                .values()
                .next()
                .is_some_and(|p| p.fork_ms != pin.fork_ms || p.created_ms != pin.created_ms)
            {
                return Err(stale());
            }
            self.pins.insert(group, pin);
        }
        for (group, pin) in &self.pins {
            hash.update(&group.0);
            for field in [pin.fork_ms, pin.created_ms, pin.base, pin.overlay] {
                hash.update(&field.to_be_bytes());
            }
        }
        Ok(hash.finalize())
    }

    fn verify(&self) -> Result<()> {
        for &group in self.pins.keys() {
            if self.call(group, BranchGsiOp::Pin)?.data != BranchGsiData::Pin {
                return Err(incomplete());
            }
        }
        self.route.revalidate()
    }

    fn rows(&self, batch: &[GsiCandidate]) -> Result<Vec<Option<Item>>> {
        let mut groups = BTreeMap::<_, Vec<usize>>::new();
        for (i, c) in batch.iter().enumerate() {
            groups
                .entry(GsiOwner::Base(&c.base).locate(&self.dir)?.group_id)
                .or_default()
                .push(i);
        }
        let mut result = vec![None; batch.len()];
        for (group, slots) in groups {
            let keys = slots.iter().map(|&i| batch[i].base.clone()).collect();
            let BranchGsiData::Rows(rows) = self.call(group, BranchGsiOp::Rows(keys))?.data else {
                return Err(incomplete());
            };
            if rows.len() != slots.len() {
                return Err(incomplete());
            }
            for (slot, row) in slots.into_iter().zip(rows) {
                if let Some(item) = &row
                    && TableKey::from_item(item, &self.schema.key_schema)?.encode_composite_key()?
                        != batch[slot].base.encode_composite_key()?
                {
                    return Err(incomplete());
                }
                result[slot] = row;
            }
        }
        Ok(result)
    }

    // A prefix of N entries from every owner covers the first N distinct
    // global keys. Discard lookahead, never resume at an owner's private tail.
    fn window(
        &self,
        query: &QueryReq,
        plan: &PreparedQuery<'_>,
        (start, end): (&[u8], Option<&[u8]>),
        limit: usize,
    ) -> Result<(BTreeMap<Vec<u8>, bool>, bool)> {
        let forward = query.scan_index_forward;
        let mut merged = BTreeMap::new();
        let mut more = false;
        let after = secondary_start_after(query, plan, self.index_id)?;
        let groups = std::iter::once(self.index_group)
            .chain(self.pins.keys().copied().filter(|g| *g != self.index_group));
        for group in groups {
            let op = BranchGsiOp::Delta {
                query: Box::new(query.clone()),
                limit,
            };
            let BranchGsiData::Delta { entries, exhausted } = self.call(group, op)?.data else {
                return Err(incomplete());
            };
            if entries.len() > limit || (!exhausted && entries.len() != limit) {
                return Err(incomplete());
            }
            more |= !exhausted;
            let mut previous = after;
            for (key, _) in &entries {
                let k = key.as_slice();
                if k < start
                    || end.is_some_and(|e| k >= e)
                    || previous.is_some_and(|prev| if forward { k <= prev } else { k >= prev })
                {
                    return Err(incomplete());
                }
                previous = Some(k);
                let (_, _, base) = keys::decode_gsi_key(query.table_id, self.index_id, k)?;
                if group != self.index_group
                    && GsiOwner::Base(&base).locate(&self.dir)?.group_id != group
                {
                    return Err(stale());
                }
            }
            for (key, live) in entries {
                merged.insert(key, live);
                if merged.len() > limit {
                    more = true;
                    let _ = if forward {
                        merged.pop_last()
                    } else {
                        merged.pop_first()
                    };
                }
            }
        }
        // Even a window of tombstones must advance the internal scan.
        Ok((merged, more))
    }
}

pub(in crate::engine) fn scan(
    engine: &TableEngine,
    selector: &BranchSelector,
    req: &QueryReq,
    plan: &PreparedQuery<'_>,
    index: &GlobalSecondaryIndex,
    page: &mut PageCollector<'_>,
) -> Result<()> {
    let owner = GsiOwner::Index(&index.name, &plan.parsed.pk);
    let route = engine.gsi_route(&plan.schema, owner)?;
    let dir = route.branch_directory(engine, req.table_id)?;
    dir.validate()?;
    let index_group = owner.locate(&dir)?.group_id;
    let index_id = keys::deterministic_index_id(&index.name);
    let mut merge = Merge {
        engine,
        route: route.as_ref(),
        dir,
        schema: &plan.schema,
        selector,
        pins: BTreeMap::new(),
        index_group,
        index_id,
    };
    let forward = req.scan_index_forward;
    let revision = merge.capture(forward)?;
    let mut query = req.clone();
    if let Some(cursor) = &mut query.exclusive_start_key {
        let Some(KeyScalar::Binary(bytes)) = &mut cursor.sk else {
            return Err(Error::InvalidArgument("invalid branch cursor".into()));
        };
        if !bytes.starts_with(revision.as_bytes()) {
            return Err(stale());
        }
        bytes.drain(..revision.as_bytes().len());
    }
    let prefix = keys::gsi_pk_prefix(req.table_id, index_id, &plan.parsed.pk)?;
    let (start, end) = gsi_sk_bounds(&prefix, plan.parsed.sk.as_ref())?;
    let limit = batch_size(&plan.schema).min(req.limit.saturating_add(1));
    let now_secs = (engine.now_ms)() / 1000;
    loop {
        let (window, more) = merge.window(&query, plan, (start.as_ref(), end.as_deref()), limit)?;
        let mut iter = window.into_iter();
        let mut batch = Vec::new();
        let mut tail = None;
        while let Some((key, live)) = if forward {
            iter.next()
        } else {
            iter.next_back()
        } {
            if live {
                let (pk, sk, base) = keys::decode_gsi_key(req.table_id, index_id, &key)?;
                batch.push(GsiCandidate {
                    index: TableKey { pk, sk },
                    base,
                });
            }
            tail = Some(key);
        }
        let rows = merge.rows(&batch)?;
        for (candidate, row) in batch.into_iter().zip(rows) {
            if let Some(row) = row
                && let Some(item) =
                    current_gsi_projection(&plan.schema, index, &candidate, row, now_secs)?
            {
                if !page.has_budget() {
                    return merge.verify();
                }
                page.accept_secondary(candidate.index.pk, item, |pk| {
                    let key = keys::gsi_key(
                        req.table_id,
                        index_id,
                        pk,
                        candidate.index.sk.as_ref(),
                        &candidate.base,
                    )?;
                    Ok([revision.as_bytes().as_slice(), &key].concat())
                })?;
            }
        }
        if !more || !page.has_budget() {
            break;
        }
        query.exclusive_start_key = Some(TableKey {
            pk: plan.parsed.pk.clone(),
            sk: Some(KeyScalar::Binary(tail.ok_or_else(incomplete)?)),
        });
    }
    merge.verify()
}
