#![forbid(unsafe_code)]
//! Secondary index (`LSI` and `GSI`) cursor start resolution, snapshot query execution,
//! and distributed branch GSI merge/owner operations.

use super::{PageCollector, PreparedQuery, ResolvedIndex, gsi_sk_bounds, lsi_sk_bounds};
use crate::{
    engine::{
        TableEngine,
        branch_view::ReadView,
        codec::{SplitFenceState, decode_row_with_limit},
        projection::{
            GsiOwner, GsiPage, check_split_range, current_gsi_projection, index_projection_names,
            load_split_state_snapshot, resolve_lsi_value, validate_key_against_schema,
        },
        store_io::scan_snapshot_range,
    },
    keys,
};
use branch::{ScanRange, View};
use contracts::{
    branch::BranchSelector,
    slab::SlabPort,
    table::{
        BatchGetReq, BatchGetTableKeys, BranchGsiData, BranchGsiOp, BranchGsiPin, BranchGsiReply,
        BranchGsiRequest, GlobalSecondaryIndex, Item, KeyScalar, LocalSecondaryIndex,
        MAX_BATCH_GET_ITEMS, MAX_WIRE_FRAME_BYTES, PartitionDirectorySnapshot, PartitionRange,
        QueryReq, QueryResp, QuerySelection, ReplicaGroupId, TableId, TableKey, TablePort,
        TableSchema,
    },
};
use model::{Error, Result};
use std::collections::BTreeMap;
use volume::Snapshot;

fn stale() -> Error {
    Error::conflict("branch GSI fork, revision or placement changed")
}

fn incomplete() -> Error {
    Error::corruption("incomplete or invalid branch GSI owner response")
}

fn gsi_range_bounds(
    table_id: TableId,
    gsi: &GlobalSecondaryIndex,
    prepared: &PreparedQuery<'_>,
) -> Result<(u32, Vec<u8>, Option<Vec<u8>>)> {
    let id = keys::deterministic_index_id(&gsi.name);
    let prefix = keys::gsi_pk_prefix(table_id, id, &prepared.parsed.pk)?;
    let (start, end) = gsi_sk_bounds(&prefix, prepared.parsed.sk.as_ref())?;
    Ok((id, start.into_owned(), end))
}

fn read_local_base_row(
    snap: &Snapshot,
    view: &ReadView,
    slab: &dyn SlabPort,
    schema: &TableSchema,
    split: &SplitFenceState,
    key: &TableKey,
) -> Result<Option<Item>> {
    check_split_range(split, schema.id, &key.pk)?;
    view.with_live_row(snap, &keys::row_key(schema.id, key)?, |raw| {
        decode_row_with_limit(slab, raw, schema.max_item_bytes())
    })
}

// Both snapshot and overlay scans exclude the exact physical entry in either direction.
fn secondary_start_after<'a>(
    req: &'a QueryReq,
    prepared: &PreparedQuery<'_>,
    index_id: u32,
) -> Result<Option<&'a [u8]>> {
    let Some(cursor) = &req.exclusive_start_key else {
        return Ok(None);
    };
    let invalid = || Error::InvalidArgument("invalid secondary continuation key".into());
    let Some(KeyScalar::Binary(position)) = &cursor.sk else {
        return Err(invalid());
    };
    if !cursor.pk.eq_canonical(&prepared.parsed.pk)? {
        return Err(invalid());
    }
    let base = match prepared.index() {
        ResolvedIndex::Lsi(lsi) => {
            let (pk, sk, base_sk) =
                keys::decode_lsi_key(req.table_id, index_id, position).map_err(|_| invalid())?;
            if !pk.eq_canonical(&cursor.pk)? || sk.kind() != lsi.sort_key.kind {
                return Err(invalid());
            }
            TableKey {
                pk: cursor.pk.clone(),
                sk: Some(sk),
            }
            .validate()?;
            TableKey {
                pk,
                sk: Some(base_sk),
            }
        }
        ResolvedIndex::Gsi(gsi) => {
            let candidate =
                GsiCandidate::decode(req.table_id, index_id, position).map_err(|_| invalid())?;
            if !candidate.index.pk.eq_canonical(&cursor.pk)? {
                return Err(invalid());
            }
            validate_key_against_schema(&candidate.index, &gsi.key_schema)?;
            candidate.base
        }
        ResolvedIndex::Primary => return Err(invalid()),
    };
    validate_key_against_schema(&base, &prepared.schema.key_schema)?;
    Ok(Some(position))
}

pub(super) fn execute_lsi_query(
    snap: &Snapshot,
    view: &ReadView,
    slab: &dyn SlabPort,
    req: &QueryReq,
    prepared: &PreparedQuery<'_>,
    lsi: &LocalSecondaryIndex,
) -> Result<QueryResp> {
    let lsi_id = keys::deterministic_index_id(&lsi.name);
    let prefix = keys::lsi_pk_prefix(req.table_id, lsi_id, &prepared.parsed.pk)?;
    let (range_start, range_end) = lsi_sk_bounds(&prefix, prepared.parsed.sk.as_ref())?;
    let start_after = secondary_start_after(req, prepared, lsi_id)?;
    let max_item_bytes = prepared.schema.max_item_bytes();
    let mut page = PageCollector::new(req.limit, prepared.filter.as_ref(), prepared.proj.as_ref());

    let expand = match &req.selection {
        QuerySelection::Declared => false,
        QuerySelection::All => true,
        QuerySelection::Specific(_) => {
            index_projection_names(&prepared.schema, &[&lsi.sort_key.name], &lsi.projection)
                .is_some_and(|names| {
                    prepared
                        .proj
                        .as_ref()
                        .is_some_and(|p| p.roots().any(|root| !names.contains(root)))
                })
        }
    };

    view.scan_range(
        snap,
        &range_start,
        range_end.as_deref(),
        start_after,
        req.scan_index_forward,
        |k, v| {
            let (row_pk, _, base_sk) = keys::decode_lsi_key(req.table_id, lsi_id, k)?;
            let base_key = TableKey {
                pk: row_pk,
                sk: Some(base_sk),
            };
            let row_key = keys::row_key(req.table_id, &base_key)?;
            Ok(view
                .with_live_row(snap, &row_key, |raw| {
                    if !page.has_budget() {
                        return Ok(false);
                    }
                    if let Some(item) = resolve_lsi_value(
                        &prepared.schema,
                        lsi,
                        v,
                        expand,
                        || decode_row_with_limit(slab, raw, max_item_bytes),
                        |image| page.evaluate_secondary(base_key.pk, image, |_| Ok(k.to_vec())),
                    )? {
                        page.push(item);
                    }
                    Ok(true)
                })?
                .unwrap_or(true))
        },
    )?;

    Ok(page.into_query_resp())
}

pub(super) fn execute_gsi_query(
    snap: &Snapshot,
    engine: &TableEngine,
    req: &QueryReq,
    prepared: &PreparedQuery<'_>,
    gsi: &GlobalSecondaryIndex,
    route: &GsiPage<'_>,
    page: &mut PageCollector<'_>,
) -> Result<()> {
    let (gsi_id, range_start, range_end) = gsi_range_bounds(req.table_id, gsi, prepared)?;
    let start_after = secondary_start_after(req, prepared, gsi_id)?;
    let schema = &prepared.schema;
    let now_secs = (engine.now_ms)() / 1000;
    if schema.has_async_gsi() {
        crate::engine::split::gsi::check_epoch(snap, schema.id, route.dir.epoch)?;
    }
    let split = load_split_state_snapshot(snap, schema.id)?;
    let slab = engine.slab_port().as_ref();

    let batch_size = gsi_batch_size(schema).min(req.limit.max(1));
    let mut candidates = Vec::with_capacity(batch_size);
    let mut consume = |batch: &mut Vec<GsiCandidate>| {
        route.hydrate(batch, |range, group| {
            if let Some(router) = route.router
                && let Some(peer) = router.remote(range)?
            {
                return fetch_owner(peer.as_ref(), schema, group);
            }
            for c in group {
                c.row = read_local_base_row(snap, &ReadView::Main, slab, schema, &split, &c.base)?;
            }
            Ok(())
        })?;
        page.accept_gsi(schema, gsi, batch, now_secs, None)
    };
    scan_snapshot_range(
        snap,
        &range_start,
        range_end.as_deref(),
        start_after,
        req.scan_index_forward,
        |k, _| {
            candidates.push(GsiCandidate::decode(req.table_id, gsi_id, k)?);
            Ok(candidates.len() < batch_size || consume(&mut candidates)?)
        },
    )?;
    if !candidates.is_empty() {
        consume(&mut candidates)?;
    }
    route.revalidate()
}

// Reserve room for framing even when every owner row is at the schema limit.
fn gsi_batch_size(schema: &TableSchema) -> usize {
    (MAX_WIRE_FRAME_BYTES / 2 / schema.max_item_bytes()).clamp(1, MAX_BATCH_GET_ITEMS)
}

struct GsiCandidate {
    index: TableKey,
    base: TableKey,
    row: Option<Item>,
}

impl GsiCandidate {
    fn decode(table: TableId, id: u32, key: &[u8]) -> Result<Self> {
        let (pk, sk, base) = keys::decode_gsi_key(table, id, key)?;
        Ok(Self {
            index: TableKey { pk, sk },
            base,
            row: None,
        })
    }
}

impl GsiPage<'_> {
    // Owners fill slots in place. The scanner's order never changes.
    fn hydrate(
        &self,
        batch: &mut [GsiCandidate],
        mut read: impl FnMut(&PartitionRange, Vec<&mut GsiCandidate>) -> Result<()>,
    ) -> Result<()> {
        let mut groups = BTreeMap::new();
        for c in batch {
            let range = GsiOwner::Base(&c.base).locate(&self.dir)?;
            groups
                .entry(range.group_id)
                .or_insert_with(|| (range, Vec::new()))
                .1
                .push(c);
        }
        for (range, group) in groups.into_values() {
            read(range, group)?;
        }
        Ok(())
    }
}

impl PageCollector<'_> {
    fn accept_gsi(
        &mut self,
        schema: &TableSchema,
        gsi: &GlobalSecondaryIndex,
        batch: &mut Vec<GsiCandidate>,
        now: u64,
        revision: Option<blake3::Hash>,
    ) -> Result<bool> {
        for c in batch.drain(..) {
            if let Some(row) = c.row
                && let Some(item) = current_gsi_projection(schema, gsi, &c.index, row, now)?
            {
                if !self.has_budget() {
                    return Ok(false);
                }
                self.accept_secondary(c.index.pk, item, |pk| {
                    let key = keys::gsi_key(
                        schema.id,
                        keys::deterministic_index_id(&gsi.name),
                        pk,
                        c.index.sk.as_ref(),
                        &c.base,
                    )?;
                    Ok(match revision {
                        Some(hash) => [hash.as_bytes().as_slice(), &key].concat(),
                        None => key,
                    })
                })?;
            }
        }
        Ok(true)
    }
}

fn fetch_owner(
    peer: &dyn TablePort,
    schema: &TableSchema,
    group: Vec<&mut GsiCandidate>,
) -> Result<()> {
    // Stale entries can share a base key. Request it once and fill every slot.
    let mut positions = BTreeMap::<_, Vec<_>>::new();
    let mut keys = Vec::new();
    for c in group {
        let slots = positions.entry(c.base.encode_composite_key()?).or_default();
        if slots.is_empty() {
            keys.push(c.base.clone());
        }
        slots.push(&mut c.row);
    }
    let request = BatchGetReq {
        page_bytes: None,
        tables: vec![BatchGetTableKeys {
            table_id: schema.id,
            keys,
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        }],
    };
    let mut reply = peer
        .with_schema_fences(&[(schema.id, schema.incarnation_fingerprint())])
        .ok_or_else(|| Error::conflict("GSI owner cannot enforce schema fence"))?
        .batch_get(&request)?;
    let Some(table) = reply
        .tables
        .pop()
        .filter(|t| t.table_id == schema.id && reply.tables.is_empty())
    else {
        return Err(Error::corruption("unexpected GSI BatchGet response table"));
    };
    if !table.unprocessed_keys.is_empty() {
        return Err(Error::resource_exhausted(
            "GSI owner deferred keys, retry the page",
        ));
    }
    for item in table.items {
        let key = TableKey::from_item(&item, &schema.key_schema)?.encode_composite_key()?;
        let mut slots = positions
            .remove(&key)
            .ok_or_else(|| Error::corruption("unexpected GSI BatchGet response key"))?;
        if let Some((last, others)) = slots.split_last_mut() {
            for slot in others {
                **slot = Some(item.clone());
            }
            **last = Some(item);
        }
    }
    Ok(())
}

// --- Branch GSI owner RPC & distributed merge scan ---

fn branch_pin(snap: &Snapshot, view: &View, selector: &BranchSelector) -> Result<BranchGsiPin> {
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

impl TableEngine {
    /// One non-recursive owner operation. Fence the primary before opening
    /// the exact snapshot that supplies both the data and its revision.
    pub fn branch_gsi_owner(&self, req: &BranchGsiRequest) -> Result<BranchGsiReply> {
        let schema = self.get_table_schema(req.table)?;
        let route = self.gsi_route(&schema, GsiOwner::Group(req.group), false)?;
        let directory = &route.dir;
        GsiOwner::Group(req.group).locate(directory)?;
        let reply = self.read_branch_owner(req, directory, &schema)?;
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
        let pin = branch_pin(&snap, &view, &req.selector)?;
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
                if keys.is_empty() || keys.len() > gsi_batch_size(schema) {
                    return Err(incomplete());
                }
                let split = load_split_state_snapshot(&snap, schema.id)?;
                let read_view = ReadView::Branch(view);
                let slab = self.slab_port().as_ref();
                let mut rows = Vec::with_capacity(keys.len());
                for key in keys {
                    if GsiOwner::Base(key).locate(dir)?.group_id != req.group {
                        return Err(stale());
                    }
                    rows.push(read_local_base_row(
                        &snap, &read_view, slab, schema, &split, key,
                    )?);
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
    snap: &Snapshot,
    view: &View,
    query: &QueryReq,
    plan: &PreparedQuery<'_>,
    index: &GlobalSecondaryIndex,
    limit: usize,
    inherited: bool,
) -> Result<BranchGsiData> {
    let (id, start, end) = gsi_range_bounds(query.table_id, index, plan)?;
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

struct BranchGsiMerge<'a> {
    engine: &'a TableEngine,
    route: &'a GsiPage<'a>,
    schema: &'a TableSchema,
    selector: &'a BranchSelector,
    pins: BTreeMap<ReplicaGroupId, (&'a PartitionRange, BranchGsiPin)>,
    index_owner: &'a PartitionRange,
    index_id: u32,
}

impl BranchGsiMerge<'_> {
    fn call(&self, range: &PartitionRange, op: BranchGsiOp) -> Result<BranchGsiReply> {
        let group = range.group_id;
        let pin = self.pins.get(&group);
        let req = BranchGsiRequest {
            table: self.schema.id,
            schema: self.schema.incarnation_fingerprint(),
            selector: self.selector.clone(),
            group,
            epoch: self.route.dir.epoch,
            op,
        };
        let local = || {
            self.engine
                .read_branch_owner(&req, &self.route.dir, self.schema)
        };
        let reply = match self.route.router {
            Some(router) => {
                router.branch_call(pin.map_or(range, |(first, _)| *first), &req, &local)?
            }
            None => local()?,
        };
        if reply.group != group || pin.is_some_and(|(_, pin)| *pin != reply.pin) {
            return Err(stale());
        }
        Ok(reply)
    }

    fn capture(&mut self, forward: bool) -> Result<blake3::Hash> {
        let mut hash = blake3::Hasher::new();
        hash.update(self.selector.encode_envelope("")?.as_bytes())
            .update(&[u8::from(forward)])
            .update(&self.schema.incarnation_fingerprint().to_be_bytes())
            .update(&self.route.dir.epoch.to_be_bytes());
        for range in &self.route.dir.partitions {
            let group = range.group_id;
            if self.pins.contains_key(&group) {
                continue;
            }
            let reply = self.call(range, BranchGsiOp::Pin)?;
            if reply.data != BranchGsiData::Pin {
                return Err(incomplete());
            }
            let pin = reply.pin;
            if self
                .pins
                .values()
                .next()
                .is_some_and(|(_, p)| p.fork_ms != pin.fork_ms || p.created_ms != pin.created_ms)
            {
                return Err(stale());
            }
            self.pins.insert(group, (range, pin));
        }
        for (group, (_, pin)) in &self.pins {
            hash.update(&group.0);
            for field in [pin.fork_ms, pin.created_ms, pin.base, pin.overlay] {
                hash.update(&field.to_be_bytes());
            }
        }
        Ok(hash.finalize())
    }

    fn verify(&self) -> Result<()> {
        for (range, _) in self.pins.values() {
            if self.call(range, BranchGsiOp::Pin)?.data != BranchGsiData::Pin {
                return Err(incomplete());
            }
        }
        self.route.revalidate()
    }

    fn rows(&self, batch: &mut [GsiCandidate]) -> Result<()> {
        self.route.hydrate(batch, |range, group| {
            let keys = group.iter().map(|c| c.base.clone()).collect();
            let BranchGsiData::Rows(rows) = self.call(range, BranchGsiOp::Rows(keys))?.data else {
                return Err(incomplete());
            };
            if rows.len() != group.len() {
                return Err(incomplete());
            }
            for (c, row) in group.into_iter().zip(rows) {
                if let Some(item) = &row
                    && TableKey::from_item(item, &self.schema.key_schema)?.encode_composite_key()?
                        != c.base.encode_composite_key()?
                {
                    return Err(incomplete());
                }
                c.row = row;
            }
            Ok(())
        })
    }

    // A prefix of N entries from every owner covers the first N distinct
    // global keys. Discard lookahead, never resume at an owner's private tail.
    fn window(
        &self,
        query: &QueryReq,
        plan: &PreparedQuery<'_>,
        (start, end): (&[u8], Option<&[u8]>),
        limit: usize,
        batch: &mut Vec<GsiCandidate>,
    ) -> Result<Option<TableKey>> {
        let forward = query.scan_index_forward;
        let mut merged = BTreeMap::new();
        let mut more = false;
        let after = secondary_start_after(query, plan, self.index_id)?;
        let owners = std::iter::once(self.index_owner).chain(
            self.pins
                .values()
                .map(|(range, _)| *range)
                .filter(|r| r.group_id != self.index_owner.group_id),
        );
        for range in owners {
            let group = range.group_id;
            let op = BranchGsiOp::Delta {
                query: Box::new(query.clone()),
                limit,
            };
            let BranchGsiData::Delta { entries, exhausted } = self.call(range, op)?.data else {
                return Err(incomplete());
            };
            if entries.len() > limit || (!exhausted && entries.len() != limit) {
                return Err(incomplete());
            }
            more |= !exhausted;
            let mut previous = after;
            for (key, live) in &entries {
                let k = key.as_slice();
                if k < start
                    || end.is_some_and(|e| k >= e)
                    || previous.is_some_and(|prev| if forward { k <= prev } else { k >= prev })
                {
                    return Err(incomplete());
                }
                previous = Some(k);
                let c = GsiCandidate::decode(query.table_id, self.index_id, k)?;
                if group != self.index_owner.group_id
                    && GsiOwner::Base(&c.base).locate(&self.route.dir)?.group_id != group
                {
                    return Err(stale());
                }
                merged.insert(key.clone(), live.then_some(c));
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
        let mut entries = merged.into_iter();
        let mut tail = None;
        while let Some((key, candidate)) = if forward {
            entries.next()
        } else {
            entries.next_back()
        } {
            batch.extend(candidate);
            // Even a window of tombstones must advance the internal scan.
            tail = Some(key);
        }
        self.rows(batch)?;
        if !more {
            return Ok(None);
        }
        Ok(Some(TableKey {
            pk: plan.parsed.pk.clone(),
            sk: Some(KeyScalar::Binary(tail.ok_or_else(incomplete)?)),
        }))
    }
}

pub(super) fn execute_branch_gsi_query(
    engine: &TableEngine,
    selector: &BranchSelector,
    req: &QueryReq,
    plan: &PreparedQuery<'_>,
    index: &GlobalSecondaryIndex,
    route: &GsiPage<'_>,
    page: &mut PageCollector<'_>,
) -> Result<()> {
    let dir = &route.dir;
    dir.validate()?;
    let index_owner = GsiOwner::Index(&index.name, &plan.parsed.pk).locate(dir)?;
    let (index_id, start, end) = gsi_range_bounds(req.table_id, index, plan)?;
    let mut merge = BranchGsiMerge {
        engine,
        route,
        schema: &plan.schema,
        selector,
        pins: BTreeMap::new(),
        index_owner,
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
    let limit = gsi_batch_size(&plan.schema).min(req.limit.saturating_add(1));
    let now_secs = (engine.now_ms)() / 1000;
    let mut batch = Vec::with_capacity(limit);
    loop {
        let next = merge.window(&query, plan, (&start, end.as_deref()), limit, &mut batch)?;
        if !page.accept_gsi(&plan.schema, index, &mut batch, now_secs, Some(revision))?
            || next.is_none()
            || !page.has_budget()
        {
            break;
        }
        query.exclusive_start_key = next;
    }
    merge.verify()
}
