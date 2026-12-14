//! Freeze the mandatory consumer and its source together. The materialized
//! prefix plus the unacknowledged CDC tail then form a deterministic cut,
//! including batches applied remotely but not yet acknowledged by their source.
use super::*;
use crate::engine::{
    cdc_gate::{GSI_CURSOR_META, has_async_gsi, read_u64_meta_snap, read_u64_meta_tx},
    codec::decode_lsi_value_with_limit,
    write_tx::TableWriteTx,
};
use crate::workers::gsi_applier::{collapse_gsi_ops, scan_cdc_after_snap};
use contracts::table::{
    SplitGsiAction as Action, SplitGsiReply as Reply, SplitGsiRequest as Request, SplitPosting,
};
use volume::Snapshot;

pub(crate) const STATE: &[u8] = b"gsi_split";
use contracts::table::SPLIT_GSI_PAGE as PAGE;
const INVALID: &str = "invalid GSI split watermark";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Idle,
    Frozen,
    Ready,
    Retiring,
    Installing,
    Aborting,
}

// A single CAS token for the entire transition, including cleanup pages.
struct State {
    epoch: u64,
    op: u64,
    next: u64,
    phase: Phase,
}

fn stale() -> Error {
    Error::conflict("GSI split generation changed")
}

impl State {
    fn load(snap: &Snapshot, id: TableId) -> Result<Self> {
        let Some(bytes) = snap.get(&keys::meta_key(id, STATE)?)? else {
            return Ok(Self {
                epoch: 0,
                op: 0,
                next: 0,
                phase: Phase::Idle,
            });
        };
        let [rest @ .., tag] = bytes.as_slice() else {
            return Err(Error::corruption(INVALID));
        };
        let mut r = model::binary::BinaryReader::new(rest, INVALID);
        let epoch = r.read_u64_be()?;
        let op = r.read_u64_be()?;
        let next = r.read_u64_be()?;
        if !r.remaining().is_empty() {
            return Err(Error::corruption(INVALID));
        }
        let phase = match tag {
            0 => Phase::Idle,
            1 => Phase::Frozen,
            2 => Phase::Ready,
            3 => Phase::Retiring,
            4 => Phase::Installing,
            5 => Phase::Aborting,
            _ => return Err(Error::corruption(INVALID)),
        };
        Ok(Self {
            epoch,
            op,
            next,
            phase,
        })
    }
    fn save(&self, tx: &mut TableWriteTx, id: TableId) -> Result<()> {
        let mut bytes = Vec::with_capacity(25);
        for n in [self.epoch, self.op, self.next] {
            bytes.extend_from_slice(&n.to_be_bytes());
        }
        bytes.push(self.phase as u8);
        tx.put(&keys::meta_key(id, STATE)?, &bytes)
    }
}

pub(crate) fn check_write(snap: &Snapshot, id: TableId) -> Result<()> {
    if State::load(snap, id)?.phase != Phase::Idle {
        return Err(stale());
    }
    Ok(())
}

pub(crate) fn check_epoch(snap: &Snapshot, id: TableId, epoch: u64) -> Result<()> {
    let s = State::load(snap, id)?;
    if matches!(s.phase, Phase::Retiring | Phase::Installing) || (s.epoch != 0 && s.epoch != epoch)
    {
        return Err(stale());
    }
    Ok(())
}

fn posting(schema: &TableSchema, key: Vec<u8>, value: Option<Vec<u8>>) -> Result<SplitPosting> {
    let prefix = keys::gsi_table_prefix(schema.id)?;
    let suffix = key.strip_prefix(prefix.as_slice()).ok_or_else(stale)?;
    let (bytes, _) = suffix.split_first_chunk::<4>().ok_or_else(stale)?;
    let id = u32::from_be_bytes(*bytes);
    let index = schema
        .gsis
        .iter()
        .find(|g| keys::deterministic_index_id(&g.name) == id)
        .ok_or_else(stale)?;
    let (pk, _, _) = keys::decode_gsi_key(schema.id, id, &key)?;
    Ok(SplitPosting {
        index: index.name.clone(),
        partition_key: pk.encode_order_key()?,
        key,
        value,
    })
}

fn cut(snap: &Snapshot, id: TableId) -> Result<Reply> {
    let cursor = read_u64_meta_snap(snap, id, GSI_CURSOR_META, INVALID)?;
    let high = read_u64_meta_snap(snap, id, b"cdc_seq", INVALID)?;
    if cursor > high {
        return Err(Error::corruption(INVALID));
    }
    Ok(Reply {
        cursor,
        high,
        ..Reply::default()
    })
}

impl TableEngine {
    pub fn split_gsi(&self, req: &Request) -> Result<Reply> {
        let id = req.table_id;
        id.validate()?;
        if req.op_id == 0 || req.epoch < 2 {
            return Err(stale());
        }
        let schema = self.get_table_schema(id)?;
        if !has_async_gsi(&schema) {
            return Err(stale());
        }
        if matches!(req.action, Action::Backfill { .. } | Action::Replay { .. }) {
            self.bridge.read_fence(id, None)?;
            let snap = self.store.snapshot()?;
            let s = State::load(&snap, id)?;
            if s.op != req.op_id
                || s.epoch != req.epoch - 1
                || !matches!(s.phase, Phase::Frozen | Phase::Ready)
            {
                return Err(stale());
            }
            let mut reply = cut(&snap, id)?;
            match &req.action {
                Action::Backfill { after } => {
                    let prefix = keys::gsi_table_prefix(id)?;
                    scan_snapshot_range(
                        &snap,
                        &prefix,
                        keys::prefix_end(&prefix).as_deref(),
                        after.as_deref(),
                        true,
                        |k, v| {
                            if reply.postings.len() == PAGE {
                                reply.more = true;
                                return Ok(false);
                            }
                            reply
                                .postings
                                .push(posting(&schema, k.to_vec(), Some(v.to_vec()))?);
                            Ok(true)
                        },
                    )?;
                }
                Action::Replay { after } => {
                    if *after < reply.cursor || *after >= reply.high {
                        return Err(stale());
                    }
                    let records =
                        scan_cdc_after_snap(&snap, self.slab_port().as_ref(), &schema, *after, 1)?;
                    if records.first().map(|r| r.sequence) != Some(*after + 1) {
                        return Err(Error::corruption("gap in split CDC"));
                    }
                    reply.cursor = *after + 1;
                    for (key, value) in collapse_gsi_ops(&schema, &records)? {
                        reply.postings.push(posting(&schema, key, value)?);
                    }
                }
                _ => unreachable!(),
            }
            return Ok(reply);
        }
        let ctx = WriteContext {
            table_id: id,
            kind: WriteOpKind::SplitSeal,
        };
        self.bridge.before_write(&ctx)?;
        let reply = self.execute_write_tx(id, &ctx, |tx| {
            let schema = self.get_table_schema_for_write(tx, id)?;
            if !has_async_gsi(&schema) {
                return Err(stale());
            }
            let snap = tx.snapshot_ref().ok_or(TableConflict::SnapshotReleased)?;
            let mut state = State::load(snap, id)?;
            let mut reply = Reply::default();
            if state.phase == Phase::Idle {
                if req.op_id == state.op
                    && matches!(req.action, Action::Publish)
                    && state.epoch == req.epoch
                {
                    return Ok(reply);
                }
                if req.op_id <= state.op && matches!(req.action, Action::Abort) {
                    return Ok(reply);
                }
                if req.op_id <= state.op
                    || !matches!(req.action, Action::Freeze | Action::Abort)
                    || (state.epoch != 0 && state.epoch != req.epoch - 1)
                {
                    return Err(stale());
                }
                Self::ensure_settled_prefix(snap, &keys::row_prefix(id)?)?;
                state = State {
                    epoch: req.epoch - 1,
                    op: req.op_id,
                    next: 0,
                    phase: Phase::Frozen,
                };
            }
            if state.op != req.op_id || state.epoch != req.epoch - 1 {
                return Err(stale());
            }
            let active = keys::gsi_table_prefix(id)?;
            let shadow = keys::split_gsi_prefix(id)?;
            match &req.action {
                Action::Freeze if matches!(state.phase, Phase::Frozen | Phase::Ready) => {
                    // Read the cut after the exclusive publication barrier closes.
                }
                Action::Stage { ordinal, postings }
                    if matches!(state.phase, Phase::Frozen | Phase::Ready) =>
                {
                    if *ordinal < state.next {
                        return Ok(reply);
                    }
                    if *ordinal != state.next
                        || state.phase != Phase::Frozen
                        || postings.is_empty()
                        || postings.len() > PAGE
                    {
                        return Err(stale());
                    }
                    for p in postings {
                        let checked = posting(&schema, p.key.clone(), None)?;
                        if checked.index != p.index || checked.partition_key != p.partition_key {
                            return Err(stale());
                        }
                        let key = [shadow.as_slice(), &p.key[active.len()..]].concat();
                        if let Some(v) = &p.value {
                            decode_lsi_value_with_limit(v, schema.max_item_bytes())?;
                            tx.put(&key, v)?;
                        } else {
                            tx.delete(&key)?;
                        }
                    }
                    state.next += 1;
                }
                Action::Ready { pages }
                    if matches!(state.phase, Phase::Frozen | Phase::Ready)
                        && *pages == state.next =>
                {
                    state.phase = Phase::Ready
                }
                Action::Publish | Action::Abort => {
                    let abort = req.action == Action::Abort;
                    state.phase = match (abort, state.phase) {
                        (true, Phase::Frozen | Phase::Ready | Phase::Aborting) => Phase::Aborting,
                        (false, Phase::Ready | Phase::Retiring) => Phase::Retiring,
                        (false, Phase::Installing) => Phase::Installing,
                        _ => return Err(stale()),
                    };
                    let prefix = if state.phase == Phase::Retiring {
                        &active
                    } else {
                        &shadow
                    };
                    let page = snap.scan_prefix(prefix, None, PAGE)?;
                    if page.entries.is_empty() {
                        if state.phase == Phase::Retiring {
                            state.phase = Phase::Installing;
                            reply.more = true;
                        } else {
                            if !abort {
                                let high = read_u64_meta_tx(tx, id, b"cdc_seq", INVALID)?;
                                tx.put(&keys::meta_key(id, GSI_CURSOR_META)?, &high.to_be_bytes())?;
                                state.epoch = req.epoch;
                            } else {
                                let fence = load_split_state_tx(tx, id)?;
                                if matches!(
                                    fence.role,
                                    SplitSealRole::TargetComplete | SplitSealRole::TargetAbort
                                ) && (fence.owner_token == req.op_id
                                    || fence.retired_op_watermark == req.op_id)
                                {
                                    // An unpublished target may sit out several epochs before reuse.
                                    state.epoch = 0;
                                }
                            }
                            state.phase = Phase::Idle;
                            state.next = 0;
                        }
                    } else {
                        for (key, value) in &page.entries {
                            if state.phase == Phase::Installing {
                                let dest = [active.as_slice(), &key[shadow.len()..]].concat();
                                tx.put(&dest, value)?;
                            }
                            tx.delete(key)?;
                        }
                        state.next += 1;
                        reply.more = true;
                    }
                }
                _ => return Err(stale()),
            }
            state.save(tx, id)?;
            Ok(reply)
        })?;
        self.bridge.after_commit(&ctx, self.store.generation()?)?;
        if req.action == Action::Freeze {
            let snap = self.store.snapshot()?;
            let state = State::load(&snap, id)?;
            if state.op != req.op_id || !matches!(state.phase, Phase::Frozen | Phase::Ready) {
                return Err(stale());
            }
            return cut(&snap, id);
        }
        Ok(reply)
    }
}
