//! Bounded multi-frame full-resync pagination and reassembly for 100k-node topologies.
//!
//! Splits a large [`ClusterMapEpoch`] inside [`WatchTopologyDeltaReply`] into bounded
//! `<= MAX_CTRL_FRAME_BYTES` (8 MiB) binary frames addressed by [`SnapshotResyncCursor`],
//! and reassembles them fail-closed on the receiver.

use super::{CTRL_WIRE_CONFIG, encode_watch_reply_sealed, topology_delta_encoded_len};
use crate::{
    binary_serde::encoded_len,
    controller::{
        ClusterMapEpoch, MAX_CTRL_AGENTS_PER_FRAME, MAX_CTRL_FRAME_BYTES,
        MAX_CTRL_GROUPS_PER_FRAME, MAX_CTRL_UNAVAILABLE_PER_FRAME, MAX_FULL_RESYNC_RECORDS,
        SnapshotResyncCursor, WatchTopologyDeltaReply,
    },
};
use model::{Error, Result};
use serde::Serialize;

/// Fixed binary frame overhead for a `WatchTopologyDeltaReply` carrying a `ClusterMapEpoch`
/// page and optional `SnapshotResyncCursor`:
/// - `seal_versioned_frame`: 6B magic + 2B version + 32B BLAKE3 trailer = 40B
/// - reply header: 1B flags + 8B revision + 8B epoch + 16B leader_id + 2B leader_addr len = 35B
/// - `ClusterMapEpoch` fixed fields: 24B (epoch/revision/min_term) + 12B (3x u32 counts) + up to 17B (decision group) = 53B
/// - `SnapshotResyncCursor`: 20B (revision + 3x u32 offsets)
const FULL_RESYNC_PAGE_FIXED_OVERHEAD: usize = 40 + 35 + 53 + 20;

fn take_fitting<T: Serialize>(
    items: &[T],
    start: usize,
    max_count: usize,
    remaining_bytes: &mut usize,
) -> Result<usize> {
    let mut next = start;
    for item in items[start..].iter().take(max_count) {
        let len = encoded_len(item, CTRL_WIRE_CONFIG)?;
        if len > *remaining_bytes {
            break;
        }
        *remaining_bytes -= len;
        next += 1;
    }
    Ok(next)
}

/// Encode one bounded `<= MAX_CTRL_FRAME_BYTES` page of a full-resync [`WatchTopologyDeltaReply`].
///
/// Starting from `cursor` (`None` for the first page), packs as many agents, replica groups, and
/// unavailable replica IDs from `reply.full_snapshot` as fit within both [`MAX_CTRL_FRAME_BYTES`]
/// and the per-frame record caps. Returns `(encoded_frame, next_cursor)` where `next_cursor` is
/// `None` once the final page has been emitted.
pub fn encode_full_resync_page(
    reply: &WatchTopologyDeltaReply,
    cursor: Option<SnapshotResyncCursor>,
) -> Result<(Vec<u8>, Option<SnapshotResyncCursor>)> {
    let snapshot = reply.full_snapshot.as_ref().ok_or_else(|| {
        Error::InvalidArgument("encode_full_resync_page requires full_snapshot".into())
    })?;
    if snapshot.revision != reply.revision {
        return Err(Error::InvalidArgument(
            "full_snapshot revision must match WatchTopologyDeltaReply revision".into(),
        ));
    }
    let (agents, groups, unavail) = (
        &snapshot.agents,
        &snapshot.replica_groups,
        &snapshot.unavailable_replicas,
    );
    if agents.len() > MAX_FULL_RESYNC_RECORDS
        || groups.len() > MAX_FULL_RESYNC_RECORDS
        || unavail.len() > MAX_FULL_RESYNC_RECORDS
    {
        return Err(Error::InvalidArgument(
            "full_snapshot record count exceeds MAX_FULL_RESYNC_RECORDS".into(),
        ));
    }
    let start = cursor.unwrap_or(SnapshotResyncCursor {
        snapshot_revision: snapshot.revision,
        ..Default::default()
    });
    start.validate()?;
    if start.snapshot_revision != snapshot.revision {
        return Err(Error::InvalidArgument(
            "snapshot resync cursor revision does not match full_snapshot".into(),
        ));
    }
    let (a_start, g_start, u_start) = (
        start.agent_offset as usize,
        start.group_offset as usize,
        start.unavailable_offset as usize,
    );
    if a_start > agents.len() || g_start > groups.len() || u_start > unavail.len() {
        return Err(Error::InvalidArgument(
            "snapshot resync cursor offset exceeds snapshot length".into(),
        ));
    }

    let page_delta = (a_start == 0 && g_start == 0 && u_start == 0)
        .then_some(reply.delta.as_ref())
        .flatten();
    let delta_bytes = page_delta
        .map(topology_delta_encoded_len)
        .transpose()?
        .unwrap_or(0);
    let features_bytes = reply.active_features.as_deref().map_or(0, |fs| {
        fs.iter()
            .fold(1usize, |n, f| n.saturating_add(2).saturating_add(f.len()))
    });
    let base_bytes = FULL_RESYNC_PAGE_FIXED_OVERHEAD
        .saturating_add(reply.leader_addr.len())
        .saturating_add(features_bytes)
        .saturating_add(delta_bytes);
    if base_bytes > MAX_CTRL_FRAME_BYTES {
        return Err(Error::InvalidArgument(
            "full-resync page header and delta exceed MAX_CTRL_FRAME_BYTES".into(),
        ));
    }
    let mut rem = MAX_CTRL_FRAME_BYTES - base_bytes;
    let a_end = take_fitting(agents, a_start, MAX_CTRL_AGENTS_PER_FRAME, &mut rem)?;
    let g_end = if a_end == agents.len() {
        take_fitting(groups, g_start, MAX_CTRL_GROUPS_PER_FRAME, &mut rem)?
    } else {
        g_start
    };
    let u_take = if a_end == agents.len() && g_end == groups.len() {
        (unavail.len() - u_start)
            .min(MAX_CTRL_UNAVAILABLE_PER_FRAME)
            .min(rem / 16)
    } else {
        0
    };
    let u_end = u_start + u_take;
    rem -= u_take * 16;

    let has_more = a_end < agents.len() || g_end < groups.len() || u_end < unavail.len();
    if has_more && (a_end, g_end, u_end) == (a_start, g_start, u_start) {
        return Err(Error::InvalidArgument(
            "single full-resync record exceeds MAX_CTRL_FRAME_BYTES budget".into(),
        ));
    }
    let next_cursor = has_more.then_some(SnapshotResyncCursor {
        snapshot_revision: snapshot.revision,
        agent_offset: a_end as u32,
        group_offset: g_end as u32,
        unavailable_offset: u_end as u32,
    });
    let frame = encode_watch_reply_sealed(
        reply,
        page_delta,
        Some((
            snapshot,
            &agents[a_start..a_end],
            &groups[g_start..g_end],
            &unavail[u_start..u_end],
        )),
        next_cursor,
        (MAX_CTRL_FRAME_BYTES - rem).saturating_sub(40),
    )?;
    Ok((frame, next_cursor))
}

/// Fail-closed receiver-side reassembler for paginated multi-frame [`ClusterMapEpoch`] resyncs.
#[derive(Clone, Debug, Default)]
pub struct FullResyncAssembler {
    assembled: Option<ClusterMapEpoch>,
}

impl FullResyncAssembler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed one decoded [`WatchTopologyDeltaReply`] page.
    ///
    /// Returns `Ok(None)` when additional pages remain (caller should request the reply's
    /// `next_snapshot_cursor`), or `Ok(Some(ClusterMapEpoch))` once the final page completes the
    /// snapshot. Only a standalone empty snapshot may finish with zero records; every continuation
    /// or nonterminal page must advance at least one record and stay below the record cap when
    /// requesting another page. Fails closed with [`Error::Corruption`] on revision/epoch drift,
    /// zero progress, cursor mismatch, or total records exceeding [`MAX_FULL_RESYNC_RECORDS`].
    pub fn push_reply(
        &mut self,
        reply: WatchTopologyDeltaReply,
    ) -> Result<Option<ClusterMapEpoch>> {
        let page = reply.full_snapshot.ok_or_else(|| {
            Error::Corruption("full-resync reply missing full_snapshot page".into())
        })?;
        if page.revision != reply.revision {
            return Err(Error::Corruption(
                "full-resync page revision does not match reply revision".into(),
            ));
        }

        if let Some(existing) = &self.assembled
            && (existing.revision != page.revision
                || existing.epoch != page.epoch
                || existing.min_term != page.min_term
                || existing.decision_group != page.decision_group)
        {
            return Err(Error::Corruption(
                "full-resync page metadata drifted across pages".into(),
            ));
        }
        let (base_agents, base_groups, base_unavailable) =
            self.assembled.as_ref().map_or((0, 0, 0), |e| {
                (
                    e.agents.len(),
                    e.replica_groups.len(),
                    e.unavailable_replicas.len(),
                )
            });

        let next_agents = base_agents.saturating_add(page.agents.len());
        let next_groups = base_groups.saturating_add(page.replica_groups.len());
        let next_unavailable = base_unavailable.saturating_add(page.unavailable_replicas.len());
        if next_agents > MAX_FULL_RESYNC_RECORDS
            || next_groups > MAX_FULL_RESYNC_RECORDS
            || next_unavailable > MAX_FULL_RESYNC_RECORDS
        {
            return Err(Error::Corruption(
                "full-resync assembled record count exceeds MAX_FULL_RESYNC_RECORDS".into(),
            ));
        }

        let progressed = !page.agents.is_empty()
            || !page.replica_groups.is_empty()
            || !page.unavailable_replicas.is_empty();
        if !progressed && (self.assembled.is_some() || reply.next_snapshot_cursor.is_some()) {
            return Err(Error::Corruption(
                "full-resync page made no forward progress".into(),
            ));
        }

        if let Some(next_cursor) = reply.next_snapshot_cursor {
            if next_cursor.snapshot_revision != page.revision
                || (next_cursor.agent_offset as usize) != next_agents
                || (next_cursor.group_offset as usize) != next_groups
                || (next_cursor.unavailable_offset as usize) != next_unavailable
            {
                return Err(Error::Corruption(
                    "full-resync next_snapshot_cursor does not match accumulated counts".into(),
                ));
            }
            if next_agents == MAX_FULL_RESYNC_RECORDS
                && next_groups == MAX_FULL_RESYNC_RECORDS
                && next_unavailable == MAX_FULL_RESYNC_RECORDS
            {
                return Err(Error::Corruption(
                    "full-resync continuation requested at MAX_FULL_RESYNC_RECORDS cap".into(),
                ));
            }
        }

        let target = self.assembled.get_or_insert_with(|| ClusterMapEpoch {
            epoch: page.epoch,
            revision: page.revision,
            min_term: page.min_term,
            decision_group: page.decision_group,
            ..Default::default()
        });
        target.agents.extend(page.agents);
        target.replica_groups.extend(page.replica_groups);
        target
            .unavailable_replicas
            .extend(page.unavailable_replicas);

        if reply.next_snapshot_cursor.is_some() {
            return Ok(None);
        }

        Ok(self.assembled.take())
    }
}
