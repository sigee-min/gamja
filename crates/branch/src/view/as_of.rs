#![forbid(unsafe_code)]
//! Resolve time-travel selectors against one immutable snapshot.

use crate::keys;
use contracts::branch::AsOfPoint;
use model::{Error, Result};
use volume::Snapshot;

pub fn main_last_write_gen(snap: &Snapshot) -> Result<u64> {
    Ok(snap
        .get_with(keys::MAIN_LAST_GEN, |raw| {
            if raw.len() == 8 {
                model::binary::read_u64_be(raw)
            } else {
                Err(Error::Corruption("invalid main last_write_gen".into()))
            }
        })?
        .unwrap_or(0))
}

pub fn effective_latest_gen(snap: &Snapshot) -> Result<u64> {
    Ok(snap.generation().max(main_last_write_gen(snap)?))
}

pub(super) fn retained(snap: &Snapshot, generation: u64) -> Result<u64> {
    for owner in keys::HISTORY_FLOORS {
        if generation < keys::history_floor(snap, owner)? {
            return Err(Error::NotFound);
        }
    }
    Ok(generation)
}

/// Resolve an [`AsOfPoint`] against a `volume::Snapshot` into a store generation.
pub fn resolve_as_of_snapshot(snap: &Snapshot, as_of: AsOfPoint) -> Result<u64> {
    crate::require_ordered_history(snap)?;
    as_of.validate()?;
    let current_gen = effective_latest_gen(snap)?;
    match as_of {
        AsOfPoint::Latest => Ok(current_gen),
        AsOfPoint::Generation(g) => {
            if g > current_gen {
                return Err(Error::NotFound);
            }
            retained(snap, g)
        }
        AsOfPoint::TimestampMs(ts) => timestamp_cut(snap, ts)?
            .map(|(_, generation)| retained(snap, generation))
            .transpose()?
            .ok_or(Error::NotFound),
    }
}

fn latest_cut(
    snap: &Snapshot,
    prefix: &[u8],
    ts: u64,
    decode: fn(&[u8]) -> Result<(u64, u64)>,
) -> Result<Option<(u64, u64)>> {
    if !snap.may_contain_prefix(prefix) {
        return Ok(None);
    }
    let bound = keys::timestamp_upper_bound(prefix, ts)?;
    let page = snap.scan_reverse(Some(&bound), 1)?;
    page.entries
        .first()
        .filter(|(key, _)| key.starts_with(prefix))
        .map(|(key, _)| decode(key))
        .transpose()
}

/// Clamp a serialized catalog write to the newest visible cut, including
/// live fork timestamps. Generation breaks ties after clock regression.
pub fn catalog_timestamp(snap: &Snapshot, sampled: u64) -> Result<u64> {
    Ok(timestamp_cut(snap, u64::MAX)?.map_or(sampled, |(last, _)| last.max(sampled)))
}

fn timestamp_cut(snap: &Snapshot, ts: u64) -> Result<Option<(u64, u64)>> {
    // All indexes sort by (timestamp, generation). A live fork can
    // be newer than the last independently retained timestamp.
    let shared = latest_cut(snap, keys::TS, ts, keys::decode_branch_ts_key)?;
    let fork = latest_cut(snap, keys::FORK_TS, ts, keys::decode_fork_timestamp_key)?;
    // A deletion fence makes temporary writes invisible immediately,
    // even if bounded cleanup is interrupted before its first batch.
    let write = if fork.is_some() {
        latest_cut(
            snap,
            keys::FORK_WRITE_TS,
            ts,
            keys::decode_fork_write_timestamp_key,
        )?
    } else {
        None
    };
    Ok(shared.max(fork).max(write))
}
