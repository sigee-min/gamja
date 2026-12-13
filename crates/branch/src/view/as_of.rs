#![forbid(unsafe_code)]
//! Resolve time-travel selectors against one immutable snapshot.

use crate::keys;
use contracts::branch::AsOfPoint;
use model::{Error, Result};
use volume::Snapshot;

fn effective_latest_gen(snap: &Snapshot) -> Result<u64> {
    let mut latest = snap.generation();
    if let Some(main_last) = snap.get_with(keys::MAIN_LAST_GEN, |raw| {
        if raw.len() == 8 {
            model::binary::read_u64_be(raw)
        } else {
            Err(Error::Corruption("invalid main last_write_gen".into()))
        }
    })? {
        latest = latest.max(main_last);
    }
    Ok(latest)
}

/// Resolve an [`AsOfPoint`] against a `volume::Snapshot` into a store generation.
pub fn resolve_as_of_snapshot(snap: &Snapshot, as_of: AsOfPoint) -> Result<u64> {
    as_of.validate()?;
    let current_gen = effective_latest_gen(snap)?;
    match as_of {
        AsOfPoint::Latest => Ok(current_gen),
        AsOfPoint::Generation(g) => {
            if g > current_gen {
                return Err(Error::NotFound);
            }
            Ok(g)
        }
        AsOfPoint::TimestampMs(ts) => {
            // Both indexes sort by (timestamp, generation). A live fork can
            // be newer than the last independently retained timestamp.
            let shared = if snap.may_contain_prefix(keys::TS) {
                latest_cut(
                    snap,
                    keys::TS,
                    &keys::branch_ts_upper_bound(ts),
                    keys::decode_branch_ts_key,
                )?
            } else {
                None
            };
            let fork = if snap.may_contain_prefix(keys::FORK_TS) {
                latest_cut(
                    snap,
                    keys::FORK_TS,
                    &keys::fork_timestamp_upper_bound(ts)?,
                    keys::decode_fork_timestamp_key,
                )?
            } else {
                None
            };
            shared
                .max(fork)
                .map(|(_, generation)| generation)
                .ok_or(Error::NotFound)
        }
    }
}

fn latest_cut(
    snap: &Snapshot,
    prefix: &[u8],
    bound: &[u8],
    decode: fn(&[u8]) -> Result<(u64, u64)>,
) -> Result<Option<(u64, u64)>> {
    let page = snap.scan_reverse(Some(bound), 1)?;
    page.entries
        .first()
        .filter(|(key, _)| key.starts_with(prefix))
        .map(|(key, _)| decode(key))
        .transpose()
}
