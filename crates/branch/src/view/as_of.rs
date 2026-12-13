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
            if !snap.may_contain_prefix(keys::TS) {
                return Err(Error::NotFound);
            }
            let bound = keys::branch_ts_upper_bound(ts);
            let page = snap.scan_reverse(Some(&bound), 1)?;
            let Some((key, _)) = page.entries.first() else {
                return Err(Error::NotFound);
            };
            if !key.starts_with(keys::TS) {
                return Err(Error::NotFound);
            }
            let (entry_ts, entry_gen) = keys::decode_branch_ts_key(key)?;
            if entry_ts > ts {
                return Err(Error::NotFound);
            }
            Ok(entry_gen)
        }
    }
}
