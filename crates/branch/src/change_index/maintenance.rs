use crate::keys;
pub use crate::pin_cache::{
    HistoryMaintenanceGuard, HistoryMaintenanceLock, history_maintenance_lock,
};
use model::Result;
use volume::{Snapshot, tree::MAX_SCAN};

/// Return the lowest generation retained by a live history pin.
pub fn min_active_pin_generation(snap: &Snapshot) -> Result<Option<u64>> {
    min_active_pin_generation_at(snap, model::time::now_ms())
}

/// Use the catalog's expiry instant throughout a maintenance pass.
pub fn min_active_pin_generation_at(snap: &Snapshot, now_ms: u64) -> Result<Option<u64>> {
    pin_floor(snap, now_ms, |_| Ok(()))
}

fn pin_floor(
    snap: &Snapshot,
    now_ms: u64,
    expired: impl FnMut(&[u8]) -> Result<()>,
) -> Result<Option<u64>> {
    let mut min: Option<u64> = None;
    crate::history_pins::visit_history_pins_with_expiry(
        snap,
        now_ms,
        |generation| {
            min = Some(min.map_or(generation, |current| current.min(generation)));
            Ok(())
        },
        expired,
    )?;
    Ok(min)
}

/// Return the lowest generation referenced by any retained timestamp (`\x82branch_ts/`).
pub fn min_retained_timestamp_generation(snap: &Snapshot) -> Result<Option<u64>> {
    if !snap.may_contain_prefix(keys::TS) {
        return Ok(None);
    }
    let mut min_gen: Option<u64> = None;
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let page = snap.scan_prefix(keys::TS, cursor.as_deref(), MAX_SCAN)?;
        if page.entries.is_empty() {
            break;
        }
        for (key, _) in &page.entries {
            let (_, gen_num) = keys::decode_branch_ts_key(key)?;
            min_gen = Some(min_gen.map_or(gen_num, |cur| cur.min(gen_num)));
        }
        if page.next_cursor.is_none() {
            break;
        }
        cursor = page.entries.last().map(|(k, _)| k.clone());
    }
    Ok(min_gen)
}

/// Return the lowest generation retained by a live history pin or a recorded timestamp.
pub fn min_retained_history_generation(snap: &Snapshot, now_ms: u64) -> Result<Option<u64>> {
    retained_history_floor(snap, now_ms, |_| Ok(()))
}

/// Resolve the same floor while collecting expired keys for the catalog owner.
pub fn retained_history_floor(
    snap: &Snapshot,
    now_ms: u64,
    expired: impl FnMut(&[u8]) -> Result<()>,
) -> Result<Option<u64>> {
    let min_pin = pin_floor(snap, now_ms, expired)?;
    let min_ts = min_retained_timestamp_generation(snap)?;
    Ok(match (min_pin, min_ts) {
        (Some(p), Some(t)) => Some(p.min(t)),
        (Some(p), None) => Some(p),
        (None, Some(t)) => Some(t),
        (None, None) => None,
    })
}
