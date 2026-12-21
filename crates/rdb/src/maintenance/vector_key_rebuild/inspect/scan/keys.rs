//! Pure RDB user-key parsing, branch ID parsing, TOAST owner keys, and scoped KV codecs.

use super::super::{ExitCode, MaintenanceError, ScopeKind};
use crate::storage::keys::{RDB_NS_PREFIX, parse_sequence_key_tail};
use branch::keys as bkeys;
use contracts::branch::BranchId;
use std::fmt::Display;

/// Canonical parsed representation of an RDB namespace user key (`\x83rdb/<tag>...`).
pub(super) enum RdbUserKey<'a> {
    Row {
        root_db_id: u32,
        table_oid: u32,
        pk: &'a [u8],
    },
    Index {
        root_db_id: u32,
        table_oid: u32,
    },
    Sequence,
}

/// Single owner for parsing `\x83rdb/<tag>...` key tags and header fields.
pub(super) fn parse_rdb_user_key(key: &[u8]) -> Result<Option<RdbUserKey<'_>>, MaintenanceError> {
    let Some(rest) = key.strip_prefix(RDB_NS_PREFIX) else {
        return Ok(None);
    };
    let Some((&tag, tail)) = rest.split_first() else {
        return Err(MaintenanceError::new(
            ExitCode::SourceUnsafe,
            "truncated RDB namespace key",
        ));
    };
    match tag {
        b'r' => {
            let (root_db_id, table_oid, pk) = parse_db_table(tail, "row")?;
            Ok(Some(RdbUserKey::Row {
                root_db_id,
                table_oid,
                pk,
            }))
        }
        b'i' => {
            let (root_db_id, table_oid, rest) = parse_db_table(tail, "index")?;
            if rest.len() < 4 {
                return Err(MaintenanceError::new(
                    ExitCode::SourceUnsafe,
                    "corrupt RDB index key length",
                ));
            }
            Ok(Some(RdbUserKey::Index {
                root_db_id,
                table_oid,
            }))
        }
        b'q' => {
            if parse_sequence_key_tail(tail).is_none() {
                return Err(MaintenanceError::new(
                    ExitCode::SourceUnsafe,
                    "corrupt RDB sequence key length",
                ));
            }
            Ok(Some(RdbUserKey::Sequence))
        }
        _ => Ok(None),
    }
}

fn parse_db_table<'a>(
    tail: &'a [u8],
    kind: &str,
) -> Result<(u32, u32, &'a [u8]), MaintenanceError> {
    let Some((&header, rest)) = tail.split_first_chunk::<8>() else {
        return Err(MaintenanceError::new(
            ExitCode::SourceUnsafe,
            format!("corrupt RDB {kind} key length"),
        ));
    };
    let root_db_id = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
    let table_oid = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
    Ok((root_db_id, table_oid, rest))
}

fn internal_err(err: impl Display) -> MaintenanceError {
    MaintenanceError::new(ExitCode::Internal, err.to_string())
}

pub(in crate::maintenance::vector_key_rebuild) fn parse_branch_id(
    s: &str,
) -> Result<BranchId, MaintenanceError> {
    BranchId::parse(s).map_err(|e| MaintenanceError::new(ExitCode::SourceUnsafe, e.to_string()))
}

/// Canonical owner KV key under which `BOUND` TOAST incarnations are validated by
/// `storage::branch_io::{ops, preflight}` (`user_key` for Main/MainHist,
/// `branch_overlay_key(branch, user_key)` for Branch/BranchHist).
pub(in crate::maintenance::vector_key_rebuild) fn scoped_toast_owner_key(
    scope: &ScopeKind,
    user_key: &[u8],
) -> Result<Vec<u8>, MaintenanceError> {
    match scope {
        ScopeKind::Main | ScopeKind::MainHist(_) => Ok(user_key.to_vec()),
        ScopeKind::Branch(b) | ScopeKind::BranchHist(b, _) => {
            bkeys::branch_overlay_key(&parse_branch_id(b)?, user_key).map_err(internal_err)
        }
    }
}

/// Build the physical KV key for non-`Main` scopes; returns `Ok(None)` for `ScopeKind::Main`.
fn encode_non_main_key(
    scope: &ScopeKind,
    user_key: &[u8],
) -> Result<Option<Vec<u8>>, MaintenanceError> {
    let key = match scope {
        ScopeKind::Main => return Ok(None),
        ScopeKind::Branch(b) => bkeys::branch_overlay_key(&parse_branch_id(b)?, user_key),
        ScopeKind::MainHist(write_gen) => bkeys::branch_hist_key(user_key, *write_gen),
        ScopeKind::BranchHist(b, write_gen) => {
            bkeys::branch_ohist_key(&parse_branch_id(b)?, user_key, *write_gen)
        }
    };
    key.map(Some).map_err(internal_err)
}

/// Encode a live payload under its physical KV scope key.
pub(in crate::maintenance::vector_key_rebuild) fn encode_scoped_live(
    scope: &ScopeKind,
    user_key: &[u8],
    payload: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), MaintenanceError> {
    let Some(key) = encode_non_main_key(scope, user_key)? else {
        return Ok((user_key.to_vec(), payload.to_vec()));
    };
    let val = bkeys::encode_live_value(payload).map_err(internal_err)?;
    Ok((key, val))
}

/// Encode a tombstone or `Absent` marker under its physical KV scope key.
pub(in crate::maintenance::vector_key_rebuild) fn encode_scoped_marker(
    scope: &ScopeKind,
    user_key: &[u8],
    absent: bool,
) -> Result<(Vec<u8>, Vec<u8>), MaintenanceError> {
    let Some(key) = encode_non_main_key(scope, user_key)? else {
        return Err(MaintenanceError::new(
            ExitCode::Internal,
            "unexpected tombstone/absent marker in Main scope",
        ));
    };
    let val = if absent {
        bkeys::encode_absent()
    } else {
        bkeys::encode_tombstone()
    };
    Ok((key, val.to_vec()))
}
