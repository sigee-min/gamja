#![forbid(unsafe_code)]
//! Partition routing and cursor helpers for User Tables, delegating JSON codecs to
//! [`contracts::table::json_codec`].

pub use contracts::table::json_codec::CreateUserTableRequest;
pub(crate) use contracts::table::json_codec::parse_key_scalar_str;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use contracts::table::{
    MAX_PARTITION_KEY_BYTES, MAX_SORT_KEY_BYTES, PartitionDirectoryPort,
    PartitionDirectorySnapshot, TableId, TableKey, TableSpec,
};
use model::{Error, Result};
use transport::{AgentPool, ControllerClient, TableClient};

// The largest compact TableKey JSON has two strings filled with six-byte
// \u0000 escapes. Binary arrays need at most four bytes per input byte plus
// delimiters, and number strings are shorter and need no escapes.
const MAX_CURSOR_JSON_BYTES: usize = br#"{"pk":{"String":""},"sk":{"String":""}}"#.len()
    + b"\\u0000".len() * (MAX_PARTITION_KEY_BYTES + MAX_SORT_KEY_BYTES);
const MAX_ENCODED_CURSOR_LEN: usize = match base64::encoded_len(MAX_CURSOR_JSON_BYTES, false) {
    Some(len) => len,
    None => panic!("maximum encoded cursor length overflows usize"),
};

pub(crate) fn build_spec_from_req(
    req: CreateUserTableRequest,
    namespace: &str,
) -> Result<TableSpec> {
    contracts::table::json_codec::build_user_table_spec(req, crate::shared::now_ms(), namespace)
}

pub(crate) fn client_for_key(
    pool: &AgentPool,
    controller: Option<&ControllerClient>,
    dir: Option<&PartitionDirectorySnapshot>,
    table_id: TableId,
    key: &TableKey,
) -> Result<TableClient> {
    if let Some(d) = dir
        && !d.partitions.is_empty()
    {
        let pk_bytes = key.encode_partition_key()?;
        let part = d.locate(&pk_bytes)?;
        return pool.resolve_group_table_client(controller, part.group_id);
    }
    let client = pool.table_client()?;
    if dir.is_none()
        && let Ok(range) = client.route_key(table_id, &key.encode_partition_key()?)
    {
        return pool.resolve_group_table_client(controller, range.group_id);
    }
    Ok(client)
}

pub(crate) fn encode_cursor(key: &TableKey) -> Result<String> {
    let bytes = serde_json::to_vec(key).map_err(Error::backend)?;
    let cursor = URL_SAFE_NO_PAD.encode(bytes);
    if cursor.len() > MAX_ENCODED_CURSOR_LEN {
        return Err(Error::backend_message("cursor exceeds max length"));
    }
    Ok(cursor)
}

pub(crate) fn decode_cursor(raw: &str) -> Result<TableKey> {
    if raw.len() > MAX_ENCODED_CURSOR_LEN {
        return Err(Error::InvalidArgument("cursor exceeds max length".into()));
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(raw)
        .map_err(|_| Error::InvalidArgument("invalid table cursor".into()))?;
    let key: TableKey = serde_json::from_slice(&bytes)
        .map_err(|_| Error::InvalidArgument("invalid table cursor".into()))?;
    key.validate()?;
    Ok(key)
}
