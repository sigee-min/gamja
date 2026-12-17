//! MAC-sealed opaque DynamoDB Streams `ShardIterator` token codec.
//!
//! Uses a 32-byte key derived from the gateway's existing `auth::Authority`
//! master secret (`Authority::derive_domain_key(STREAM_ITERATOR_DOMAIN)`) with
//! zero additional key material or pod-local state.

use super::format_canonical_stream_arn;
use crate::table::error::{DynamoError, DynamoErrorCode};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use contracts::table::{PartitionId, TableId};
use model::{
    binary::{BinaryReader, BinaryWriter, Endian},
    crypto::{ct_eq, hmac_sha256},
    hex::{decode_array_exact, encode as hex_encode},
};

/// Domain separator for deriving the cluster-shared Streams iterator HMAC key
/// from `auth::Authority::derive_domain_key`.
pub const STREAM_ITERATOR_DOMAIN: &[u8] = b"gamja-gw-table:dynamodb-streams:iterator:v1";

/// Maximum lifetime of a DynamoDB Streams shard iterator (15 minutes).
pub const ITERATOR_TTL_MS: u64 = 15 * 60 * 1000;

const TOKEN_PREFIX: &str = "gsi-";
const TOKEN_VERSION: u8 = 1;
const MAX_TOKEN_CHARS: usize = 2048;
const MAX_FIELD_BYTES: usize = 256;

/// Opaque payload carried inside a MAC-sealed DynamoDB Streams `ShardIterator`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamIteratorToken {
    pub table_id: TableId,
    pub partition: PartitionId,
    pub label: String,
    pub next_seq: u64,
    pub issued_ms: u64,
    pub table_name: String,
    pub namespace: String,
    pub region: String,
}

impl StreamIteratorToken {
    /// Canonical Gamja Stream ARN authorized and resolved for this iterator.
    #[must_use]
    pub fn canonical_arn(&self) -> String {
        format_canonical_stream_arn(&self.region, &self.namespace, &self.table_name, &self.label)
    }

    /// Fail closed with `ExpiredIteratorException` when the iterator is older than 15 minutes.
    pub fn check_expiry(&self, now_ms: u64) -> Result<(), DynamoError> {
        if now_ms.saturating_sub(self.issued_ms) > ITERATOR_TTL_MS {
            return Err(DynamoError::new(
                DynamoErrorCode::ExpiredIteratorException,
                "Shard iterator has expired (exceeded 15 minute lifetime)",
            ));
        }
        Ok(())
    }
}

fn write_str(w: &mut BinaryWriter, s: &str) -> Result<(), DynamoError> {
    w.write_bytes_u16(
        s.as_bytes(),
        MAX_FIELD_BYTES,
        "stream_iterator_field",
        Endian::Big,
    )
    .map_err(|_| DynamoError::validation("ShardIterator metadata field exceeds limit"))
}

fn read_str(r: &mut BinaryReader<'_>) -> Result<String, DynamoError> {
    let bytes = r
        .read_bytes_u16(MAX_FIELD_BYTES, "stream_iterator_field", Endian::Big)
        .map_err(|_| DynamoError::validation("Invalid ShardIterator"))?;
    String::from_utf8(bytes.to_vec()).map_err(|_| DynamoError::validation("Invalid ShardIterator"))
}

/// Encode and HMAC-SHA256-seal `token` into an opaque `gsi-...` string.
pub fn encode_iterator_token(
    key: &[u8; 32],
    token: &StreamIteratorToken,
) -> Result<String, DynamoError> {
    if token.label.is_empty()
        || token.table_name.is_empty()
        || token.namespace.is_empty()
        || token.region.is_empty()
    {
        return Err(DynamoError::validation("invalid shard iterator metadata"));
    }
    let mut w = BinaryWriter::with_capacity(144);
    w.write_u8(TOKEN_VERSION);
    w.write_u64_be(token.table_id.0);
    w.write_u64_be(token.partition.0);
    w.write_u64_be(token.next_seq);
    w.write_u64_be(token.issued_ms);
    write_str(&mut w, &token.label)?;
    write_str(&mut w, &token.table_name)?;
    write_str(&mut w, &token.namespace)?;
    write_str(&mut w, &token.region)?;
    let payload = w.into_bytes();
    let mac = hmac_sha256(key, &payload);
    Ok(format!(
        "{TOKEN_PREFIX}{}.{}",
        URL_SAFE_NO_PAD.encode(&payload),
        hex_encode(&mac)
    ))
}

/// Verify the HMAC-SHA256 tag in constant time and decode `raw` into a [`StreamIteratorToken`].
fn decode_iterator_token(key: &[u8; 32], raw: &str) -> Result<StreamIteratorToken, DynamoError> {
    if raw.is_empty() || raw.len() > MAX_TOKEN_CHARS {
        return Err(DynamoError::validation("Invalid ShardIterator"));
    }
    let Some(body) = raw.strip_prefix(TOKEN_PREFIX) else {
        return Err(DynamoError::validation("Invalid ShardIterator"));
    };
    let Some((payload_b64, mac_hex)) = body.split_once('.') else {
        return Err(DynamoError::validation("Invalid ShardIterator"));
    };
    let supplied_mac = decode_array_exact::<32>(mac_hex, "invalid ShardIterator MAC")
        .map_err(|_| DynamoError::validation("Invalid ShardIterator"))?;
    let payload = URL_SAFE_NO_PAD
        .decode(payload_b64.as_bytes())
        .map_err(|_| DynamoError::validation("Invalid ShardIterator"))?;
    let expected_mac = hmac_sha256(key, &payload);
    if !ct_eq(&expected_mac, &supplied_mac) {
        return Err(DynamoError::validation("Invalid ShardIterator"));
    }

    let mut r = BinaryReader::new(&payload, "stream_iterator");
    let version = r
        .read_u8()
        .map_err(|_| DynamoError::validation("Invalid ShardIterator"))?;
    if version != TOKEN_VERSION {
        return Err(DynamoError::validation("Invalid ShardIterator"));
    }
    let table_id = TableId(
        r.read_u64_be()
            .map_err(|_| DynamoError::validation("Invalid ShardIterator"))?,
    );
    let partition = PartitionId(
        r.read_u64_be()
            .map_err(|_| DynamoError::validation("Invalid ShardIterator"))?,
    );
    let next_seq = r
        .read_u64_be()
        .map_err(|_| DynamoError::validation("Invalid ShardIterator"))?;
    let issued_ms = r
        .read_u64_be()
        .map_err(|_| DynamoError::validation("Invalid ShardIterator"))?;
    let label = read_str(&mut r)?;
    let table_name = read_str(&mut r)?;
    let namespace = read_str(&mut r)?;
    let region = read_str(&mut r)?;
    r.finish()
        .map_err(|_| DynamoError::validation("Invalid ShardIterator"))?;
    if label.is_empty() || table_name.is_empty() || namespace.is_empty() || region.is_empty() {
        return Err(DynamoError::validation("Invalid ShardIterator"));
    }
    Ok(StreamIteratorToken {
        table_id,
        partition,
        label,
        next_seq,
        issued_ms,
        table_name,
        namespace,
        region,
    })
}

/// Decode, authenticate, and region-validate a `ShardIterator` token against `gateway_region`.
///
/// Single resolver shared by `streams/authz.rs` and `handle_get_records`.
pub fn resolve_iterator_token(
    key: &[u8; 32],
    raw: &str,
    gateway_region: &str,
) -> Result<StreamIteratorToken, DynamoError> {
    let token = decode_iterator_token(key, raw)?;
    if token.region != gateway_region {
        return Err(DynamoError::validation(format!(
            "ShardIterator region '{}' does not match gateway region '{gateway_region}'",
            token.region
        )));
    }
    Ok(token)
}
