//! Stateless HMAC-SHA256-authenticated RDS Data API `transactionId` token codec.
//!
//! Encodes `(tx_id, resource_arn, database, schema, user, caller_principal, caller_namespace)` into a self-contained,
//! tamper-proof `tx-<base64url(payload)>.<hex(hmac_sha256)>` token authenticated with a
//! cluster-shared key derived from `auth::Authority::derive_domain_key`, allowing any
//! stateless `gamja-gw-rdb` replica to execute, batch, commit, or roll back any transaction
//! with zero pod-local RAM state.

use super::error::DataApiError;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use contracts::rdb::RdbTxId;
use model::{
    binary::{BinaryReader, BinaryWriter, Endian},
    crypto::{ct_eq, hmac_sha256},
    hex::{decode_array_exact, encode as hex_encode},
};

/// Domain separator for deriving the cluster-shared RDS Data API transaction token HMAC key.
pub const TX_TOKEN_DOMAIN: &[u8] = b"gamja-gw-rdb:data-api:tx-token:v1";

const TOKEN_PREFIX: &str = "tx-";
const TOKEN_VERSION: u8 = 3;
const MAX_TOKEN_CHARS: usize = 2048;
const MAX_FIELD_BYTES: usize = 256;
const MAX_ARN_BYTES: usize = "arn:gamja:rdb:::cluster:".len() + 64 + 63 + 128;

/// Verified IAM caller identity bound to a stateless RDS Data API transaction token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxCallerIdentity<'a> {
    pub principal: &'a str,
    pub namespace: &'a str,
}

/// Self-contained stateless transaction metadata carried inside an authenticated `transactionId`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatelessTxToken {
    pub tx_id: RdbTxId,
    pub resource_arn: String,
    pub database: String,
    pub schema: String,
    pub user: String,
    pub caller_principal: String,
    pub caller_namespace: String,
}

fn write_str(w: &mut BinaryWriter, s: &str) -> std::result::Result<(), DataApiError> {
    w.write_bytes_u16(
        s.as_bytes(),
        MAX_FIELD_BYTES,
        "rdb_tx_token_field",
        Endian::Big,
    )
    .map_err(|_| DataApiError::bad_request("transaction token metadata field exceeds limit"))
}

fn read_str(r: &mut BinaryReader<'_>, limit: usize) -> std::result::Result<String, DataApiError> {
    let bytes = r
        .read_bytes_u16(limit, "rdb_tx_token_field", Endian::Big)
        .map_err(|_| DataApiError::bad_request("malformed stateless transactionId payload"))?;
    String::from_utf8(bytes.to_vec())
        .map_err(|_| DataApiError::bad_request("invalid UTF-8 in transactionId payload"))
}

/// Encode and HMAC-SHA256-authenticate `token` into an opaque `tx-...` string.
pub fn encode_tx_token(
    key: &[u8; 32],
    token: &StatelessTxToken,
) -> std::result::Result<String, DataApiError> {
    if token.user.is_empty()
        || token.caller_principal.is_empty()
        || token.caller_namespace.is_empty()
    {
        return Err(DataApiError::access_denied(
            "transaction token requires a database role and verified IAM caller",
        ));
    }
    let mut w = BinaryWriter::with_capacity(128);
    w.write_u8(TOKEN_VERSION);
    w.write_u64_be(token.tx_id.get());
    w.write_bytes_u16(
        token.resource_arn.as_bytes(),
        MAX_ARN_BYTES,
        "rdb_tx_resource",
        Endian::Big,
    )
    .map_err(|_| DataApiError::bad_request("transaction resource ARN exceeds limit"))?;
    write_str(&mut w, &token.database)?;
    write_str(&mut w, &token.schema)?;
    write_str(&mut w, &token.user)?;
    write_str(&mut w, &token.caller_principal)?;
    write_str(&mut w, &token.caller_namespace)?;
    let payload = w.into_bytes();
    let mac = hmac_sha256(key, &payload);
    Ok(format!(
        "{TOKEN_PREFIX}{}.{}",
        URL_SAFE_NO_PAD.encode(&payload),
        hex_encode(&mac)
    ))
}

/// Verify HMAC-SHA256 in constant time, decode `raw`, and assert it targets `expected_resource_arn`
/// and belongs to `expected_caller` (failing closed with `403 AccessDeniedException` on mismatch).
pub fn decode_tx_token(
    key: &[u8; 32],
    raw: &str,
    expected_resource_arn: &str,
    expected_caller: TxCallerIdentity<'_>,
) -> std::result::Result<StatelessTxToken, DataApiError> {
    if raw.len() > MAX_TOKEN_CHARS {
        return Err(DataApiError::bad_request(
            "transactionId exceeds max length",
        ));
    }
    let Some(body) = raw.strip_prefix(TOKEN_PREFIX) else {
        return Err(DataApiError::bad_request(format!(
            "invalid transactionId '{raw}'"
        )));
    };
    let Some((payload_b64, mac_hex)) = body.split_once('.') else {
        return Err(DataApiError::bad_request(format!(
            "invalid transactionId '{raw}'"
        )));
    };
    let supplied_mac = decode_array_exact::<32>(mac_hex, "invalid transactionId MAC")
        .map_err(|_| DataApiError::bad_request("invalid transactionId signature"))?;
    let payload = URL_SAFE_NO_PAD
        .decode(payload_b64.as_bytes())
        .map_err(|_| DataApiError::bad_request("invalid transactionId encoding"))?;
    let expected_mac = hmac_sha256(key, &payload);
    if !ct_eq(&expected_mac, &supplied_mac) {
        return Err(DataApiError::bad_request(
            "transactionId authentication failed",
        ));
    }

    let mut r = BinaryReader::new(&payload, "rdb_tx_token");
    let version = r
        .read_u8()
        .map_err(|_| DataApiError::bad_request("truncated transactionId payload"))?;
    if version != TOKEN_VERSION {
        return Err(DataApiError::bad_request(
            "unsupported transactionId version",
        ));
    }
    let tx_id = RdbTxId(
        r.read_u64_be()
            .map_err(|_| DataApiError::bad_request("truncated transactionId tx_id"))?,
    );
    let resource_arn = read_str(&mut r, MAX_ARN_BYTES)?;
    let database = read_str(&mut r, MAX_FIELD_BYTES)?;
    let schema = read_str(&mut r, MAX_FIELD_BYTES)?;
    let user = read_str(&mut r, MAX_FIELD_BYTES)?;
    let caller_principal = read_str(&mut r, MAX_FIELD_BYTES)?;
    let caller_namespace = read_str(&mut r, MAX_FIELD_BYTES)?;
    r.finish()
        .map_err(|_| DataApiError::bad_request("trailing bytes in transactionId payload"))?;

    if resource_arn != expected_resource_arn {
        return Err(DataApiError::bad_request(
            "transactionId does not belong to target cluster",
        ));
    }
    if user.is_empty()
        || caller_principal.is_empty()
        || caller_namespace.is_empty()
        || !ct_eq(
            caller_principal.as_bytes(),
            expected_caller.principal.as_bytes(),
        )
        || !ct_eq(
            caller_namespace.as_bytes(),
            expected_caller.namespace.as_bytes(),
        )
    {
        return Err(DataApiError::access_denied(
            "transactionId does not belong to calling IAM principal",
        ));
    }
    Ok(StatelessTxToken {
        tx_id,
        resource_arn,
        database,
        schema,
        user,
        caller_principal,
        caller_namespace,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data_api::error::DataApiErrorKind;

    #[test]
    fn stateless_tx_token_roundtrips_and_rejects_tamper_wrong_key_cluster_and_caller() {
        let key = [0x42u8; 32];
        let owner = TxCallerIdentity {
            principal: "arn:aws:iam::tenant-a:user/alice",
            namespace: "tenant-a",
        };
        let arn = "arn:gamja:rdb:us-east-1:tenant-a:cluster:default";
        let sample = StatelessTxToken {
            tx_id: RdbTxId(99),
            resource_arn: arn.into(),
            database: "appdb".into(),
            schema: "analytics".into(),
            user: "svc_user".into(),
            caller_principal: owner.principal.into(),
            caller_namespace: owner.namespace.into(),
        };
        let encoded = encode_tx_token(&key, &sample).expect("encode");
        assert!(encoded.starts_with("tx-"));

        let decoded = decode_tx_token(&key, &encoded, arn, owner).expect("decode");
        assert_eq!(decoded, sample);

        // Wrong cluster must fail closed.
        for other in [
            arn.replace("default", "other-cluster"),
            arn.replace("us-east-1", "us-east-2"),
            arn.replace("tenant-a", "tenant-b"),
        ] {
            assert!(decode_tx_token(&key, &encoded, &other, owner).is_err());
        }

        // Different principal in same namespace must fail closed with 403 AccessDeniedException.
        let other_user = TxCallerIdentity {
            principal: "arn:aws:iam::tenant-a:user/bob",
            namespace: "tenant-a",
        };
        let err = decode_tx_token(&key, &encoded, arn, other_user).unwrap_err();
        assert_eq!(err.kind, DataApiErrorKind::AccessDeniedException);

        // Same principal in different namespace must fail closed with 403 AccessDeniedException.
        let other_ns = TxCallerIdentity {
            principal: owner.principal,
            namespace: "tenant-b",
        };
        let err = decode_tx_token(&key, &encoded, arn, other_ns).unwrap_err();
        assert_eq!(err.kind, DataApiErrorKind::AccessDeniedException);

        // Wrong HMAC key must fail closed.
        assert!(decode_tx_token(&[0x99u8; 32], &encoded, arn, owner).is_err());

        // Tampered signature must fail closed.
        let mut bad_sig = encoded.clone();
        let last = bad_sig.pop().unwrap();
        bad_sig.push(if last == 'a' { 'b' } else { 'a' });
        assert!(decode_tx_token(&key, &bad_sig, arn, owner).is_err());

        // Plain unsigned "tx-99" must fail closed.
        assert!(decode_tx_token(&key, "tx-99", arn, owner).is_err());

        // Legacy v1 token without IAM binding must fail closed.
        let mut w = BinaryWriter::with_capacity(96);
        w.write_u8(1);
        w.write_u64_be(99);
        write_str(&mut w, "default").unwrap();
        write_str(&mut w, "appdb").unwrap();
        write_str(&mut w, "analytics").unwrap();
        write_str(&mut w, "svc_user").unwrap();
        write_str(&mut w, "agent-01").unwrap();
        let v1_payload = w.into_bytes();
        let v1_mac = hmac_sha256(&key, &v1_payload);
        let v1_raw = format!(
            "{TOKEN_PREFIX}{}.{}",
            URL_SAFE_NO_PAD.encode(&v1_payload),
            hex_encode(&v1_mac)
        );
        assert!(decode_tx_token(&key, &v1_raw, arn, owner).is_err());
    }
}
