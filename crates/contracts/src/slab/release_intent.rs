//! Durable KV-persisted slab release intents with deterministic idempotency tokens.
//!
//! Used by manifest GC, block volume deletion, and RDB branch/history cleanup to persist
//! slab extent releases atomically alongside KV deletions and replay them via
//! [`SlabPort::release_idempotent_batch`] before deleting the intent keys.
#![forbid(unsafe_code)]

use super::{
    Codec, ContentId, ExtentPtr,
    acquisition::{AcquiredExtent, Acquisition, AcquisitionRelease},
};
use model::{
    Error, Result,
    binary::{BinaryReader, BinaryWriter, Endian},
    io::Blake3Sink,
};
use std::io::Write;

/// Canonical system KV prefix for durable slab release intents in `volume::Store`.
pub const RELEASE_INTENT_PREFIX: &[u8] = b"\x80slab/release-intent/v1/";

/// Exact byte length of a durable release intent key (`RELEASE_INTENT_PREFIX` + 32-byte token).
pub const RELEASE_INTENT_KEY_LEN: usize = RELEASE_INTENT_PREFIX.len() + 32;

const RELEASE_INTENT_VALUE_VERSION: u8 = 1;
const MAX_INTENT_PTRS: usize = 65_536;
const MAX_PTR_BYTES: usize = 256;

/// Generate a fresh 128-bit unique operation identity for a durable slab release intent.
///
/// Mixing a persisted operation identity into every release token ensures retries of the same
/// persisted intent remain idempotent while successive reference lifetimes with identical
/// `(domain, source_key, ptrs)` produce distinct tokens and are never suppressed.
pub fn new_release_intent_op_id() -> Result<[u8; 16]> {
    let mut op_id = [0u8; 16];
    getrandom::fill(&mut op_id).map_err(Error::backend)?;
    Ok(op_id)
}

/// Derive a deterministic 32-byte batch token for a durable release intent entry.
pub fn release_intent_batch_token(
    domain: &[u8],
    source_key: &[u8],
    op_id: &[u8; 16],
    encoded_value: &[u8],
) -> [u8; 32] {
    let mut sink = Blake3Sink::new();
    let _ = sink.write_all(b"gamja-slab-release-intent-batch-v1\0");
    let _ = sink.write_all(&(domain.len() as u32).to_be_bytes());
    let _ = sink.write_all(domain);
    let _ = sink.write_all(&(source_key.len() as u32).to_be_bytes());
    let _ = sink.write_all(source_key);
    let _ = sink.write_all(op_id);
    let _ = sink.write_all(&(encoded_value.len() as u32).to_be_bytes());
    let _ = sink.write_all(encoded_value);
    sink.finalize().0
}

/// Derive a deterministic 32-byte per-extent idempotency token from a batch token, persisted
/// operation identity, and ordinal.
pub fn release_intent_item_token(
    batch_token: &[u8; 32],
    op_id: &[u8; 16],
    ordinal: u32,
    ptr: &ExtentPtr,
) -> [u8; 32] {
    let mut sink = Blake3Sink::new();
    let _ = sink.write_all(b"gamja-slab-release-intent-item-v1\0");
    let _ = sink.write_all(batch_token);
    let _ = sink.write_all(op_id);
    let _ = sink.write_all(&ordinal.to_be_bytes());
    let _ = sink.write_all(&ptr.content_id.0);
    let _ = sink.write_all(&ptr.slab_id.0.to_be_bytes());
    let _ = sink.write_all(&ptr.byte_offset.to_be_bytes());
    sink.finalize().0
}

/// Format a durable release intent KV key from its 32-byte batch token.
pub fn release_intent_key(batch_token: &[u8; 32]) -> [u8; RELEASE_INTENT_KEY_LEN] {
    let mut key = [0u8; RELEASE_INTENT_KEY_LEN];
    key[..RELEASE_INTENT_PREFIX.len()].copy_from_slice(RELEASE_INTENT_PREFIX);
    key[RELEASE_INTENT_PREFIX.len()..].copy_from_slice(batch_token);
    key
}

/// Decode the 32-byte batch token from a durable release intent KV key.
pub fn decode_release_intent_key(key: &[u8]) -> Result<[u8; 32]> {
    if key.len() != RELEASE_INTENT_KEY_LEN || !key.starts_with(RELEASE_INTENT_PREFIX) {
        return Err(Error::Corruption(
            "invalid durable slab release intent key".into(),
        ));
    }
    let mut token = [0u8; 32];
    token.copy_from_slice(&key[RELEASE_INTENT_PREFIX.len()..]);
    Ok(token)
}

/// Encode `op_id` and all live non-zero [`ExtentPtr`]s in `ptrs` into a compact binary release
/// intent payload. Returns `Ok(None)` when `ptrs` contains no releasable live extents.
pub fn encode_release_intent_value(op_id: [u8; 16], ptrs: &[ExtentPtr]) -> Result<Option<Vec<u8>>> {
    let live: Vec<&ExtentPtr> = ptrs
        .iter()
        .filter(|p| p.codec != Codec::Zero && p.raw_len != 0 && p.content_id != ContentId::ZERO)
        .collect();
    if live.is_empty() {
        return Ok(None);
    }
    if live.len() > MAX_INTENT_PTRS {
        return Err(Error::InvalidArgument(
            "release intent extent count exceeds maximum batch bound".into(),
        ));
    }
    let count = u32::try_from(live.len())
        .map_err(|_| Error::InvalidArgument("release intent extent count exceeds u32".into()))?;
    let mut w = BinaryWriter::with_capacity(21 + live.len() * 68);
    w.write_u8(RELEASE_INTENT_VALUE_VERSION);
    w.write_bytes(&op_id);
    w.write_u32_be(count);
    for ptr in live {
        ptr.validate()?;
        let len_u16 = model::binary::checked_u16_len(ptr.encoded_len(), "release_intent_ptr")?;
        w.write_u16_be(len_u16);
        ptr.encode_into(w.as_mut_vec())?;
    }
    Ok(Some(w.into_bytes()))
}

/// Decode a binary release intent value into its persisted `op_id` and validated [`ExtentPtr`] list.
pub fn decode_release_intent_value(bytes: &[u8]) -> Result<([u8; 16], Vec<ExtentPtr>)> {
    let mut r = BinaryReader::new(bytes, "SlabReleaseIntent");
    let version = r.read_u8()?;
    if version != RELEASE_INTENT_VALUE_VERSION {
        return Err(Error::Corruption(
            "unsupported SlabReleaseIntent payload version".into(),
        ));
    }
    let op_id = r.read_bytes::<16>()?;
    let count = r.read_u32_be()? as usize;
    if count == 0 || count > MAX_INTENT_PTRS {
        return Err(Error::Corruption(
            "invalid SlabReleaseIntent extent count".into(),
        ));
    }
    let mut out = Vec::with_capacity(count.min(256));
    for _ in 0..count {
        let raw = r.read_bytes_u16(MAX_PTR_BYTES, "release_intent_ptr", Endian::Big)?;
        out.push(ExtentPtr::decode(raw)?);
    }
    r.finish()?;
    Ok((op_id, out))
}

/// Build a durable `(intent_key, intent_value)` KV pair for `ptrs` scoped to
/// `(domain, source_key, op_id)`. Returns `Ok(None)` when `ptrs` has zero releasable extents.
pub fn build_release_intent_entry_with_op_id(
    domain: &[u8],
    source_key: &[u8],
    op_id: [u8; 16],
    ptrs: &[ExtentPtr],
) -> Result<Option<([u8; RELEASE_INTENT_KEY_LEN], Vec<u8>)>> {
    let Some(value) = encode_release_intent_value(op_id, ptrs)? else {
        return Ok(None);
    };
    let batch_token = release_intent_batch_token(domain, source_key, &op_id, &value);
    Ok(Some((release_intent_key(&batch_token), value)))
}

/// Build a durable `(intent_key, intent_value)` KV pair for `ptrs` scoped to `(domain, source_key)`
/// with a freshly generated persisted operation identity.
/// Returns `Ok(None)` when `ptrs` has zero releasable non-zero extents.
pub fn build_release_intent_entry(
    domain: &[u8],
    source_key: &[u8],
    ptrs: &[ExtentPtr],
) -> Result<Option<([u8; RELEASE_INTENT_KEY_LEN], Vec<u8>)>> {
    let op_id = new_release_intent_op_id()?;
    build_release_intent_entry_with_op_id(domain, source_key, op_id, ptrs)
}

/// Decode a persisted `(intent_key, intent_value)` pair into deterministic `(token, ExtentPtr)`
/// items ready for [`super::SlabPort::release_idempotent_batch`].
pub fn decode_release_intent_items(key: &[u8], value: &[u8]) -> Result<Vec<([u8; 32], ExtentPtr)>> {
    let batch_token = decode_release_intent_key(key)?;
    let (op_id, ptrs) = decode_release_intent_value(value)?;
    let mut items = Vec::with_capacity(ptrs.len());
    for (idx, ptr) in ptrs.into_iter().enumerate() {
        let ordinal = u32::try_from(idx)
            .map_err(|_| Error::Corruption("release intent ordinal exceeds u32".into()))?;
        let token = release_intent_item_token(&batch_token, &op_id, ordinal, &ptr);
        items.push((token, ptr));
    }
    Ok(items)
}

/// Build a sealed acquisition-bound intent. The key is in the same release
/// namespace but a v1 pointer-only consumer must reject this payload.
pub fn build_acquisition_intent(
    domain: &[u8],
    source: &[u8],
    op_id: [u8; 16],
    extents: &[AcquiredExtent],
) -> Result<([u8; RELEASE_INTENT_KEY_LEN], Vec<u8>)> {
    if extents.is_empty() || extents.len() > MAX_INTENT_PTRS {
        return Err(Error::InvalidArgument(
            "invalid acquisition release count".into(),
        ));
    }
    let mut w = BinaryWriter::with_capacity(20 + extents.len() * 128);
    w.write_bytes(&op_id);
    w.write_u32_be(extents.len() as u32);
    let mut seen = std::collections::HashSet::new();
    for AcquiredExtent { id, ptr } in extents {
        if !seen.insert(id.token()) || ptr.content_id != id.content {
            return Err(Error::InvalidArgument(
                "duplicate or mismatched acquisition".into(),
            ));
        }
        w.write_bytes(&id.operation);
        w.write_u32_be(id.ordinal);
        w.write_bytes(&id.owner.0);
        w.write_bytes_u16(&ptr.encode()?, MAX_PTR_BYTES, "release extent", Endian::Big)?;
    }
    let token = release_intent_batch_token(domain, source, &op_id, w.as_bytes());
    let key = release_intent_key(&token);
    let value = model::binary::seal_blake3_frame(&acquisition_header(&token), w.as_bytes());
    Ok((key, value))
}

pub fn is_acquisition_intent(value: &[u8]) -> bool {
    value.first() == Some(&ACQUISITION_VERSION)
}
const ACQUISITION_VERSION: u8 = 2;

fn acquisition_header(token: &[u8; 32]) -> [u8; 33] {
    let mut header = [0; 33];
    header[0] = ACQUISITION_VERSION;
    header[1..].copy_from_slice(token);
    header
}

/// Validate the entire batch, including its persisted key, before dispatch.
pub fn decode_acquisition_intent(key: &[u8], value: &[u8]) -> Result<Vec<AcquisitionRelease>> {
    let token = decode_release_intent_key(key)?;
    let body = model::binary::verify_blake3_frame(value, &acquisition_header(&token), 20)?;
    let mut r = BinaryReader::new(body, "acquisition release");
    let op = r.read_bytes()?;
    let count = r.read_u32_be()? as usize;
    if count == 0 || count > MAX_INTENT_PTRS {
        return Err(Error::corruption("invalid acquisition release count"));
    }
    let mut items = Vec::with_capacity(count.min(256));
    let mut seen = std::collections::HashSet::new();
    for index in 0..count {
        let operation = r.read_bytes()?;
        let ordinal = r.read_u32_be()?;
        let owner = model::ChunkId(r.read_bytes()?);
        let ptr =
            ExtentPtr::decode(r.read_bytes_u16(MAX_PTR_BYTES, "release extent", Endian::Big)?)?;
        let id = Acquisition {
            operation,
            ordinal,
            owner,
            content: ptr.content_id,
        };
        if !seen.insert(id.token()) {
            return Err(Error::corruption("duplicate release acquisition"));
        }
        items.push(AcquisitionRelease {
            extent: AcquiredExtent { id, ptr },
            item: release_intent_item_token(&token, &op, index as u32, &ptr),
        });
    }
    r.finish()?;
    Ok(items)
}

pub const RDB_VECTOR_PREFIX: &[u8] = b"\x83rdb/v";

/// Only the dedicated index retirement row may acknowledge a vector pin.
/// The token suffix identifies the exact replicated reference, including
/// when two indexes deduplicate to the same physical pointer.
pub fn directory_release_suffix(key: &[u8]) -> Option<&[u8]> {
    let suffix = key
        .strip_prefix(RDB_VECTOR_PREFIX)?
        .get(8..)?
        .strip_prefix(b"r")?;
    suffix.starts_with(RELEASE_INTENT_PREFIX).then_some(suffix)
}

pub const MANIFEST_RELEASE_TAG: &[u8] = b"manifest_release/";
pub const DROP_RELEASE_TAG: &[u8] = b"drop_release/";

/// Table drops can also contain ordinary, single-owner releases. Only
/// token-bearing rows carry replicated acquisition pins.
pub fn manifest_release_suffix(key: &[u8]) -> Option<&[u8]> {
    let meta = key
        .strip_prefix(crate::storage::TABLE_KEY_PREFIX)?
        .get(8..)?
        .strip_prefix(b"/meta/")?;
    let suffix = meta
        .strip_prefix(MANIFEST_RELEASE_TAG)
        .or_else(|| meta.strip_prefix(DROP_RELEASE_TAG))?;
    (suffix.starts_with(RELEASE_INTENT_PREFIX) && suffix.len() == RELEASE_INTENT_KEY_LEN + 32)
        .then_some(suffix)
}

pub fn directory_release_items(
    slab: &dyn super::SlabPort,
    suffix: &[u8],
    value: &[u8],
) -> Result<Vec<([u8; 32], ExtentPtr)>> {
    let (intent, token) = suffix
        .split_at_checked(RELEASE_INTENT_KEY_LEN)
        .ok_or_else(|| Error::corruption("truncated directory retirement"))?;
    let token: &[u8; 32] = token
        .try_into()
        .map_err(|_| Error::corruption("bad directory pin token"))?;
    let mut items = decode_release_intent_items(intent, value)?;
    let [(release, ptr)] = items.as_mut_slice() else {
        return Err(Error::corruption("expected one directory pin"));
    };
    *release = *token;
    if slab.lookup_acquisition(token)? != Some(*ptr) {
        return Err(Error::corruption("unowned directory retirement"));
    }
    Ok(items)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::slab::SlabId;

    #[test]
    fn release_intent_roundtrip_and_deterministic_tokens() {
        let p1 = ExtentPtr {
            content_id: ContentId::from_bytes(b"intent-chunk-1"),
            slab_id: SlabId(11),
            byte_offset: 0,
            stored_len: 128,
            raw_len: 4096,
            codec: Codec::Zstd,
            delta_base: None,
        };
        let p2 = ExtentPtr {
            content_id: ContentId::from_bytes(b"intent-chunk-2"),
            slab_id: SlabId(11),
            byte_offset: 128,
            stored_len: 4096,
            raw_len: 4096,
            codec: Codec::Raw,
            delta_base: None,
        };
        let (k, v) = build_release_intent_entry(b"pool-gc-prune", b"manifest/1", &[p1, p2])
            .unwrap()
            .expect("non-empty intent");
        let items_a = decode_release_intent_items(&k, &v).unwrap();
        let items_b = decode_release_intent_items(&k, &v).unwrap();
        assert_eq!(items_a, items_b);
        assert_eq!(items_a.len(), 2);
        assert_ne!(items_a[0].0, items_a[1].0);
        assert_eq!(items_a[0].1, p1);
        assert_eq!(items_a[1].1, p2);

        // Zero extents produce no durable intent.
        assert!(
            build_release_intent_entry(
                b"pool-gc-prune",
                b"manifest/zero",
                &[ExtentPtr::zero(4096)]
            )
            .unwrap()
            .is_none()
        );
        // Truncated or corrupted payloads fail closed.
        for cut in 0..v.len() {
            assert!(decode_release_intent_value(&v[..cut]).is_err());
        }
        let mut with_trailing = v.clone();
        with_trailing.push(0xAA);
        assert!(decode_release_intent_value(&with_trailing).is_err());
    }

    #[test]
    fn release_intent_distinguishes_successive_lifetimes_while_preserving_retry_idempotency() {
        let ptr = ExtentPtr {
            content_id: ContentId::from_bytes(b"shared-block-sector"),
            slab_id: SlabId(19),
            byte_offset: 4096,
            stored_len: 512,
            raw_len: 4096,
            codec: Codec::Zstd,
            delta_base: None,
        };
        let domain = b"pool-block-delete";
        let source_key = b"shard/0/vol/7/sector/0";

        let (k1, v1) = build_release_intent_entry(domain, source_key, &[ptr])
            .unwrap()
            .expect("first intent");
        let (k2, v2) = build_release_intent_entry(domain, source_key, &[ptr])
            .unwrap()
            .expect("second intent");

        // Successive deletion lifetimes with identical source key and extent pointer must get
        // distinct persisted op_ids, distinct intent keys, and distinct release tokens.
        assert_ne!(k1, k2);
        assert_ne!(v1, v2);
        let items1 = decode_release_intent_items(&k1, &v1).unwrap();
        let items1_retry = decode_release_intent_items(&k1, &v1).unwrap();
        let items2 = decode_release_intent_items(&k2, &v2).unwrap();
        assert_eq!(
            items1, items1_retry,
            "retrying same intent is deterministic"
        );
        assert_ne!(
            items1[0].0, items2[0].0,
            "successive release must not collide with previous release token"
        );

        // Explicit op_id API is deterministic for identical op_id and distinct for different op_ids.
        let (ka, va) = build_release_intent_entry_with_op_id(domain, source_key, [1; 16], &[ptr])
            .unwrap()
            .unwrap();
        let (kb, vb) = build_release_intent_entry_with_op_id(domain, source_key, [1; 16], &[ptr])
            .unwrap()
            .unwrap();
        let (kc, vc) = build_release_intent_entry_with_op_id(domain, source_key, [2; 16], &[ptr])
            .unwrap()
            .unwrap();
        assert_eq!((&ka, &va), (&kb, &vb));
        assert_ne!(ka, kc);
        assert_ne!(
            decode_release_intent_items(&ka, &va).unwrap()[0].0,
            decode_release_intent_items(&kc, &vc).unwrap()[0].0
        );
    }

    #[test]
    fn directory_release_items_requires_32_byte_owned_token_and_preserves_unrelated_formats() {
        use crate::slab::{CompactReport, SlabId, SlabPort};
        use std::collections::BTreeMap;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct StubSlab {
            owner: u32,
            acquisitions: BTreeMap<[u8; 32], ExtentPtr>,
            release_calls: AtomicUsize,
        }

        impl SlabPort for StubSlab {
            fn put(&self, _: &[u8]) -> Result<ExtentPtr> {
                unreachable!()
            }
            fn put_batch(&self, _: &[(&[u8], model::cdc::Sketch)]) -> Result<Vec<ExtentPtr>> {
                unreachable!()
            }
            fn put_stream(&self, _: &mut dyn std::io::Read) -> Result<Vec<ExtentPtr>> {
                unreachable!()
            }
            fn put_aligned(&self, _: &[u8], _: usize) -> Result<Vec<ExtentPtr>> {
                unreachable!()
            }
            fn pin(&self, _: &ExtentPtr) -> Result<ExtentPtr> {
                unreachable!()
            }
            fn get(&self, _: &ExtentPtr) -> Result<bytes::Bytes> {
                unreachable!()
            }
            fn get_batch(&self, _: &[ExtentPtr]) -> Result<Vec<bytes::Bytes>> {
                unreachable!()
            }
            fn release(&self, _: &ExtentPtr) -> Result<()> {
                unreachable!()
            }
            fn release_idempotent_batch(&self, _: &[([u8; 32], ExtentPtr)]) -> Result<()> {
                self.release_calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
            fn compact(&self) -> Result<CompactReport> {
                unreachable!()
            }
            fn pin_owner(&self) -> Option<u32> {
                Some(self.owner)
            }
            fn lookup_acquisition(&self, token: &[u8; 32]) -> Result<Option<ExtentPtr>> {
                Ok(self.acquisitions.get(token).copied())
            }
        }

        let ptr_a = ExtentPtr {
            content_id: ContentId::from_bytes(b"dir-a"),
            slab_id: SlabId((7u64 << 32) | 1),
            byte_offset: 0,
            stored_len: 128,
            raw_len: 128,
            codec: Codec::Raw,
            delta_base: None,
        };
        let ptr_b = ExtentPtr {
            content_id: ContentId::from_bytes(b"dir-b"),
            slab_id: SlabId((7u64 << 32) | 2),
            byte_offset: 128,
            stored_len: 128,
            raw_len: 128,
            codec: Codec::Raw,
            delta_base: None,
        };
        let token_1 = [0x11u8; 32];
        let token_2 = [0x22u8; 32];
        let slab = StubSlab {
            owner: 7,
            acquisitions: BTreeMap::from([(token_1, ptr_a), (token_2, ptr_a)]),
            release_calls: AtomicUsize::new(0),
        };

        let dir_prefix = [RDB_VECTOR_PREFIX, &[0, 0, 0, 1, 0, 0, 0, 9, b'r']].concat();
        let (intent_a, val_a) =
            build_release_intent_entry(b"rdb-vector-directory", b"idx-a", &[ptr_a])
                .unwrap()
                .unwrap();
        let (intent_b, val_b) =
            build_release_intent_entry(b"rdb-vector-directory", b"idx-b", &[ptr_b])
                .unwrap()
                .unwrap();
        let (intent_two, val_two) =
            build_release_intent_entry(b"rdb-vector-directory", b"idx-2", &[ptr_a, ptr_b])
                .unwrap()
                .unwrap();

        // Both independent pins for the same shared extent resolve cleanly.
        for token in [token_1, token_2] {
            let full = [dir_prefix.as_slice(), &intent_a, &token].concat();
            let suffix = directory_release_suffix(&full).expect("recognized directory intent");
            assert_eq!(
                directory_release_items(&slab, suffix, &val_a).unwrap(),
                vec![(token, ptr_a)]
            );
        }

        // Every recognized malformed directory intent must surface Corruption through
        // `directory_release_suffix` -> `directory_release_items` (never silently skipped).
        let malformed_keys_and_vals: Vec<(Vec<u8>, Vec<u8>)> = vec![
            // Truncated intent key (after RELEASE_INTENT_PREFIX).
            (
                [dir_prefix.as_slice(), RELEASE_INTENT_PREFIX, &[0xAA; 10]].concat(),
                val_a.clone(),
            ),
            // Empty token even though slab.pin_owner() matches ptr_a's high 32 bits.
            ([dir_prefix.as_slice(), &intent_a].concat(), val_a.clone()),
            // Wrong-size tokens (16 bytes and 33 bytes).
            (
                [dir_prefix.as_slice(), &intent_a, &[0x33; 16]].concat(),
                val_a.clone(),
            ),
            (
                [dir_prefix.as_slice(), &intent_a, &[0x44; 33]].concat(),
                val_a.clone(),
            ),
            // Unowned 32-byte token.
            (
                [dir_prefix.as_slice(), &intent_a, &[0x99; 32]].concat(),
                val_a.clone(),
            ),
            // Mismatched pointer for an owned token.
            ([dir_prefix.as_slice(), &intent_b, &token_1].concat(), val_b),
            // Multiple extents in a single directory retirement.
            (
                [dir_prefix.as_slice(), &intent_two, &token_1].concat(),
                val_two,
            ),
            // Truncated value payload.
            (
                [dir_prefix.as_slice(), &intent_a, &token_1].concat(),
                val_a[..val_a.len() - 1].to_vec(),
            ),
        ];
        for (full_key, raw_val) in malformed_keys_and_vals {
            let suffix = directory_release_suffix(&full_key)
                .expect("malformed directory intent must still be recognized");
            assert!(matches!(
                directory_release_items(&slab, suffix, &raw_val),
                Err(Error::Corruption(_))
            ));
        }
        assert_eq!(slab.release_calls.load(Ordering::SeqCst), 0);

        // Unrelated table drop single-owner release format remains separate from token-bearing pins.
        let drop_key_plain = [
            crate::storage::TABLE_KEY_PREFIX,
            &1u64.to_be_bytes(),
            b"/meta/",
            DROP_RELEASE_TAG,
            &intent_a,
        ]
        .concat();
        assert!(manifest_release_suffix(&drop_key_plain).is_none());
        let drop_key_pinned = [drop_key_plain.as_slice(), &token_1].concat();
        assert!(manifest_release_suffix(&drop_key_pinned).is_some());
    }
}
