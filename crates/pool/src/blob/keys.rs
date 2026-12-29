use super::format::ManifestId;
use model::{DatasetId, Error, OperationId, Result};

pub const PREFIX: &[u8] = b"\x80pool/blob/v1/";
pub(crate) const MANIFEST: u8 = b'm';
pub(crate) const STAGE: u8 = b's';
pub(crate) const SHARED_MANIFEST: u8 = b'n';
const KIND_BYTES: usize = PREFIX.len() + 1;
const BASE_BYTES: usize = KIND_BYTES + 8;
pub(crate) const MANIFEST_PREFIX_BYTES: usize = BASE_BYTES + 16;
pub(crate) const MANIFEST_KEY_BYTES: usize = BASE_BYTES + 24;

fn key<const N: usize>(kind: u8, dataset: DatasetId, suffix: &[u8]) -> [u8; N] {
    let mut key = [0; N];
    key[..PREFIX.len()].copy_from_slice(PREFIX);
    key[PREFIX.len()] = kind;
    key[KIND_BYTES..BASE_BYTES].copy_from_slice(&dataset.0.to_be_bytes());
    key[BASE_BYTES..].copy_from_slice(suffix);
    key
}

pub(crate) fn schema() -> [u8; KIND_BYTES] {
    kind_prefix(b'v')
}

pub(crate) fn stage(dataset: DatasetId, operation: OperationId) -> [u8; BASE_BYTES + 16] {
    key(STAGE, dataset, &operation.0.to_be_bytes())
}

pub(crate) fn manifest_prefix(
    dataset: DatasetId,
    id: impl Into<ManifestId>,
) -> [u8; MANIFEST_PREFIX_BYTES] {
    let id = id.into();
    key::<MANIFEST_PREFIX_BYTES>(MANIFEST, dataset, &id.0.to_be_bytes())
}

pub(crate) fn shared_manifest(dataset: DatasetId, id: ManifestId) -> [u8; BASE_BYTES + 16] {
    key(SHARED_MANIFEST, dataset, &id.0.to_be_bytes())
}

pub(crate) fn decode_shared_manifest_key(key: &[u8]) -> Result<(DatasetId, ManifestId)> {
    let prefix = kind_prefix(SHARED_MANIFEST);
    let bytes = key
        .strip_prefix(prefix.as_slice())
        .filter(|b| b.len() == 24)
        .ok_or_else(|| Error::Corruption("invalid shared Manifest key".into()))?;
    Ok((
        DatasetId(model::binary::read_u64_be(&bytes[..8])?),
        ManifestId(model::binary::read_u128_be(&bytes[8..])?),
    ))
}

pub(crate) fn manifest_key(
    dataset: DatasetId,
    operation: impl Into<ManifestId>,
    offset: u64,
) -> [u8; MANIFEST_KEY_BYTES] {
    let operation = operation.into();
    let mut suffix = [0; 24];
    suffix[..16].copy_from_slice(&operation.0.to_be_bytes());
    suffix[16..].copy_from_slice(&offset.to_be_bytes());
    key(MANIFEST, dataset, &suffix)
}

pub(crate) fn manifest_key_inclusive(
    dataset: DatasetId,
    operation: impl Into<ManifestId>,
    offset: u64,
) -> [u8; MANIFEST_KEY_BYTES + 1] {
    let base = manifest_key(dataset, operation, offset);
    let mut inclusive = [0; MANIFEST_KEY_BYTES + 1];
    inclusive[..MANIFEST_KEY_BYTES].copy_from_slice(&base);
    inclusive
}

pub(crate) fn kind_prefix(kind: u8) -> [u8; KIND_BYTES] {
    let mut key = [0; KIND_BYTES];
    key[..PREFIX.len()].copy_from_slice(PREFIX);
    key[PREFIX.len()] = kind;
    key
}

pub(crate) fn dataset_prefix(kind: u8, dataset: DatasetId) -> [u8; BASE_BYTES] {
    key::<BASE_BYTES>(kind, dataset, &[])
}

pub(crate) fn decode_stage(key: &[u8]) -> Result<(DatasetId, OperationId)> {
    let prefix = kind_prefix(STAGE);
    let rest = key
        .strip_prefix(prefix.as_slice())
        .filter(|b| b.len() == 24)
        .ok_or_else(|| Error::Corruption("invalid native stage key".into()))?;
    Ok((
        DatasetId(model::binary::read_u64_be(&rest[..8])?),
        OperationId(model::binary::read_u128_be(&rest[8..])?),
    ))
}

pub(crate) fn offset(key: &[u8], prefix: &[u8]) -> Result<u64> {
    let bytes = key
        .strip_prefix(prefix)
        .filter(|b| b.len() == 8)
        .ok_or_else(|| Error::Corruption("invalid native Manifest offset key".into()))?;
    model::binary::read_u64_be(bytes)
}
