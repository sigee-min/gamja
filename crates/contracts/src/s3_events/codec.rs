//! Sealed BLAKE3 binary codec for durable [`super::S3ObjectEvent`] records (`Magic::S3ObjectEvent`).
#![forbid(unsafe_code)]

use super::{
    ObjectCreatedKind, ObjectRemovedKind, S3EventOwner, S3EventPublicationSource, S3ObjectEvent,
    S3ObjectEventKind,
};
use crate::binary_serde::{LenWidth, WireConfig, decode_sealed, encode_sealed};
use model::{
    DatasetId, Error, Result,
    binary::{BinaryReader, BinaryWriter, Endian, Magic},
};

const CODEC_VERSION: u16 = 3;
const MAX_BUCKET_BYTES: usize = 256;
const MAX_KEY_BYTES: usize = 4096;
const MAX_VERSION_ID_BYTES: usize = 256;
const MAX_ETAG_BYTES: usize = 256;
pub const MAX_CONTENT_TYPE_BYTES: usize = 1024;
const MAX_PRINCIPAL_BYTES: usize = 512;

const S3_EVENT_WIRE: WireConfig = WireConfig {
    endian: Endian::Big,
    str_len: LenWidth::U16,
    seq_len: LenWidth::U16,
    max_str_bytes: MAX_KEY_BYTES,
    max_bytes: MAX_KEY_BYTES,
    max_seq_len: 0,
    max_depth: 4,
    reject_non_finite_floats: false,
    label: "S3ObjectEvent",
};

pub const MAX_SOURCE_BYTES: usize =
    4 + MAX_BUCKET_BYTES + crate::shield::MAX_CALLER_PRINCIPAL_BYTES + MAX_ENCODED_OWNER_BYTES;

impl<K> S3EventPublicationSource<K> {
    /// The surrounding approval record identifies the operation.
    pub fn write_identity(&self, out: &mut BinaryWriter) -> Result<()> {
        out.write_str_u16(&self.bucket, MAX_BUCKET_BYTES, "S3 bucket", Endian::Big)?;
        out.write_str_u16(
            &self.principal,
            crate::shield::MAX_CALLER_PRINCIPAL_BYTES,
            "S3 principal",
            Endian::Big,
        )?;
        write_owner(out, &self.owner)
    }

    pub fn read_identity(input: &mut BinaryReader<'_>, kind: K) -> Result<Self> {
        Ok(Self {
            kind,
            bucket: input
                .read_str_u16(MAX_BUCKET_BYTES, "S3 bucket", Endian::Big)?
                .to_owned(),
            principal: input
                .read_str_u16(
                    crate::shield::MAX_CALLER_PRINCIPAL_BYTES,
                    "S3 principal",
                    Endian::Big,
                )?
                .to_owned(),
            owner: read_owner(input)?,
        })
    }
}

pub(super) fn event_kind_to_tag(kind: S3ObjectEventKind) -> u8 {
    match kind {
        S3ObjectEventKind::ObjectCreated(ObjectCreatedKind::Put) => 1,
        S3ObjectEventKind::ObjectCreated(ObjectCreatedKind::Copy) => 2,
        S3ObjectEventKind::ObjectCreated(ObjectCreatedKind::CompleteMultipartUpload) => 3,
        S3ObjectEventKind::ObjectRemoved(ObjectRemovedKind::Delete) => 4,
        S3ObjectEventKind::ObjectRemoved(ObjectRemovedKind::DeleteMarkerCreated) => 5,
    }
}

pub(super) fn tag_to_event_kind(tag: u8) -> Result<S3ObjectEventKind> {
    match tag {
        1 => Ok(S3ObjectEventKind::ObjectCreated(ObjectCreatedKind::Put)),
        2 => Ok(S3ObjectEventKind::ObjectCreated(ObjectCreatedKind::Copy)),
        3 => Ok(S3ObjectEventKind::ObjectCreated(
            ObjectCreatedKind::CompleteMultipartUpload,
        )),
        4 => Ok(S3ObjectEventKind::ObjectRemoved(ObjectRemovedKind::Delete)),
        5 => Ok(S3ObjectEventKind::ObjectRemoved(
            ObjectRemovedKind::DeleteMarkerCreated,
        )),
        _ => Err(Error::corruption("invalid S3ObjectEvent kind tag")),
    }
}

/// Encode the event owner in durable event and approval records.
pub(super) fn write_owner(w: &mut BinaryWriter, owner: &S3EventOwner) -> Result<()> {
    match owner {
        S3EventOwner::Unverified => w.write_u8(0),
        S3EventOwner::Verified {
            namespace,
            bucket_generation,
        } => {
            crate::authz::validate_namespace(namespace)?;
            w.write_u8(1);
            w.write_str_u16(
                namespace,
                MAX_PRINCIPAL_BYTES,
                "owner namespace",
                Endian::Big,
            )?;
            w.write_str_u16(
                bucket_generation,
                MAX_BUCKET_BYTES,
                "owner generation",
                Endian::Big,
            )?;
        }
    }
    Ok(())
}

/// Decode the event owner from a durable event or approval record.
pub(super) fn read_owner(r: &mut BinaryReader<'_>) -> Result<S3EventOwner> {
    match r.read_u8()? {
        0 => Ok(S3EventOwner::Unverified),
        1 => {
            let namespace = r.read_str_u16(MAX_PRINCIPAL_BYTES, "owner namespace", Endian::Big)?;
            crate::authz::validate_namespace(namespace)
                .map_err(|_| Error::corruption("invalid event owner namespace"))?;
            let bucket_generation =
                r.read_str_u16(MAX_BUCKET_BYTES, "owner generation", Endian::Big)?;
            Ok(S3EventOwner::Verified {
                namespace: namespace.to_owned(),
                bucket_generation: bucket_generation.to_owned(),
            })
        }
        _ => Err(Error::corruption("invalid S3 event owner tag")),
    }
}

const MAX_ENCODED_OWNER_BYTES: usize = 5 + MAX_PRINCIPAL_BYTES + MAX_BUCKET_BYTES;

fn check_event_bounds(e: &S3ObjectEvent, decode: bool) -> Result<()> {
    let err = |msg: &'static str| {
        if decode {
            Error::corruption(msg)
        } else {
            Error::InvalidArgument(msg.into())
        }
    };
    if e.bucket.is_empty()
        || e.bucket.len() > MAX_BUCKET_BYTES
        || e.key.is_empty()
        || e.key.len() > MAX_KEY_BYTES
        || e.version_id
            .as_deref()
            .is_some_and(|s| s.len() > MAX_VERSION_ID_BYTES)
        || e.etag.as_deref().is_some_and(|s| s.len() > MAX_ETAG_BYTES)
        || e.content_type
            .as_deref()
            .is_some_and(|s| s.len() > MAX_CONTENT_TYPE_BYTES)
        || e.principal.len() > MAX_PRINCIPAL_BYTES
    {
        return Err(err("invalid S3ObjectEvent field"));
    }
    if let S3EventOwner::Verified {
        namespace,
        bucket_generation,
    } = &e.owner
    {
        if namespace.len() > MAX_PRINCIPAL_BYTES || bucket_generation.len() > MAX_BUCKET_BYTES {
            return Err(err("S3ObjectEvent owner field exceeds bound"));
        }
        crate::authz::validate_namespace(namespace).map_err(|e| {
            if decode {
                Error::corruption("invalid event owner namespace")
            } else {
                e
            }
        })?;
    }
    Ok(())
}

/// Encode [`S3ObjectEvent`] into a BLAKE3-sealed `GJS3EV01` binary frame.
pub fn encode_s3_object_event(e: &S3ObjectEvent) -> Result<Vec<u8>> {
    check_event_bounds(e, false)?;
    encode_sealed(
        Magic::S3ObjectEvent.as_bytes(),
        CODEC_VERSION,
        64 + e.bucket.len() + e.key.len() + e.principal.len(),
        &(
            e.seq,
            e.dataset.0,
            &e.bucket,
            &e.key,
            &e.version_id,
            &e.etag,
            &e.content_type,
            e.size,
            event_kind_to_tag(e.event),
            &e.principal,
            e.at_ms,
            &e.owner,
        ),
        S3_EVENT_WIRE,
    )
}

/// Decode a BLAKE3-sealed `GJS3EV01` binary frame into an [`S3ObjectEvent`].
pub fn decode_s3_object_event(raw: &[u8]) -> Result<S3ObjectEvent> {
    let (
        seq,
        dataset,
        bucket,
        key,
        version_id,
        etag,
        content_type,
        size,
        tag,
        principal,
        at_ms,
        owner,
    ) = decode_sealed(
        raw,
        Magic::S3ObjectEvent.as_bytes(),
        CODEC_VERSION,
        S3_EVENT_WIRE,
    )?;
    let event = S3ObjectEvent {
        seq,
        dataset: DatasetId(dataset),
        bucket,
        key,
        version_id,
        etag,
        content_type,
        size,
        event: tag_to_event_kind(tag)?,
        principal,
        owner,
        at_ms,
    };
    check_event_bounds(&event, true)?;
    Ok(event)
}
