//! Binary wire codecs for `/v1/catalog` (`contracts::containers::Directory` + `UploadActivity`,
//! commands `80..=86`).

use super::{Decoder, Encoder};
use contracts::containers::{BucketLifecycle, Container, Create, Kind};
use model::{DatasetId, Error, Result};

pub(crate) const PATH: &str = "/v1/catalog";

pub(crate) const CMD_LIST: u8 = 80;
pub(crate) const CMD_CREATE: u8 = 81;
pub(crate) const CMD_DELETE: u8 = 82;
pub(crate) const CMD_RESOLVE: u8 = 83;
pub(crate) const CMD_LEASE_ENTER: u8 = 84;
pub(crate) const CMD_LEASE_RELEASE: u8 = 85;
pub(crate) const CMD_UPLOAD_ACTIVITY: u8 = 86;

/// Default TTL requested by `CatalogClient::enter` (30 seconds).
pub(crate) const DEFAULT_LEASE_TTL_MS: u32 = 30_000;
/// Maximum TTL granted by the server for a remote catalog lease (60 seconds).
pub(crate) const MAX_LEASE_TTL_MS: u32 = 60_000;
/// Maximum containers encoded in one `CATALOG_LIST` reply.
pub(crate) const MAX_CATALOG_CONTAINERS: usize = 512;

pub(crate) fn encode_kind(enc: &mut Encoder, kind: Kind) {
    enc.u8(match kind {
        Kind::Bucket => 0,
        Kind::Share => 1,
    });
}

pub(crate) fn decode_kind(dec: &mut Decoder<'_>) -> Result<Kind> {
    match dec.u8()? {
        0 => Ok(Kind::Bucket),
        1 => Ok(Kind::Share),
        _ => Err(Error::InvalidArgument(
            "invalid catalog container kind".into(),
        )),
    }
}

pub(crate) fn encode_lifecycle(enc: &mut Encoder, state: &BucketLifecycle) -> Result<()> {
    match state {
        BucketLifecycle::Absent { retired_through } => {
            enc.u8(0);
            enc.u64(*retired_through);
        }
        BucketLifecycle::Active(c) => {
            enc.u8(1);
            encode_container(enc, c)?;
        }
        BucketLifecycle::Reserved(c) => {
            enc.u8(2);
            encode_container(enc, c)?;
        }
    }
    Ok(())
}
pub(crate) fn decode_lifecycle(dec: &mut Decoder<'_>) -> Result<BucketLifecycle> {
    match dec.u8()? {
        0 => Ok(BucketLifecycle::Absent {
            retired_through: dec.u64()?,
        }),
        1 => Ok(BucketLifecycle::Active(decode_container(dec)?)),
        2 => Ok(BucketLifecycle::Reserved(decode_container(dec)?)),
        _ => Err(Error::corruption("invalid bucket lifecycle state")),
    }
}

pub(crate) fn encode_container(enc: &mut Encoder, c: &Container) -> Result<()> {
    encode_kind(enc, c.kind);
    enc.string(&c.name)?;
    enc.string(&c.id)?;
    enc.u64(c.dataset);
    enc.u64(c.revision);
    enc.u32(c.slot);
    enc.u8(u8::from(c.read_only));
    encode_opt_string(enc, c.creation_token.as_deref())?;
    Ok(())
}

pub(crate) fn decode_container(dec: &mut Decoder<'_>) -> Result<Container> {
    let kind = decode_kind(dec)?;
    let name = dec.string()?;
    let id = dec.string()?;
    let dataset = dec.u64()?;
    let revision = dec.u64()?;
    let slot = dec.u32()?;
    let read_only = match dec.u8()? {
        0 => false,
        1 => true,
        _ => return Err(Error::Corruption("invalid container read_only flag".into())),
    };
    let creation_token = decode_opt_string(dec)?;
    Ok(Container {
        kind,
        name,
        id,
        dataset,
        revision,
        slot,
        read_only,
        creation_token,
    })
}

pub(crate) fn encode_create(enc: &mut Encoder, req: &Create) -> Result<()> {
    encode_kind(enc, req.kind);
    enc.string(&req.name)?;
    enc.u8(u8::from(req.read_only));
    encode_opt_u32(enc, req.uid);
    encode_opt_u32(enc, req.gid);
    encode_opt_u32(enc, req.mode);
    encode_opt_string(enc, req.creation_token.as_deref())?;
    Ok(())
}

pub(crate) fn decode_create(dec: &mut Decoder<'_>) -> Result<Create> {
    let kind = decode_kind(dec)?;
    let name = dec.string()?;
    let read_only = match dec.u8()? {
        0 => false,
        1 => true,
        _ => {
            return Err(Error::InvalidArgument(
                "invalid catalog read_only flag".into(),
            ));
        }
    };
    let uid = decode_opt_u32(dec)?;
    let gid = decode_opt_u32(dec)?;
    let mode = decode_opt_u32(dec)?;
    let creation_token = decode_opt_string(dec)?;
    Ok(Create {
        kind,
        name,
        read_only,
        uid,
        gid,
        mode,
        creation_token,
    })
}

pub(crate) fn encode_dataset(enc: &mut Encoder, dataset: DatasetId) {
    enc.u64(dataset.0);
}

pub(crate) fn decode_dataset(dec: &mut Decoder<'_>) -> Result<DatasetId> {
    Ok(DatasetId(dec.u64()?))
}

fn encode_opt_u32(enc: &mut Encoder, val: Option<u32>) {
    match val {
        None => enc.u8(0),
        Some(v) => {
            enc.u8(1);
            enc.u32(v);
        }
    }
}

fn decode_opt_u32(dec: &mut Decoder<'_>) -> Result<Option<u32>> {
    match dec.u8()? {
        0 => Ok(None),
        1 => Ok(Some(dec.u32()?)),
        _ => Err(Error::InvalidArgument("invalid optional u32 tag".into())),
    }
}

pub(crate) fn encode_opt_string(enc: &mut Encoder, val: Option<&str>) -> Result<()> {
    match val {
        None => {
            enc.u8(0);
            Ok(())
        }
        Some(v) => {
            enc.u8(1);
            enc.string(v)
        }
    }
}

pub(crate) fn decode_opt_string(dec: &mut Decoder<'_>) -> Result<Option<String>> {
    match dec.u8()? {
        0 => Ok(None),
        1 => Ok(Some(dec.string()?)),
        _ => Err(Error::Corruption("invalid optional string tag".into())),
    }
}
