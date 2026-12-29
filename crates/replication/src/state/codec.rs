//! Deterministic sealed binary codec (`RPM1`) for Tier 1 state
//! built on [`model::binary`].

use super::{META_BINARY_BYTES, META_CODEC_MAGIC, ReplMeta};
use contracts::replication::{AuthorityTerm, ReplicaGroupId, ReplicaId};
use model::{
    Error, Result,
    binary::{BLAKE3_TRAILER_LEN, Endian, open_sealed_frame, read_bytes, seal_versioned_frame},
};

pub(super) fn encode_meta(meta: &ReplMeta) -> Result<[u8; META_BINARY_BYTES]> {
    meta.validate()?;
    let body_len = META_BINARY_BYTES - META_CODEC_MAGIC.len() - 2 - BLAKE3_TRAILER_LEN;
    let frame = seal_versioned_frame(
        META_CODEC_MAGIC,
        meta.version,
        Endian::Little,
        body_len,
        |w| {
            w.write_bytes(&meta.group.0);
            w.write_bytes(&meta.replica.0);
            w.write_u64_le(meta.current_term.0);
            w.write_u64_le(meta.committed_order);
            w.write_u64_le(meta.committed_term.0);
            for id in [meta.voted_for, meta.leader] {
                w.write_bytes(&id.map_or([0; 16], |id| id.0));
            }
            Ok(())
        },
    )?;
    read_bytes::<META_BINARY_BYTES>(&frame)
}

pub(super) fn decode_meta(bytes: &[u8]) -> Result<ReplMeta> {
    if bytes.len() != META_BINARY_BYTES {
        return Err(Error::Corruption(
            "corrupt replication metadata: invalid binary length".into(),
        ));
    }
    let mut r = open_sealed_frame(
        bytes,
        META_CODEC_MAGIC,
        ReplMeta::VERSION,
        Endian::Little,
        "replication metadata",
    )?;
    let meta = ReplMeta {
        version: ReplMeta::VERSION,
        group: ReplicaGroupId(r.read_bytes::<16>()?),
        replica: ReplicaId(r.read_bytes::<16>()?),
        current_term: AuthorityTerm(r.read_u64_le()?),
        committed_order: r.read_u64_le()?,
        committed_term: AuthorityTerm(r.read_u64_le()?),
        voted_for: Some(ReplicaId(r.read_bytes::<16>()?)).filter(|id| id.0 != [0; 16]),
        leader: Some(ReplicaId(r.read_bytes::<16>()?)).filter(|id| id.0 != [0; 16]),
    };
    r.finish()?;
    meta.validate()?;
    Ok(meta)
}
