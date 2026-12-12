//! Dataset history pins and retirement fencing keys shared by branch and object storage.

use crate::containers::RetireKind;
use model::{DatasetId, Error, Result, binary::read_u64_be};

pub const PREFIX: &[u8] = b"\x82branch_ts_pin/";
pub const RETIRE_FENCE_PREFIX: &[u8] = b"\x82branch_retire/";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HistoryPinKind {
    Branch,
    PitSaga,
    Retention { expires_at_ms: u64 },
}

impl HistoryPinKind {
    pub fn active(self, now_ms: u64) -> bool {
        match self {
            Self::Retention { expires_at_ms } => now_ms < expires_at_ms,
            Self::Branch | Self::PitSaga => true,
        }
    }

    pub fn value(self) -> Vec<u8> {
        match self {
            Self::Retention { expires_at_ms } => expires_at_ms.to_be_bytes().to_vec(),
            Self::Branch | Self::PitSaga => Vec::new(),
        }
    }

    fn tag(self) -> u8 {
        match self {
            Self::Branch => 1,
            Self::PitSaga => 2,
            Self::Retention { .. } => 3,
        }
    }
}

pub fn generation_prefix(generation: u64) -> Vec<u8> {
    [PREFIX, &generation.to_be_bytes()].concat()
}

pub fn key(generation: u64, dataset: DatasetId, kind: HistoryPinKind, id: &str) -> Vec<u8> {
    let mut key = generation_prefix(generation);
    key.extend_from_slice(&dataset.0.to_be_bytes());
    key.push(kind.tag());
    key.extend_from_slice(id.as_bytes());
    key
}

pub struct HistoryPin<'a> {
    pub generation: u64,
    pub dataset: DatasetId,
    pub kind: HistoryPinKind,
    pub id: &'a str,
}

pub fn decode<'a>(key: &'a [u8], value: &[u8]) -> Result<HistoryPin<'a>> {
    let rest = key
        .strip_prefix(PREFIX)
        .filter(|rest| rest.len() > 17)
        .ok_or_else(|| Error::corruption("invalid dataset history pin key"))?;
    let kind = match rest[16] {
        1 if value.is_empty() => HistoryPinKind::Branch,
        2 if value.is_empty() => HistoryPinKind::PitSaga,
        3 if value.len() == 8 => HistoryPinKind::Retention {
            expires_at_ms: read_u64_be(value)?,
        },
        _ => return Err(Error::corruption("invalid dataset history pin value")),
    };
    Ok(HistoryPin {
        generation: read_u64_be(&rest[..8])?,
        dataset: DatasetId(read_u64_be(&rest[8..16])?),
        kind,
        id: std::str::from_utf8(&rest[17..])
            .map_err(|_| Error::corruption("invalid dataset history pin ID"))?,
    })
}

pub fn retire_fence_prefix(dataset: DatasetId) -> Vec<u8> {
    [RETIRE_FENCE_PREFIX, &dataset.0.to_be_bytes()].concat()
}

/// Dataset IDs are never reused. The dataset and record kind identify the retirement operation.
pub fn retire_fence_key(dataset: DatasetId, kind: RetireKind) -> Vec<u8> {
    let mut key = retire_fence_prefix(dataset);
    key.extend_from_slice(kind.prefix().as_bytes());
    key
}

pub fn retire_fence_keys(dataset: DatasetId) -> [Vec<u8>; RetireKind::ALL.len()] {
    RetireKind::ALL.map(|kind| retire_fence_key(dataset, kind))
}
