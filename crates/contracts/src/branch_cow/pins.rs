//! Typed CoW history pins and retirement fencing keys shared across storage layers.

use crate::{branch::BranchId, containers::RetireKind};
use model::{DatasetId, Error, Result, binary::read_u64_be};

pub const PREFIX: &[u8] = b"\x82branch_ts_pin/";
pub const RETIRE_FENCE_PREFIX: &[u8] = b"\x82branch_retire/";

const SCOPE_GLOBAL: u8 = 0;
const SCOPE_DATASET: u8 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum HistoryPinScope {
    Global,
    Dataset(DatasetId),
}

impl HistoryPinScope {
    pub fn dataset(self) -> Option<DatasetId> {
        match self {
            Self::Global => None,
            Self::Dataset(dataset) => Some(dataset),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HistoryPinKind {
    Branch,
    PitSaga,
    Retention { expires_at_ms: u64 },
    TimeTravelPoint,
}

impl HistoryPinKind {
    pub fn active(self, now_ms: u64) -> bool {
        match self {
            Self::Retention { expires_at_ms } => now_ms < expires_at_ms,
            Self::Branch | Self::PitSaga | Self::TimeTravelPoint => true,
        }
    }

    pub fn value(self) -> Vec<u8> {
        match self {
            Self::Retention { expires_at_ms } => expires_at_ms.to_be_bytes().to_vec(),
            Self::Branch | Self::PitSaga | Self::TimeTravelPoint => Vec::new(),
        }
    }

    fn tag(self) -> u8 {
        match self {
            Self::Branch => 1,
            Self::PitSaga => 2,
            Self::Retention { .. } => 3,
            Self::TimeTravelPoint => 4,
        }
    }
}

/// Reverse lookup for pins acquired by a catalog owner. NUL cannot start a
/// branch ID, so neither state nor a child edge can alias this row.
pub fn owner_key(generation: u64, kind: HistoryPinKind, id: &BranchId) -> Vec<u8> {
    [
        super::BRANCH_STATE_PREFIX,
        b"\0pins/",
        &[kind.tag()],
        &generation.to_be_bytes(),
        id.as_bytes(),
    ]
    .concat()
}

pub fn encode_scopes(include_global: bool, datasets: &[DatasetId]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + datasets.len() * 8);
    out.push(u8::from(include_global));
    for dataset in datasets {
        out.extend_from_slice(&dataset.0.to_be_bytes());
    }
    out
}

pub fn decode_scopes(raw: &[u8]) -> Result<Vec<HistoryPinScope>> {
    let Some((&global, rest)) = raw.split_first() else {
        return Err(Error::corruption("invalid history pin ownership"));
    };
    if global > 1 {
        return Err(Error::corruption("invalid history pin ownership"));
    }
    let (chunks, trailing) = rest.as_chunks::<8>();
    if !trailing.is_empty() {
        return Err(Error::corruption("invalid history pin ownership"));
    }
    let mut scopes = Vec::with_capacity(usize::from(global) + chunks.len());
    if global == 1 {
        scopes.push(HistoryPinScope::Global);
    }
    for chunk in chunks {
        scopes.push(HistoryPinScope::Dataset(DatasetId(u64::from_be_bytes(
            *chunk,
        ))));
    }
    Ok(scopes)
}

pub fn generation_prefix(generation: u64) -> Vec<u8> {
    [PREFIX, &generation.to_be_bytes()].concat()
}

pub fn key(
    generation: u64,
    scope: HistoryPinScope,
    kind: HistoryPinKind,
    id: &BranchId,
) -> Vec<u8> {
    let mut key = generation_prefix(generation);
    match scope {
        HistoryPinScope::Global => key.push(SCOPE_GLOBAL),
        HistoryPinScope::Dataset(dataset) => {
            key.push(SCOPE_DATASET);
            key.extend_from_slice(&dataset.0.to_be_bytes());
        }
    }
    key.push(kind.tag());
    key.extend_from_slice(id.as_str().as_bytes());
    key
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HistoryPin<'a> {
    pub generation: u64,
    pub scope: HistoryPinScope,
    pub kind: HistoryPinKind,
    pub id: &'a str,
}

pub fn decode<'a>(key: &'a [u8], value: &[u8]) -> Result<HistoryPin<'a>> {
    let rest = key
        .strip_prefix(PREFIX)
        .filter(|rest| rest.len() >= 10)
        .ok_or_else(|| Error::corruption("invalid history pin key"))?;
    let generation = read_u64_be(&rest[..8])?;
    let (scope, tail) = match rest[8] {
        SCOPE_GLOBAL => (HistoryPinScope::Global, &rest[9..]),
        SCOPE_DATASET if rest.len() >= 18 => (
            HistoryPinScope::Dataset(DatasetId(read_u64_be(&rest[9..17])?)),
            &rest[17..],
        ),
        _ => return Err(Error::corruption("invalid history pin scope")),
    };
    let (&kind_tag, id_bytes) = tail
        .split_first()
        .ok_or_else(|| Error::corruption("invalid history pin key"))?;
    let kind = match kind_tag {
        1 if value.is_empty() => HistoryPinKind::Branch,
        2 if value.is_empty() => HistoryPinKind::PitSaga,
        3 if value.len() == 8 => HistoryPinKind::Retention {
            expires_at_ms: read_u64_be(value)?,
        },
        4 if value.is_empty() => HistoryPinKind::TimeTravelPoint,
        _ => return Err(Error::corruption("invalid history pin value")),
    };
    let id =
        std::str::from_utf8(id_bytes).map_err(|_| Error::corruption("invalid history pin ID"))?;
    BranchId::validate_str(id).map_err(|_| Error::corruption("invalid history pin ID"))?;
    Ok(HistoryPin {
        generation,
        scope,
        kind,
        id,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::branch::MAX_BRANCH_ID_BYTES;

    #[test]
    fn pin_ids_use_branch_rules_and_keep_wire_layout() -> Result<()> {
        let retention = HistoryPinKind::Retention { expires_at_ms: 42 };
        assert!(retention.active(41));
        assert!(!retention.active(42));
        for scope in [
            HistoryPinScope::Global,
            HistoryPinScope::Dataset(DatasetId(9)),
        ] {
            let scope_bytes: Vec<u8> = match scope {
                HistoryPinScope::Global => vec![SCOPE_GLOBAL],
                HistoryPinScope::Dataset(ds) => {
                    [&[SCOPE_DATASET][..], &ds.0.to_be_bytes()].concat()
                }
            };
            for (tag, kind) in [
                (1, HistoryPinKind::Branch),
                (2, HistoryPinKind::PitSaga),
                (3, retention),
                (4, HistoryPinKind::TimeTravelPoint),
            ] {
                let mut raw =
                    [PREFIX, &7u64.to_be_bytes(), scope_bytes.as_slice(), &[tag]].concat();
                for name in ["a", &"x".repeat(MAX_BRANCH_ID_BYTES)] {
                    let encoded = key(7, scope, kind, &BranchId::parse(name)?);
                    assert_eq!(encoded, [raw.as_slice(), name.as_bytes()].concat());
                    let pin = decode(&encoded, &kind.value())?;
                    assert_eq!(
                        (pin.generation, pin.scope, pin.kind, pin.id),
                        (7, scope, kind, name)
                    );
                }
                let header = raw.len();
                for invalid in [
                    b"".as_slice(),
                    b"bad id",
                    b"a\0b",
                    b"\xff",
                    &[b'x'; MAX_BRANCH_ID_BYTES + 1],
                ] {
                    raw.truncate(header);
                    raw.extend_from_slice(invalid);
                    assert!(matches!(
                        decode(&raw, &kind.value()),
                        Err(Error::Corruption(_))
                    ));
                }
            }
        }
        assert_eq!(
            decode_scopes(&encode_scopes(true, &[DatasetId(3), DatasetId(9)]))?,
            vec![
                HistoryPinScope::Global,
                HistoryPinScope::Dataset(DatasetId(3)),
                HistoryPinScope::Dataset(DatasetId(9)),
            ]
        );
        assert!(matches!(decode_scopes(&[]), Err(Error::Corruption(_))));
        assert!(matches!(decode_scopes(&[2]), Err(Error::Corruption(_))));
        assert!(matches!(
            decode_scopes(&[0, 1, 2, 3]),
            Err(Error::Corruption(_))
        ));
        Ok(())
    }
}
