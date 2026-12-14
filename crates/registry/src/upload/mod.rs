use crate::{
    server::{
        State,
        spool::{StagedBody, StagedObject, StagedPayload},
    },
    storage,
    wire::{self, Error, Result},
};
use model::ObjectCondition;
use serde::{Deserialize, Serialize};
use sha2::{
    Digest,
    digest::common::hazmat::{SerializableState, SerializedState},
};
use std::{io::Write, sync::Arc};

#[derive(Serialize, Deserialize, Clone)]
pub(crate) struct Sha256Checkpoint {
    pub total_bytes: u64,
    pub serialized_hex: String,
}

impl Sha256Checkpoint {
    pub fn new() -> Self {
        let state = sha2::Sha256::new().serialize();
        Self {
            total_bytes: 0,
            serialized_hex: model::hex::encode(state.as_slice()),
        }
    }

    pub fn to_hasher(&self) -> Option<sha2::Sha256> {
        let bytes = model::hex::decode_vec(&self.serialized_hex).ok()?;
        let mut state = SerializedState::<sha2::Sha256>::default();
        if bytes.len() != state.len() {
            return None;
        }
        state.as_mut_slice().copy_from_slice(&bytes);
        sha2::Sha256::deserialize(&state).ok()
    }

    pub fn from_hasher(total_bytes: u64, hasher: &sha2::Sha256) -> Self {
        let state = hasher.serialize();
        Self {
            total_bytes,
            serialized_hex: model::hex::encode(state.as_slice()),
        }
    }

    pub fn advance(&self, chunk: &[u8]) -> Option<Self> {
        let mut hasher = self.to_hasher()?;
        hasher.update(chunk);
        let next_total = self.total_bytes.checked_add(chunk.len() as u64)?;
        Some(Self::from_hasher(next_total, &hasher))
    }

    pub fn finish_digest(&self) -> Option<String> {
        let hasher = self.to_hasher()?;
        Some(format!("sha256:{}", model::hex::encode(&hasher.finalize())))
    }
}

#[derive(Serialize, Deserialize, Clone)]
pub(crate) struct Upload {
    #[serde(flatten)]
    pub binding: Binding,
    pub owner: String,
    pub bytes: u64,
    pub parts: u32,
    #[serde(deserialize_with = "UploadPhase::decode")]
    pub phase: UploadPhase,
    pub expires: u64,
    pub digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<String>,
    pub cleanup: u32,
    #[serde(default)]
    pub sha256_state: Option<Sha256Checkpoint>,
}
// Missing identity fields are decoded only to quarantine ambiguous legacy rows.
// No request can use them, even when a repository with the same name exists.
#[derive(Serialize, Deserialize, Clone, Debug, Eq, PartialEq)]
pub(crate) struct Binding {
    pub id: String,
    #[serde(default)]
    pub repo: String,
    #[serde(default)]
    pub incarnation: String,
    #[serde(default)]
    pub dataset: Option<u64>,
}

impl Binding {
    pub fn verify(&self, state: &State) -> Result<()> {
        if self.dataset != Some(state.config.dataset.0)
            || !wire::valid_id(&self.incarnation)
            || wire::repository(&self.repo).is_err()
            || !wire::valid_id(&self.id)
        {
            return Err(Error::unknown());
        }
        Ok(())
    }
    pub fn active(&self, state: &State) -> Result<()> {
        self.verify(state)?;
        storage::active_repo(state, &self.repo, &self.incarnation).map(drop)
    }
    fn private_leaf<'a>(&self, key: &'a str) -> Result<&'a str> {
        key.strip_prefix("upload-data/")
            .and_then(|tail| tail.split_once('/'))
            .filter(|(id, leaf)| *id == self.id && !leaf.is_empty() && !leaf.contains('/'))
            .map(|(_, leaf)| leaf)
            .ok_or_else(Error::unknown)
    }
    pub fn owns(&self, other: &Binding, key: &str) -> Result<()> {
        if self != other {
            return Err(Error::unknown());
        }
        self.private_leaf(key).map(drop)
    }
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Part {
    pub binding: Binding,
    pub key: String,
    pub bytes: u64,
    pub sha256: String,
    pub object_version: String,
}
pub(crate) fn key(id: &str) -> String {
    format!("upload/{id}")
}
pub(crate) fn part_key(id: &str, part: u32) -> String {
    format!("part/{id}/{part:08}")
}
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Intent {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub claimed: bool,
    pub key: String,
    pub bytes: u64,
    #[serde(flatten)]
    pub binding: Binding,
}

impl Intent {
    // The initial intent travels atomically with the PUT, including when it
    // arrives after retirement. A stream starts with an unknown length (0).
    // Keep the queue address independent of the object key so a copied proof
    // cannot authorize a different nonce or inline index.
    pub(crate) fn put_metadata(&self, entry: &str, rev: model::ChunkId) -> Result<Vec<u8>> {
        self.verify_location(entry, Self::expiry(entry)?)?;
        if self.claimed || model::ChunkId::from_bytes(&storage::encoded(self)?) != rev {
            return Err(Error::unknown());
        }
        storage::encoded(&(entry, self))
    }

    pub(crate) fn expiry(entry: &str) -> Result<u64> {
        entry
            .split('/')
            .nth(1)
            .and_then(|value| value.parse().ok())
            .ok_or_else(|| Error::new(500, "UNKNOWN", "invalid intent expiry"))
    }

    // The revision covers only the payload. Bind its private object to the
    // queue nonce before consuming a reservation or deleting any bytes.
    pub(crate) fn verify_location(&self, entry: &str, expires: u64) -> Result<()> {
        let prefix = format!("intent/{expires:020}/{}/", self.binding.id);
        let nonce = entry
            .strip_prefix(&prefix)
            .filter(|n| wire::valid_id(n))
            .ok_or_else(Error::unknown)?;
        let leaf = self.binding.private_leaf(&self.key)?;
        if leaf == nonce {
            return Ok(());
        }
        // Inline writes prepend a zero-padded u32 part index. Match the
        // entire nonce, including its internal UUID separators.
        let (index, suffix) = leaf.split_once('-').ok_or_else(Error::unknown)?;
        let part = index.parse::<u32>().map_err(|_| Error::unknown())?;
        if suffix != nonce || index != format!("{part:08}") {
            return Err(Error::unknown());
        }
        Ok(())
    }
}

mod append;
pub(crate) mod cleanup;
mod finish;
mod phase;
mod preflight;
mod start;
pub(crate) use append::append;
#[cfg(test)]
pub(crate) use append::append_inline;
use cleanup::cleanup_parts;
pub(crate) use cleanup::{cancel, cleanup, cleanup_intent};
pub(crate) use finish::finish;
pub(crate) use phase::{Close, Terminal, UploadPhase};
pub(crate) use preflight::{Admission, validate_start};
pub(crate) use start::{create, get};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn part_provenance_fields_are_required_and_round_trip() {
        assert!(
            serde_json::from_slice::<Part>(br#"{"key":"upload-data/u1/0","bytes":42}"#).is_err()
        );
        assert!(
            serde_json::from_slice::<Part>(
                format!(
                    r#"{{"key":"upload-data/u1/0","bytes":42,"sha256":"sha256:{}"}}"#,
                    "a".repeat(64)
                )
                .as_bytes(),
            )
            .is_err()
        );
        assert!(
            serde_json::from_slice::<Part>(
                format!(
                    r#"{{"key":"upload-data/u1/0","bytes":42,"object_version":"{}"}}"#,
                    "b".repeat(64)
                )
                .as_bytes(),
            )
            .is_err()
        );

        let enriched = Part {
            binding: Binding {
                id: "u1".into(),
                repo: "nebula/echo".into(),
                dataset: Some(1),
                incarnation: wire::id().unwrap(),
            },
            key: "upload-data/u1/0".into(),
            bytes: 42,
            sha256: format!("sha256:{}", "a".repeat(64)),
            object_version: "b".repeat(64),
        };
        let encoded = serde_json::to_vec(&enriched).unwrap();
        let decoded: Part = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded.sha256, enriched.sha256);
        assert_eq!(decoded.object_version, enriched.object_version);
    }
}
