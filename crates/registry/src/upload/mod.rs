use crate::{
    server::{
        State,
        spool::{StagedBody, StagedObject, StagedPayload},
    },
    storage::{self, encoded},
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
    pub phase: String,
    pub expires: u64,
    pub digest: Option<String>,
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
    pub fn owns(&self, other: &Binding, key: &str) -> Result<()> {
        if self != other
            || !key
                .strip_prefix("upload-data/")
                .and_then(|tail| tail.split_once('/'))
                .is_some_and(|(id, leaf)| id == self.id && !leaf.is_empty() && !leaf.contains('/'))
        {
            return Err(Error::unknown());
        }
        Ok(())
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
    // The queue key is an independent input to cleanup and registration. A
    // valid payload at another upload's address cannot authorize either.
    pub(crate) fn verify_location(&self, entry: &str, expires: u64) -> Result<()> {
        let prefix = format!("intent/{expires:020}/{}/", self.binding.id);
        if !entry
            .strip_prefix(&prefix)
            .is_some_and(|nonce| !nonce.is_empty() && !nonce.contains('/'))
        {
            return Err(Error::unknown());
        }
        Ok(())
    }
}

mod append;
mod cleanup;
mod finish;
mod preflight;
mod start;
pub(crate) use append::append;
pub(crate) use cleanup::{cancel, cleanup, cleanup_intent};
use cleanup::{cleanup_parts, terminal};
pub(crate) use finish::finish;
pub(crate) use preflight::{validate_append, validate_start};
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
