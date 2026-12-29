//! Durable multipart sessions, part storage, completion, and bounded listings.
//!
//! All multipart state and part data are owned by [`crate::PersistentState`]
//! (fully stateless gateway with zero local-disk spool directories).

mod combiner;
mod common;
mod complete;
mod copy_part;
mod listing;
mod part;
mod quota;
mod reader;
mod records;
mod session;
#[cfg(feature = "test-support")]
pub mod test_support;
pub mod web;

pub(crate) use combiner::MultipartCreateCombiner;
pub(crate) use complete::complete;
pub(crate) use copy_part::copy_part;
pub(crate) use listing::{parts, uploads};
pub(crate) use part::upload;
pub(crate) use records::{S3Tables, initialize};
pub(crate) use session::{abort, cleanup_state, create};

use std::collections::BTreeMap;

use contracts::object_meta::ObjectMeta;
use serde::{Deserialize, Serialize};

const SESSION_CHARGE: u64 = 64 * 1024;
const PART_CHARGE: u64 = 4096;
const RETRIES: usize = 16;

#[derive(Clone, Serialize, Deserialize)]
struct Completion {
    signature: String,
    etag: String,
    generation: u64,
}

#[derive(Clone, Serialize, Deserialize)]
struct Session {
    version: u8,
    bucket: String,
    key: String,
    owner: String,
    created: u64,
    touched: u64,
    metadata: ObjectMeta,
    completed: Option<Completion>,
    #[serde(deserialize_with = "Option::deserialize")]
    checksum_algorithm: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    branch: Option<contracts::branch::BranchSelector>,
}

#[derive(Clone, Serialize, Deserialize)]
struct StoredPart {
    version: u8,
    number: i32,
    data: String,
    bytes: u64,
    etag: String,
    modified: u64,
    checksums: BTreeMap<String, String>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Upload {
    id: String,
    #[serde(deserialize_with = "Option::deserialize")]
    web: Option<web::Metadata>,
    dataset: u64,
    sequence: u64,
    session: Session,
    phase: Phase,
    inflight: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
enum Phase {
    Open,
    Completing {
        signature: String,
        condition: Frozen,
        publication_signature: [u8; 32],
    },
    Done,
    Aborting,
}

#[derive(Clone, Serialize, Deserialize)]
enum Frozen {
    Missing,
    Version([u8; 32]),
}

impl Frozen {
    fn condition(&self) -> model::ObjectCondition {
        match self {
            Self::Missing => model::ObjectCondition::Missing,
            Self::Version(version) => {
                model::ObjectCondition::Version(model::ObjectVersion(*version))
            }
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct Intent {
    id: String,
    upload: String,
    part: i32,
    dataset: u64,
    new_data: String,
    new_charge: u64,
    old_data: Option<String>,
    old_charge: u64,
    published: bool,
}

#[derive(Clone, Serialize, Deserialize)]
struct PartRecord {
    dataset: u64,
    part: StoredPart,
}

struct Loaded<T> {
    value: T,
    rev: model::ChunkId,
}

fn data_key(upload: &str, data: &str) -> String {
    format!("data/{upload}/{data}")
}

fn dataset_key_val(dataset: u64) -> String {
    format!("{dataset:020}")
}

fn ttl_sk(upload: &Upload) -> String {
    format!("{:020}/{}", upload.session.touched, upload.id)
}

fn index_prefix(bucket: &str, owner: &str) -> String {
    use sha2::Digest;
    format!(
        "i/{bucket}/{}/",
        model::hex::encode(&sha2::Sha256::digest(owner.as_bytes()))
    )
}

fn ordered_key(key: &str) -> String {
    key.replace('\0', "\0\u{1}") + "\0\0"
}

fn web_index_prefix(bucket: &str, owner: &str) -> String {
    use sha2::Digest;
    let mut hash = sha2::Sha256::new();
    hash.update((bucket.len() as u64).to_be_bytes());
    hash.update(bucket.as_bytes());
    hash.update(owner.as_bytes());
    format!("wi/{}/", model::hex::encode(&hash.finalize()))
}

fn object_sort_key(upload: &Upload) -> String {
    if upload.web.is_some() {
        return format!(
            "{}{}",
            web_index_prefix(&upload.session.bucket, &upload.session.owner),
            upload.id
        );
    }
    format!(
        "{}{}{}",
        index_prefix(&upload.session.bucket, &upload.session.owner),
        ordered_key(&upload.session.key),
        upload.id
    )
}
