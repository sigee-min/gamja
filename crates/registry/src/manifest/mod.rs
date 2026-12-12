mod delete;
mod get;
pub(crate) mod json;
mod put;

use crate::{
    server::{Gateway, State},
    storage,
    wire::{self, Error, Reply, Result},
};
use model::ChunkId;
use serde::{Deserialize, Serialize};

pub(crate) use delete::{Orphan, cleanup, reclaim, remove, retire};
pub(crate) use put::{CommitError, commit_manifest};

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Record {
    pub digest: String,
    pub key: String,
    pub media: String,
    pub size: u64,
    pub incarnation: String,
    pub subject: Option<String>,
    pub artifact_type: Option<String>,
    pub annotations: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pub pushed_at_secs: u64,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Tag {
    pub digest: String,
    pub incarnation: String,
    pub name: String,
}

pub(crate) fn revision(rev: ChunkId) -> String {
    model::hex::encode(&rev.0)
}

pub(crate) fn by_digest(state: &State, repo: &str, digest: &str) -> Result<Record> {
    storage::load_manifest(state, repo, digest)?
        .map(|(record, _)| record)
        .ok_or_else(|| Error::new(404, "MANIFEST_UNKNOWN", "manifest unknown in repository"))
}

pub(crate) fn resolve(state: &State, repo: &str, reference: &str) -> Result<Record> {
    if reference.starts_with("sha256:") {
        return by_digest(state, repo, reference);
    }
    let (tag, _) = storage::load_tag(state, repo, reference)?
        .ok_or_else(|| Error::new(404, "MANIFEST_UNKNOWN", "manifest tag unknown"))?;
    let record = by_digest(state, repo, &tag.digest)?;
    if record.incarnation != tag.incarnation {
        return Err(Error::new(
            404,
            "MANIFEST_UNKNOWN",
            "manifest tag no longer exists",
        ));
    }
    Ok(record)
}

pub(crate) fn read_bytes(state: &State, record: &Record) -> Result<Vec<u8>> {
    let max_bytes = state.config.max_manifest_bytes as u64;
    if record.size > max_bytes {
        return Err(Error::new(413, "SIZE_INVALID", "manifest too large"));
    }
    let object = state
        .objects
        .head_object(state.config.dataset, &record.key)
        .map_err(|err| match err {
            model::Error::NotFound => {
                Error::new(404, "MANIFEST_UNKNOWN", "manifest content missing")
            }
            other => other.into(),
        })?;
    if object.size != record.size {
        return Err(Error::new(500, "UNKNOWN", "manifest size mismatch"));
    }
    let mut bytes = Vec::with_capacity(object.size as usize);
    state
        .objects
        .get_range(&object, 0, object.size, &mut bytes)?;
    Ok(bytes)
}

pub(crate) async fn handle(
    gateway: &Gateway,
    repo: String,
    reference: String,
    method: http::Method,
    headers: http::HeaderMap,
    body: hyper::body::Incoming,
) -> Result<Reply> {
    validate_reference(&reference, &method)?;
    match method {
        http::Method::PUT => {
            put::PutManifestCommand {
                repo,
                reference,
                headers,
                body,
            }
            .execute(gateway)
            .await
        }
        http::Method::GET => {
            get::GetManifestCommand {
                repo,
                reference,
                headers,
                head: false,
            }
            .execute(gateway)
            .await
        }
        http::Method::HEAD => {
            get::GetManifestCommand {
                repo,
                reference,
                headers,
                head: true,
            }
            .execute(gateway)
            .await
        }
        http::Method::DELETE => {
            delete::DeleteManifestCommand { repo, reference }
                .execute(gateway)
                .await
        }
        _ => Err(Error::new(
            405,
            "UNSUPPORTED",
            "manifest operation unsupported",
        )),
    }
}

fn validate_reference(reference: &str, method: &http::Method) -> Result<()> {
    if wire::tag(reference) || wire::digest(reference).is_ok() {
        return Ok(());
    }
    Err(
        if matches!(*method, http::Method::GET | http::Method::HEAD) {
            Error::new(404, "MANIFEST_UNKNOWN", "manifest reference unknown")
        } else {
            Error::new(400, "MANIFEST_INVALID", "invalid manifest reference")
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_reference_maps_status_by_method() {
        assert!(validate_reference("v1.0", &http::Method::PUT).is_ok());
        assert!(
            validate_reference(&format!("sha256:{}", "a".repeat(64)), &http::Method::GET).is_ok()
        );
        let get_err = validate_reference("bad/ref", &http::Method::GET).unwrap_err();
        assert_eq!(get_err.status, 404);
        let put_err = validate_reference("bad/ref", &http::Method::PUT).unwrap_err();
        assert_eq!(put_err.status, 400);
    }
}
