use super::{Record, by_digest, delete::Orphan, json};
use crate::{
    server::{Gateway, State},
    storage::{self, encoded},
    wire::{self, Error, Reply, Result},
};
use hyper::body::Body as _;

pub(super) struct PutManifestCommand {
    pub(super) repo: String,
    pub(super) reference: String,
    pub(super) headers: http::HeaderMap,
    pub(super) body: hyper::body::Incoming,
}

impl PutManifestCommand {
    pub(super) async fn execute(self, gateway: &Gateway) -> Result<Reply> {
        let max_bytes = gateway.state.config.max_manifest_bytes;
        let upper = self.body.size_hint().upper().unwrap_or(max_bytes as u64);
        if upper > max_bytes as u64 {
            return Err(Error::new(413, "SIZE_INVALID", "manifest too large"));
        }
        let charge = (upper as usize * 4)
            .saturating_add(65536)
            .min(max_bytes * 4);
        let memory = gateway.json_memory_size(charge).await?;
        let bytes = crate::server::manifest_bytes(self.body, max_bytes).await?;
        let media = extract_media_type(&self.headers)?;
        let location_repo = self.repo.clone();
        let repo = self.repo;
        let reference = self.reference;
        let (record, memory) = gateway
            .work(move |state| {
                let _memory = memory;
                let record = commit_manifest(&state, &repo, reference, &bytes, media.as_deref())
                    .map_err(CommitError::into_wire)?;
                Ok((record, _memory))
            })
            .await?;

        let mut response = wire::empty(201);
        wire::header(
            &mut response,
            "location",
            &gateway.location(&format!("/v2/{location_repo}/manifests/{}", record.digest)),
        );
        wire::header(&mut response, "docker-content-digest", &record.digest);
        if let Some(subject) = record.subject {
            wire::header(&mut response, "oci-subject", &subject);
        }
        drop(memory);
        Ok(response)
    }
}

fn extract_media_type(headers: &http::HeaderMap) -> Result<Option<String>> {
    let Some(header) = headers.get("content-type") else {
        return Ok(None);
    };
    let raw = header.to_str().map_err(|_| Error::invalid_manifest())?;
    let head = raw.split_once(';').map_or(raw, |(head, _)| head).trim();
    Ok(Some(head.to_owned()))
}

pub(crate) enum CommitError {
    ImmutableTag { repo: String, tag: String },
    Wire(Error),
}

impl From<Error> for CommitError {
    fn from(err: Error) -> Self {
        Self::Wire(err)
    }
}

impl CommitError {
    pub(crate) fn into_wire(self) -> Error {
        match self {
            Self::ImmutableTag { repo, tag } => Error::new(
                400,
                "DENIED",
                format!(
                    "The image tag '{tag}' already exists in the '{repo}' repository and cannot be overwritten because the repository is immutable"
                ),
            ),
            Self::Wire(err) => err,
        }
    }
}

pub(crate) fn commit_manifest(
    state: &State,
    repo: &str,
    reference: String,
    bytes: &[u8],
    media: Option<&str>,
) -> std::result::Result<Record, CommitError> {
    let _guard = state.lock_repository(repo);
    let digest = wire::sha(bytes);
    if reference.starts_with("sha256:") && reference != digest {
        return Err(Error::new(
            400,
            "DIGEST_INVALID",
            "manifest bytes do not match requested digest",
        )
        .into());
    }
    let document = json::parse(bytes, media)?;
    check_tag_immutability(state, repo, &reference, &digest)?;
    verify_dependencies(state, repo, &document)?;
    let marker = storage::ensure_repo(state, repo)?;
    let tag = wire::tag(&reference).then_some(reference.as_str());
    if let Some((record, rev)) = storage::load_manifest(state, repo, &digest)? {
        storage::put_manifest_bundle(
            state,
            &marker,
            tag,
            &record,
            storage::Publication::Existing(rev),
        )?;
        return Ok(record);
    }
    let record = build_record(repo, &digest, bytes.len() as u64, document)?;
    stage_and_publish(state, &marker, tag, bytes, &record)?;
    Ok(record)
}

fn check_tag_immutability(
    state: &State,
    repo: &str,
    reference: &str,
    digest: &str,
) -> std::result::Result<(), CommitError> {
    if !wire::tag(reference) {
        return Ok(());
    }
    let Some((repo_rec, _)) = storage::load_repo(state, repo)? else {
        return Ok(());
    };
    if repo_rec.image_tag_mutability != storage::ImageTagMutability::Immutable {
        return Ok(());
    }
    match super::resolve(state, repo, reference) {
        Ok(existing) if existing.digest != digest => Err(CommitError::ImmutableTag {
            repo: repo.to_owned(),
            tag: reference.to_owned(),
        }),
        Ok(_) => Ok(()),
        Err(err) if err.status == 404 && err.code == "MANIFEST_UNKNOWN" => Ok(()),
        Err(err) => Err(CommitError::Wire(err)),
    }
}

fn verify_dependencies(state: &State, repo: &str, document: &json::Document) -> Result<()> {
    let is_index = document.is_index();
    for descriptor in document.dependencies() {
        if is_index {
            verify_index_child(state, repo, descriptor)?;
        }
        let size = resolve_dependency_size(state, repo, is_index, &descriptor.digest)?;
        if size != descriptor.size {
            return Err(Error::new(
                400,
                "MANIFEST_BLOB_UNKNOWN",
                "descriptor size does not match referenced content",
            ));
        }
    }
    Ok(())
}

fn verify_index_child(state: &State, repo: &str, descriptor: &json::Descriptor) -> Result<()> {
    let child = by_digest(state, repo, &descriptor.digest).map_err(|error| {
        if error.status == 404 {
            Error::new(
                400,
                "MANIFEST_BLOB_UNKNOWN",
                "referenced manifest is not published",
            )
        } else {
            error
        }
    })?;
    if child.size != descriptor.size || child.media != descriptor.media {
        return Err(Error::new(
            400,
            "MANIFEST_BLOB_UNKNOWN",
            "index descriptor differs from published manifest",
        ));
    }
    Ok(())
}

fn resolve_dependency_size(state: &State, repo: &str, is_index: bool, digest: &str) -> Result<u64> {
    let result = if is_index {
        let key = by_digest(state, repo, digest)?.key;
        state
            .objects
            .head_object(state.config.dataset, &key)
            .map_err(Error::from)
            .map(|o| o.size)
    } else {
        storage::blobs::resolve(state, repo, digest).map(|live| live.size)
    };
    match result {
        Ok(size) => Ok(size),
        Err(e) if e.status == 404 => Err(Error::new(
            400,
            "MANIFEST_BLOB_UNKNOWN",
            "referenced content absent from repository",
        )),
        Err(error) => Err(error),
    }
}

fn build_record(
    repo: &str,
    digest: &str,
    byte_len: u64,
    document: json::Document,
) -> Result<Record> {
    let incarnation = wire::id()?;
    let pushed_at_secs = storage::now();
    let artifact_type = document.artifact_type();
    Ok(Record {
        digest: digest.to_owned(),
        key: format!("{}/{}", wire::manifest_key(repo, digest), incarnation),
        size: byte_len,
        media: document.media,
        incarnation,
        subject: document.subject.map(|subject| subject.digest),
        artifact_type,
        annotations: document.annotations,
        pushed_at_secs,
    })
}

fn stage_and_publish(
    state: &State,
    marker: &storage::RepoRecord,
    tag: Option<&str>,
    bytes: &[u8],
    record: &Record,
) -> Result<()> {
    let orphan_key = format!(
        "manifest-gc/{:020}/{}",
        storage::now() + state.config.upload_ttl.as_secs(),
        wire::id()?
    );
    let orphan = Orphan {
        repo: marker.name.clone(),
        claimed: false,
        digest: record.digest.clone(),
        key: record.key.clone(),
    };
    let rev = storage::put_manifest_gc(state, &orphan_key, &encoded(&orphan)?, None)?;
    #[cfg(test)]
    if let Some(hook) = state.tables.before_stage.lock().take() {
        hook();
    }
    state.objects.put_object(
        state.config.dataset,
        &record.key,
        &mut std::io::Cursor::new(bytes),
        model::ObjectCondition::Missing,
        record.digest.as_bytes(),
    )?;
    storage::put_manifest_bundle(
        state,
        marker,
        tag,
        record,
        storage::Publication::Staged(&orphan_key, rev),
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_media_type_strips_parameters() {
        let mut headers = http::HeaderMap::new();
        assert_eq!(extract_media_type(&headers).unwrap(), None);

        headers.insert(
            "content-type",
            http::HeaderValue::from_static(
                "application/vnd.oci.image.manifest.v1+json; charset=utf-8",
            ),
        );
        assert_eq!(
            extract_media_type(&headers).unwrap().as_deref(),
            Some("application/vnd.oci.image.manifest.v1+json")
        );
    }
}
