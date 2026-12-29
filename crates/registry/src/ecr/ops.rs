use super::{
    EcrRequestContext,
    errors::{EcrError, EcrErrorCode, map_repo_err},
    types::*,
};
use crate::{
    manifest::{self, Record},
    server::State,
    storage::{self, ImageTagMutability, RepoRecord},
    wire,
};
mod images;
pub(crate) use images::{describe_images, list_images};

const DEFAULT_MAX_RESULTS: usize = 100;
const MAX_PAGE_RESULTS: usize = 1000;
const MAX_BATCH_IDS: usize = 100;

#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
enum TagStatus {
    Any,
    Tagged,
    Untagged,
}

fn parse_tag_status(filter: Option<&ImageFilter>) -> Result<TagStatus, EcrError> {
    match filter.and_then(|f| f.tag_status.as_deref()) {
        None | Some("ANY" | "ALL") => Ok(TagStatus::Any),
        Some("TAGGED") => Ok(TagStatus::Tagged),
        Some("UNTAGGED") => Ok(TagStatus::Untagged),
        Some(other) => Err(EcrError::invalid_parameter(format!(
            "unsupported filter.tagStatus '{other}'"
        ))),
    }
}

fn parse_max_results(max_results: Option<usize>) -> Result<usize, EcrError> {
    let limit = max_results.unwrap_or(DEFAULT_MAX_RESULTS);
    if !(1..=MAX_PAGE_RESULTS).contains(&limit) {
        return Err(EcrError::invalid_parameter(format!(
            "maxResults must be between 1 and {MAX_PAGE_RESULTS}"
        )));
    }
    Ok(limit)
}

fn parse_mutability(raw: Option<&str>) -> Result<ImageTagMutability, EcrError> {
    match raw {
        None | Some("MUTABLE") => Ok(ImageTagMutability::Mutable),
        Some("IMMUTABLE") => Ok(ImageTagMutability::Immutable),
        Some(other) => Err(EcrError::invalid_parameter(format!(
            "invalid imageTagMutability '{other}'"
        ))),
    }
}

fn validate_repo_name(repo: &str) -> Result<(), EcrError> {
    wire::repository(repo).map_err(|err| EcrError::invalid_parameter(err.message))
}

fn ensure_repo_exists(state: &State, repo: &str) -> Result<RepoRecord, EcrError> {
    validate_repo_name(repo)?;
    storage::load_repo(state, repo)?
        .map(|(record, _)| record)
        .ok_or_else(|| EcrError::repository_not_found(repo))
}

fn to_ecr_repo(ctx: &dyn EcrRequestContext, rec: &RepoRecord) -> EcrRepository {
    EcrRepository {
        incarnation: rec.incarnation.clone(),
        repository_arn: ctx.repository_arn(&rec.name),
        registry_id: ctx.registry_id().to_owned(),
        repository_name: rec.name.clone(),
        repository_uri: ctx.repository_uri(&rec.name),
        created_at: rec.created_at_secs,
        image_tag_mutability: rec.image_tag_mutability,
    }
}

fn check_batch_len(len: usize, field: &str) -> Result<(), EcrError> {
    if len == 0 || len > MAX_BATCH_IDS {
        return Err(EcrError::invalid_parameter(format!(
            "{field} must contain between 1 and {MAX_BATCH_IDS} entries"
        )));
    }
    Ok(())
}

fn image_failure(id: ImageIdentifier, code: &str, reason: &str) -> ImageFailure {
    ImageFailure {
        image_id: Some(id),
        failure_code: code.to_owned(),
        failure_reason: reason.to_owned(),
    }
}

pub(crate) fn create_repository(
    state: &State,
    ctx: &dyn EcrRequestContext,
    req: CreateRepositoryReq,
) -> Result<CreateRepositoryResp, EcrError> {
    validate_repo_name(&req.repository_name)?;
    let mutability = parse_mutability(req.image_tag_mutability.as_deref())?;
    let record = storage::create_repo(state, &req.repository_name, mutability)
        .map_err(|err| map_repo_err(&req.repository_name, err))?;
    Ok(CreateRepositoryResp {
        repository: to_ecr_repo(ctx, &record),
    })
}

pub(crate) fn describe_repositories(
    state: &State,
    ctx: &dyn EcrRequestContext,
    req: DescribeRepositoriesReq,
) -> Result<DescribeRepositoriesResp, EcrError> {
    if let Some(names) = req.repository_names.filter(|v| !v.is_empty()) {
        if names.len() > MAX_BATCH_IDS {
            return Err(EcrError::invalid_parameter(format!(
                "repositoryNames may contain at most {MAX_BATCH_IDS} entries"
            )));
        }
        let mut repositories = Vec::with_capacity(names.len());
        for name in &names {
            let rec = ensure_repo_exists(state, name)?;
            repositories.push(to_ecr_repo(ctx, &rec));
        }
        return Ok(DescribeRepositoriesResp {
            repositories,
            next_token: None,
        });
    }
    let limit = parse_max_results(req.max_results)?;
    let (records, more) = storage::list_repo_records(state, "", req.next_token.as_deref(), limit)?;
    let next_token = more
        .then(|| records.last().map(|r| r.name.clone()))
        .flatten();
    let repositories = records.iter().map(|r| to_ecr_repo(ctx, r)).collect();
    Ok(DescribeRepositoriesResp {
        repositories,
        next_token,
    })
}

pub(crate) fn delete_repository(
    state: &State,
    ctx: &dyn EcrRequestContext,
    req: DeleteRepositoryReq,
) -> Result<DeleteRepositoryResp, EcrError> {
    validate_repo_name(&req.repository_name)?;
    let force = req.force.unwrap_or(false);
    let record = storage::delete_repo(
        state,
        &req.repository_name,
        force,
        req.expected_incarnation.as_deref(),
        req.operation_id.as_deref(),
    )
    .map_err(|err| map_repo_err(&req.repository_name, err))?;
    Ok(DeleteRepositoryResp {
        repository: to_ecr_repo(ctx, &record),
    })
}

fn image_reference(
    id: &ImageIdentifier,
) -> Result<&str, (&'static str, &'static str, &'static str)> {
    match (id.image_digest.as_deref(), id.image_tag.as_deref()) {
        (Some(digest), _) if wire::digest(digest).is_err() => Err((
            "InvalidImageDigest",
            "Invalid image digest format",
            "invalid imageDigest",
        )),
        (_, Some(tag)) if !wire::tag(tag) => Err((
            "InvalidImageTag",
            "Invalid image tag format",
            "invalid imageTag",
        )),
        (_, Some(tag)) => Ok(tag),
        (Some(digest), None) => Ok(digest),
        (None, None) => Err((
            "MissingDigestAndTag",
            "Image identifier must contain imageDigest or imageTag",
            "imageId must specify imageDigest or imageTag",
        )),
    }
}

fn resolve_image(
    state: &State,
    repo: &str,
    reference: &str,
    id: &ImageIdentifier,
) -> Result<Record, EcrError> {
    let rec = manifest::resolve(state, repo, reference)?;
    if let (Some(tag), Some(digest)) = (&id.image_tag, &id.image_digest)
        && rec.digest != *digest
    {
        return Err(EcrError::image_not_found(format!(
            "image '{tag}' does not match digest '{digest}'"
        )));
    }
    Ok(rec)
}

fn missing_image(id: ImageIdentifier) -> ImageFailure {
    image_failure(id, "ImageNotFound", "Requested image not found")
}

fn batch_reference<'a>(
    id: &'a ImageIdentifier,
    failures: &mut Vec<ImageFailure>,
) -> Option<&'a str> {
    match image_reference(id) {
        Ok(reference) => Some(reference),
        Err((code, reason, _)) => {
            failures.push(image_failure(id.clone(), code, reason));
            None
        }
    }
}

fn batch_record(
    state: &State,
    repo: &str,
    id: &ImageIdentifier,
    failures: &mut Vec<ImageFailure>,
) -> Result<Option<Record>, EcrError> {
    let Some(reference) = batch_reference(id, failures) else {
        return Ok(None);
    };
    match resolve_image(state, repo, reference, id) {
        Ok(rec) => Ok(Some(rec)),
        Err(err) if err.code == EcrErrorCode::ImageNotFoundException => {
            failures.push(missing_image(id.clone()));
            Ok(None)
        }
        Err(err) => Err(err),
    }
}

pub(crate) fn batch_get_image(
    state: &State,
    ctx: &dyn EcrRequestContext,
    req: BatchGetImageReq,
) -> Result<BatchGetImageResp, EcrError> {
    let _repo = ensure_repo_exists(state, &req.repository_name)?;
    check_batch_len(req.image_ids.len(), "imageIds")?;
    let mut images = Vec::new();
    let mut failures = Vec::new();
    for id in req.image_ids {
        let Some(rec) = batch_record(state, &req.repository_name, &id, &mut failures)? else {
            continue;
        };
        if let Some(accepted) = req.accepted_media_types.as_ref()
            && !accepted.is_empty()
            && !accepted.iter().any(|media| media == &rec.media)
        {
            failures.push(image_failure(
                id,
                "ImageNotFound",
                "Manifest media type not in acceptedMediaTypes",
            ));
            continue;
        }
        let bytes = manifest::read_bytes(state, &rec)?;
        let image_manifest = String::from_utf8(bytes)
            .map_err(|_| EcrError::server("stored manifest is not valid UTF-8"))?;
        images.push(EcrImage {
            registry_id: ctx.registry_id().to_owned(),
            repository_name: req.repository_name.clone(),
            image_id: ImageIdentifier {
                image_digest: Some(rec.digest),
                image_tag: id.image_tag,
            },
            image_manifest,
            image_manifest_media_type: Some(rec.media),
        });
    }
    Ok(BatchGetImageResp { images, failures })
}

pub(crate) fn batch_delete_image(
    state: &State,
    req: BatchDeleteImageReq,
) -> Result<BatchDeleteImageResp, EcrError> {
    let repo = ensure_repo_exists(state, &req.repository_name)?;
    check_batch_len(req.image_ids.len(), "imageIds")?;
    let mut deleted = Vec::new();
    let mut failures = Vec::new();
    for id in req.image_ids {
        if let Some(tag) = id.image_tag.as_deref() {
            let Some(rec) = batch_record(state, &req.repository_name, &id, &mut failures)? else {
                continue;
            };
            manifest::remove(state, &req.repository_name, tag, None)?;
            deleted.push(ImageIdentifier {
                image_digest: Some(rec.digest),
                image_tag: Some(tag.to_owned()),
            });
        } else if let Some(digest) = batch_reference(&id, &mut failures) {
            let marker_rev = storage::active_repo(state, &repo.name, &repo.incarnation)?;
            let Some((rec, rev)) = storage::load_manifest(state, &repo.name, digest)? else {
                failures.push(missing_image(id));
                continue;
            };
            let mut after = None;
            loop {
                let tags = storage::digest_tags(state, &repo, &rec, after.as_deref(), 256)?;
                after = tags.last().cloned();
                let full = tags.len() == 256;
                for tag in tags {
                    let Some((current, rev)) = storage::load_tag(state, &repo.name, &tag)? else {
                        continue;
                    };
                    if current.digest != rec.digest || current.incarnation != rec.incarnation {
                        continue;
                    }
                    storage::delete_tag_if_rev(state, &repo.name, &tag, rev)?;
                    deleted.push(ImageIdentifier {
                        image_digest: Some(rec.digest.clone()),
                        image_tag: Some(tag),
                    });
                }
                if !full {
                    break;
                }
            }
            manifest::retire(state, (&repo, marker_rev), &rec, rev)?;
            deleted.push(ImageIdentifier {
                image_digest: Some(rec.digest),
                image_tag: None,
            });
        }
    }
    Ok(BatchDeleteImageResp {
        image_ids: deleted,
        failures,
    })
}

pub(crate) fn batch_check_layer_availability(
    state: &State,
    req: BatchCheckLayerAvailabilityReq,
) -> Result<BatchCheckLayerAvailabilityResp, EcrError> {
    let _repo = ensure_repo_exists(state, &req.repository_name)?;
    check_batch_len(req.layer_digests.len(), "layerDigests")?;
    let mut layers = Vec::new();
    let mut failures = Vec::new();
    for digest in req.layer_digests {
        if wire::digest(&digest).is_err() {
            failures.push(LayerFailure {
                layer_digest: Some(digest),
                failure_code: "InvalidLayerDigest".to_owned(),
                failure_reason: "Invalid layer digest format".to_owned(),
            });
            continue;
        }
        match storage::blobs::resolve(state, &req.repository_name, &digest) {
            Ok(object) => layers.push(Layer {
                layer_digest: digest,
                layer_availability: "AVAILABLE".to_owned(),
                layer_size: Some(object.size),
                media_type: None,
            }),
            Err(e) if e.status == 404 => layers.push(Layer {
                layer_digest: digest,
                layer_availability: "UNAVAILABLE".to_owned(),
                layer_size: None,
                media_type: None,
            }),
            Err(err) => return Err(err.into()),
        }
    }
    Ok(BatchCheckLayerAvailabilityResp { layers, failures })
}

pub(crate) fn put_image(
    state: &State,
    ctx: &dyn EcrRequestContext,
    req: PutImageReq,
) -> Result<PutImageResp, EcrError> {
    let _ = ensure_repo_exists(state, &req.repository_name)?;
    if req.image_manifest.len() > state.config.max_manifest_bytes {
        return Err(EcrError::limit_exceeded("imageManifest exceeds size limit"));
    }
    if let Some(tag) = req.image_tag.as_deref()
        && !wire::tag(tag)
    {
        return Err(EcrError::invalid_parameter("invalid imageTag"));
    }
    let actual_digest = wire::sha(req.image_manifest.as_bytes());
    if let Some(expected_digest) = req.image_digest.as_deref() {
        wire::digest(expected_digest)
            .map_err(|_| EcrError::invalid_parameter("invalid imageDigest"))?;
        if expected_digest != actual_digest {
            return Err(EcrError::invalid_parameter(
                "imageDigest does not match imageManifest content",
            ));
        }
    }
    let reference = req
        .image_tag
        .clone()
        .unwrap_or_else(|| actual_digest.clone());
    let record = manifest::commit_manifest(
        state,
        &req.repository_name,
        reference,
        req.image_manifest.as_bytes(),
        req.image_manifest_media_type.as_deref(),
    )
    .map_err(|err| match err {
        manifest::CommitError::ImmutableTag { repo, tag } => {
            EcrError::image_tag_already_exists(&tag, &repo)
        }
        manifest::CommitError::Wire(wire) => EcrError::from(wire),
    })?;
    Ok(PutImageResp {
        image: EcrImage {
            registry_id: ctx.registry_id().to_owned(),
            repository_name: req.repository_name,
            image_id: ImageIdentifier {
                image_digest: Some(record.digest),
                image_tag: req.image_tag,
            },
            image_manifest: req.image_manifest,
            image_manifest_media_type: Some(record.media),
        },
    })
}
