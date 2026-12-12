use super::{
    EcrRequestContext,
    errors::{EcrError, map_repo_err},
    types::*,
};
use crate::{
    manifest::{self, Record, Tag},
    server::State,
    storage::{self, ImageTagMutability, RepoRecord},
    wire,
};
use std::collections::{BTreeMap, HashMap};

const DEFAULT_MAX_RESULTS: usize = 100;
const MAX_PAGE_RESULTS: usize = 1000;
const MAX_BATCH_IDS: usize = 100;
const INTERNAL_QUERY_PAGE: usize = 256;

#[derive(Clone, Copy, PartialEq, Eq)]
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

fn load_all_manifests(state: &State, repo: &str) -> Result<Vec<Record>, EcrError> {
    let mut out = Vec::new();
    let mut after: Option<String> = None;
    loop {
        let (batch, more) =
            storage::list_manifests(state, repo, after.as_deref(), INTERNAL_QUERY_PAGE)?;
        let last = batch.last().map(|(rec, _)| rec.digest.clone());
        out.extend(batch.into_iter().map(|(rec, _)| rec));
        if !more || last.is_none() {
            break;
        }
        after = last;
    }
    Ok(out)
}

fn load_all_tags(state: &State, repo: &str) -> Result<Vec<Tag>, EcrError> {
    let mut out = Vec::new();
    let mut after: Option<String> = None;
    loop {
        let (batch, more) = storage::list_tags(state, repo, after.as_deref(), INTERNAL_QUERY_PAGE)?;
        let last = batch.last().map(|(tag, _)| tag.name.clone());
        out.extend(batch.into_iter().map(|(tag, _)| tag));
        if !more || last.is_none() {
            break;
        }
        after = last;
    }
    Ok(out)
}

fn live_tags_by_digest(manifests: &[Record], tags: Vec<Tag>) -> HashMap<String, Vec<String>> {
    let incarnations: HashMap<&str, &str> = manifests
        .iter()
        .map(|rec| (rec.digest.as_str(), rec.incarnation.as_str()))
        .collect();
    let mut grouped: HashMap<String, Vec<String>> = HashMap::new();
    for tag in tags {
        if incarnations
            .get(tag.digest.as_str())
            .is_some_and(|inc| *inc == tag.incarnation)
        {
            grouped.entry(tag.digest).or_default().push(tag.name);
        }
    }
    for names in grouped.values_mut() {
        names.sort();
    }
    grouped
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

fn image_id_cursor(id: &ImageIdentifier) -> String {
    let digest = id.image_digest.as_deref().unwrap_or("");
    let tag = id.image_tag.as_deref().unwrap_or("");
    format!("{digest}\0{tag}")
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

pub(crate) fn list_images(state: &State, req: ListImagesReq) -> Result<ListImagesResp, EcrError> {
    let _repo = ensure_repo_exists(state, &req.repository_name)?;
    let status = parse_tag_status(req.filter.as_ref())?;
    let limit = parse_max_results(req.max_results)?;
    let manifests = load_all_manifests(state, &req.repository_name)?;
    let tags_by_digest =
        live_tags_by_digest(&manifests, load_all_tags(state, &req.repository_name)?);

    let mut entries: Vec<(String, ImageIdentifier)> = Vec::new();
    let mut push_id = |digest: &str, tag: Option<String>| {
        let id = ImageIdentifier {
            image_digest: Some(digest.to_owned()),
            image_tag: tag,
        };
        entries.push((image_id_cursor(&id), id));
    };
    for rec in &manifests {
        let tags = tags_by_digest
            .get(&rec.digest)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        if status != TagStatus::Untagged {
            for tag in tags {
                push_id(&rec.digest, Some(tag.clone()));
            }
        }
        if status != TagStatus::Tagged && tags.is_empty() {
            push_id(&rec.digest, None);
        }
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let filtered: Vec<(String, ImageIdentifier)> = match req.next_token.as_deref() {
        Some(cursor) => entries
            .into_iter()
            .filter(|(k, _)| k.as_str() > cursor)
            .collect(),
        None => entries,
    };
    let more = filtered.len() > limit;
    let page: Vec<(String, ImageIdentifier)> = filtered.into_iter().take(limit).collect();
    let next_token = more.then(|| page.last().map(|(k, _)| k.clone())).flatten();
    let image_ids = page.into_iter().map(|(_, id)| id).collect();
    Ok(ListImagesResp {
        image_ids,
        next_token,
    })
}

pub(crate) fn describe_images(
    state: &State,
    ctx: &dyn EcrRequestContext,
    req: DescribeImagesReq,
) -> Result<DescribeImagesResp, EcrError> {
    let _repo = ensure_repo_exists(state, &req.repository_name)?;
    let status = parse_tag_status(req.filter.as_ref())?;
    let manifests = load_all_manifests(state, &req.repository_name)?;
    let tags_by_digest =
        live_tags_by_digest(&manifests, load_all_tags(state, &req.repository_name)?);

    if let Some(ids) = req.image_ids.filter(|v| !v.is_empty()) {
        if ids.len() > MAX_BATCH_IDS {
            return Err(EcrError::invalid_parameter(format!(
                "imageIds may contain at most {MAX_BATCH_IDS} entries"
            )));
        }
        let mut by_digest: BTreeMap<String, Record> = BTreeMap::new();
        for id in &ids {
            let rec = resolve_requested_id(state, &req.repository_name, id)?;
            by_digest.insert(rec.digest.clone(), rec);
        }
        let image_details = by_digest
            .into_values()
            .map(|rec| build_image_detail(ctx, &req.repository_name, rec, &tags_by_digest))
            .collect();
        return Ok(DescribeImagesResp {
            image_details,
            next_token: None,
        });
    }

    let limit = parse_max_results(req.max_results)?;
    let mut records: Vec<Record> = manifests
        .into_iter()
        .filter(|rec| {
            let has_tags = tags_by_digest
                .get(&rec.digest)
                .is_some_and(|tags| !tags.is_empty());
            match status {
                TagStatus::Any => true,
                TagStatus::Tagged => has_tags,
                TagStatus::Untagged => !has_tags,
            }
        })
        .collect();
    records.sort_by(|a, b| a.digest.cmp(&b.digest));
    if let Some(cursor) = req.next_token.as_deref() {
        records.retain(|rec| rec.digest.as_str() > cursor);
    }
    let more = records.len() > limit;
    let page: Vec<Record> = records.into_iter().take(limit).collect();
    let next_token = more
        .then(|| page.last().map(|r| r.digest.clone()))
        .flatten();
    let image_details = page
        .into_iter()
        .map(|rec| build_image_detail(ctx, &req.repository_name, rec, &tags_by_digest))
        .collect();
    Ok(DescribeImagesResp {
        image_details,
        next_token,
    })
}

fn build_image_detail(
    ctx: &dyn EcrRequestContext,
    repo: &str,
    rec: Record,
    tags_by_digest: &HashMap<String, Vec<String>>,
) -> ImageDetail {
    let image_tags = tags_by_digest
        .get(&rec.digest)
        .filter(|tags| !tags.is_empty())
        .cloned();
    ImageDetail {
        registry_id: ctx.registry_id().to_owned(),
        repository_name: repo.to_owned(),
        image_digest: rec.digest,
        image_tags,
        image_size_in_bytes: rec.size,
        image_manifest_media_type: rec.media,
        image_pushed_at: rec.pushed_at_secs,
    }
}

fn resolve_requested_id(
    state: &State,
    repo: &str,
    id: &ImageIdentifier,
) -> Result<Record, EcrError> {
    if let Some(digest) = id.image_digest.as_deref() {
        wire::digest(digest).map_err(|_| EcrError::invalid_parameter("invalid imageDigest"))?;
    }
    if let Some(tag) = id.image_tag.as_deref()
        && !wire::tag(tag)
    {
        return Err(EcrError::invalid_parameter("invalid imageTag"));
    }
    match (id.image_digest.as_deref(), id.image_tag.as_deref()) {
        (None, None) => Err(EcrError::invalid_parameter(
            "imageId must specify imageDigest or imageTag",
        )),
        (Some(digest), Some(tag)) => {
            let rec = manifest::resolve(state, repo, tag)
                .map_err(|_| EcrError::image_not_found(format!("image '{tag}' not found")))?;
            if rec.digest != digest {
                return Err(EcrError::image_not_found(format!(
                    "image '{tag}' does not match digest '{digest}'"
                )));
            }
            Ok(rec)
        }
        (None, Some(tag)) => manifest::resolve(state, repo, tag)
            .map_err(|_| EcrError::image_not_found(format!("image '{tag}' not found"))),
        (Some(digest), None) => manifest::by_digest(state, repo, digest)
            .map_err(|_| EcrError::image_not_found(format!("image '{digest}' not found"))),
    }
}

fn validate_batch_image_id(id: &ImageIdentifier) -> Result<(), ImageFailure> {
    if id
        .image_digest
        .as_deref()
        .is_some_and(|d| wire::digest(d).is_err())
    {
        return Err(image_failure(
            id.clone(),
            "InvalidImageDigest",
            "Invalid image digest format",
        ));
    }
    if id.image_tag.as_deref().is_some_and(|t| !wire::tag(t)) {
        return Err(image_failure(
            id.clone(),
            "InvalidImageTag",
            "Invalid image tag format",
        ));
    }
    if id.image_digest.is_none() && id.image_tag.is_none() {
        return Err(image_failure(
            id.clone(),
            "MissingDigestAndTag",
            "Image identifier must contain imageDigest or imageTag",
        ));
    }
    Ok(())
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
        if let Err(failure) = validate_batch_image_id(&id) {
            failures.push(failure);
            continue;
        }
        let Ok(rec) = resolve_requested_id(state, &req.repository_name, &id) else {
            failures.push(image_failure(
                id,
                "ImageNotFound",
                "Requested image not found",
            ));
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
    let _repo = ensure_repo_exists(state, &req.repository_name)?;
    check_batch_len(req.image_ids.len(), "imageIds")?;
    let mut deleted = Vec::new();
    let mut failures = Vec::new();
    for id in req.image_ids {
        if let Err(failure) = validate_batch_image_id(&id) {
            failures.push(failure);
            continue;
        }
        if let Some(tag) = id.image_tag.as_deref() {
            let Ok(rec) = resolve_requested_id(state, &req.repository_name, &id) else {
                failures.push(image_failure(
                    id,
                    "ImageNotFound",
                    "Requested image not found",
                ));
                continue;
            };
            manifest::remove(state, &req.repository_name, tag, None)?;
            deleted.push(ImageIdentifier {
                image_digest: Some(rec.digest),
                image_tag: Some(tag.to_owned()),
            });
        } else if let Some(digest) = id.image_digest.as_deref() {
            let Ok(rec) = manifest::by_digest(state, &req.repository_name, digest) else {
                failures.push(image_failure(
                    id,
                    "ImageNotFound",
                    "Requested image not found",
                ));
                continue;
            };
            for tag in load_all_tags(state, &req.repository_name)? {
                if tag.digest == rec.digest && tag.incarnation == rec.incarnation {
                    let _ = manifest::remove(state, &req.repository_name, &tag.name, None);
                    deleted.push(ImageIdentifier {
                        image_digest: Some(rec.digest.clone()),
                        image_tag: Some(tag.name),
                    });
                }
            }
            manifest::remove(state, &req.repository_name, digest, None)?;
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
        let key = wire::blob_key(&req.repository_name, &digest);
        match state.objects.head_object(state.config.dataset, &key) {
            Ok(object) => layers.push(Layer {
                layer_digest: digest,
                layer_availability: "AVAILABLE".to_owned(),
                layer_size: Some(object.size),
                media_type: None,
            }),
            Err(model::Error::NotFound) => layers.push(Layer {
                layer_digest: digest,
                layer_availability: "UNAVAILABLE".to_owned(),
                layer_size: None,
                media_type: None,
            }),
            Err(err) => return Err(wire::Error::from(err).into()),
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
