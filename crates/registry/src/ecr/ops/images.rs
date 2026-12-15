use super::*;
use std::collections::BTreeMap;

// One manifest range (+ one lookahead), at most one resumed point and
// one index range per evaluated digest. A detail is never split across pages.
const MANIFEST_BUDGET: usize = 32;
const DETAIL_TAG_LIMIT: usize = 256;
const DETAIL_PAGE_BYTES: usize = 1024 * 1024;

#[derive(serde::Deserialize, serde::Serialize)]
struct Cursor {
    repo: String,
    describe: bool,
    filter: TagStatus,
    digest: String,
    tag: Option<String>,
}

impl Cursor {
    fn start(
        repo: &RepoRecord,
        describe: bool,
        filter: TagStatus,
        token: Option<&str>,
    ) -> Result<Self, EcrError> {
        let Some(token) = token else {
            return Ok(Self {
                repo: repo.incarnation.clone(),
                describe,
                filter,
                digest: String::new(),
                tag: None,
            });
        };
        let invalid = || EcrError::invalid_parameter("invalid or mismatched nextToken");
        let c: Self = serde_json::from_str(token).map_err(|_| invalid())?;
        if c.repo != repo.incarnation
            || c.describe != describe
            || c.filter != filter
            || wire::digest(&c.digest).is_err()
            || c.tag
                .as_deref()
                .is_some_and(|t| describe || filter == TagStatus::Untagged || !wire::tag(t))
        {
            return Err(invalid());
        }
        Ok(c)
    }

    fn records(
        &self,
        state: &State,
        repo: &RepoRecord,
        limit: usize,
    ) -> Result<(Vec<Record>, bool), EcrError> {
        let mut records = Vec::new();
        if self.tag.is_some()
            && let Some((rec, _)) = storage::load_manifest(state, &repo.name, &self.digest)?
        {
            records.push(rec);
        }
        let after = (!self.digest.is_empty()).then_some(self.digest.as_str());
        let (rows, more) =
            storage::list_manifests(state, &repo.name, after, limit.clamp(4, MANIFEST_BUDGET))?;
        records.extend(rows.into_iter().map(|(rec, _)| rec));
        Ok((records, more))
    }

    fn finish(
        self,
        state: &State,
        repo: &RepoRecord,
        more: bool,
    ) -> Result<Option<String>, EcrError> {
        storage::active_repo(state, &repo.name, &repo.incarnation)?;
        more.then(|| {
            serde_json::to_string(&self).map_err(|_| EcrError::server("cursor encoding failed"))
        })
        .transpose()
    }
}

pub(super) fn image_repo(state: &State, name: &str) -> Result<RepoRecord, EcrError> {
    validate_repo_name(name)?;
    storage::load_repo(state, name)?
        .map(|(repo, _)| repo)
        .ok_or_else(|| EcrError::repository_not_found(name))
}

// A list page contains at most 1000 IDs, each a 71-byte digest and a
// validated ASCII tag of at most 128 bytes (<256 KiB including JSON).
pub(crate) fn list_images(state: &State, req: ListImagesReq) -> Result<ListImagesResp, EcrError> {
    let status = parse_tag_status(req.filter.as_ref())?;
    let limit = parse_max_results(req.max_results)?;
    let repo = image_repo(state, &req.repository_name)?;
    let mut cursor = Cursor::start(&repo, false, status, req.next_token.as_deref())?;
    let (records, mut more) = cursor.records(state, &repo, limit)?;
    let mut image_ids = Vec::new();
    for rec in records {
        if image_ids.len() == limit {
            more = true;
            break;
        }
        let after = cursor.tag.take().filter(|_| cursor.digest == rec.digest);
        let left = limit - image_ids.len();
        let count = if status == TagStatus::Untagged {
            1
        } else {
            left + 1
        };
        let tags = storage::digest_tags(state, &repo, &rec, after.as_deref(), count)?;
        cursor.digest = rec.digest;
        if tags.is_empty() && after.is_none() && status != TagStatus::Tagged {
            image_ids.push(ImageIdentifier {
                image_digest: Some(cursor.digest.clone()),
                image_tag: None,
            });
        } else if status != TagStatus::Untagged {
            if tags.len() > left {
                cursor.tag = Some(tags[left - 1].clone());
                more = true;
            }
            image_ids.extend(tags.into_iter().take(left).map(|t| ImageIdentifier {
                image_digest: Some(cursor.digest.clone()),
                image_tag: Some(t),
            }));
            if cursor.tag.is_some() {
                break;
            }
        }
    }
    Ok(ListImagesResp {
        image_ids,
        next_token: cursor.finish(state, &repo, more)?,
    })
}

fn detail_tags(state: &State, repo: &RepoRecord, rec: &Record) -> Result<Vec<String>, EcrError> {
    let tags = storage::digest_tags(state, repo, rec, None, DETAIL_TAG_LIMIT + 1)?;
    if tags.len() > DETAIL_TAG_LIMIT {
        return Err(EcrError::limit_exceeded("image has more than 256 tags"));
    }
    Ok(tags)
}

pub(crate) fn describe_images(
    state: &State,
    ctx: &dyn EcrRequestContext,
    req: DescribeImagesReq,
) -> Result<DescribeImagesResp, EcrError> {
    let status = parse_tag_status(req.filter.as_ref())?;
    let limit = parse_max_results(req.max_results)?;
    let repo = image_repo(state, &req.repository_name)?;
    let mut cursor = Cursor::start(&repo, true, status, req.next_token.as_deref())?;
    let ids = req.image_ids.filter(|ids| !ids.is_empty());
    let targeted = ids.is_some();
    let (records, mut more) = if let Some(ids) = ids {
        check_batch_len(ids.len(), "imageIds")?;
        if req.next_token.is_some() {
            return Err(EcrError::invalid_parameter("imageIds cannot use nextToken"));
        }
        let mut unique = BTreeMap::new();
        for id in ids {
            let rec = resolve_requested_id(state, &repo.name, &id)?;
            unique.insert(rec.digest.clone(), rec);
        }
        (unique.into_values().collect(), false)
    } else {
        cursor.records(state, &repo, limit)?
    };
    let mut image_details = Vec::new();
    let mut bytes = 0;
    for rec in records {
        if !targeted && image_details.len() == limit {
            more = true;
            break;
        }
        let tags = if !targeted && status == TagStatus::Untagged {
            storage::digest_tags(state, &repo, &rec, None, 1)?
        } else {
            detail_tags(state, &repo, &rec)?
        };
        if !targeted
            && ((tags.is_empty() && status == TagStatus::Tagged)
                || (!tags.is_empty() && status == TagStatus::Untagged))
        {
            cursor.digest = rec.digest;
            continue;
        }
        let detail = ImageDetail {
            registry_id: ctx.registry_id().to_owned(),
            repository_name: repo.name.clone(),
            image_digest: rec.digest,
            image_tags: (!tags.is_empty()).then_some(tags),
            image_size_in_bytes: rec.size,
            image_manifest_media_type: rec.media,
            image_pushed_at: rec.pushed_at_secs,
        };
        bytes += serde_json::to_vec(&detail)
            .map_err(|_| EcrError::server("invalid image detail"))?
            .len()
            + 1;
        if bytes > DETAIL_PAGE_BYTES {
            if targeted || image_details.is_empty() {
                return Err(EcrError::limit_exceeded("image details exceed 1 MiB"));
            }
            more = true;
            break;
        }
        cursor.digest.clone_from(&detail.image_digest);
        image_details.push(detail);
    }
    Ok(DescribeImagesResp {
        image_details,
        next_token: cursor.finish(state, &repo, more)?,
    })
}

#[cfg(test)]
mod tests;
