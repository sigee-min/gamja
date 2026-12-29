use base64::Engine;
use s3s::{S3Request, S3Response, S3Result, dto::*};
use serde::{Deserialize, Serialize};

use crate::{
    Gateway,
    authentication::authorize,
    object::{read_meta, storage_error, timestamp},
};

const MAX_LIST_KEYS: usize = 1000;
const MAX_LIST_SCANNED: usize = 4096;
const MAX_CURSOR_BYTES: usize = 4096;

#[derive(Serialize, Deserialize)]
struct Cursor {
    bucket: String,
    prefix: String,
    delimiter: Option<String>,
    after: String,
    skip_prefix: Option<String>,
}

struct ParsedListRequest {
    bucket: String,
    prefix: String,
    delimiter: Option<String>,
    limit: usize,
    token: Option<String>,
    start_after: Option<String>,
    encoding: Option<EncodingType>,
    cursor: Cursor,
}

struct ListQuery<'a> {
    state: &'a crate::server::State,
    dataset: model::DatasetId,
    prefix: &'a str,
    delimiter: Option<&'a str>,
    start_after: Option<&'a str>,
    limit: usize,
}

/// Returns a valid UTF-8 seek cursor strictly greater than every normal key
/// under `group` and strictly less than any sibling key outside `group`
/// (e.g. `"logs/\u{10FFFF}" < "logs0/"`).
fn jump_cursor_past_prefix(group: &str) -> String {
    format!("{group}\u{10FFFF}")
}

/// Advances `cursor.after` to the prefix-jump boundary when doing so stays
/// within cursor length bounds and moves strictly forward.
fn try_jump_cursor(cursor: &mut Cursor, group: &str) -> bool {
    let jumped = jump_cursor_past_prefix(group);
    if jumped.len() <= MAX_CURSOR_BYTES && jumped > cursor.after {
        cursor.after = jumped;
        true
    } else {
        false
    }
}

fn parse_list_request(input: ListObjectsV2Input) -> S3Result<ParsedListRequest> {
    let limit = input.max_keys.unwrap_or(MAX_LIST_KEYS as i32);
    if !(0..=MAX_LIST_KEYS as i32).contains(&limit) {
        return Err(s3s::s3_error!(InvalidArgument, "max-keys must be 0..=1000"));
    }
    let limit = limit as usize;
    let bucket = input.bucket;
    let prefix = input.prefix.unwrap_or_default();
    let delimiter = input.delimiter.filter(|d| !d.is_empty());
    if prefix.len() > MAX_CURSOR_BYTES || delimiter.as_ref().is_some_and(|d| d.len() > 1024) {
        return Err(s3s::s3_error!(InvalidArgument));
    }
    let encoding = input.encoding_type;
    if encoding
        .as_ref()
        .is_some_and(|value| value.as_str() != "url")
    {
        return Err(s3s::s3_error!(InvalidArgument));
    }
    let token = input.continuation_token;
    let start_after = input.start_after;
    let cursor = if let Some(token) = &token {
        decode_list_cursor(token, &bucket, &prefix, &delimiter)?
    } else {
        Cursor {
            bucket: bucket.clone(),
            prefix: prefix.clone(),
            delimiter: delimiter.clone(),
            after: start_after.clone().unwrap_or_default(),
            skip_prefix: None,
        }
    };
    Ok(ParsedListRequest {
        bucket,
        prefix,
        delimiter,
        limit,
        token,
        start_after,
        encoding,
        cursor,
    })
}

fn decode_list_cursor(
    token: &str,
    bucket: &str,
    prefix: &str,
    delimiter: &Option<String>,
) -> S3Result<Cursor> {
    if token.len() > 20000 {
        return Err(s3s::s3_error!(InvalidArgument));
    }
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(token)
        .map_err(|_| s3s::s3_error!(InvalidArgument, "Invalid continuation token"))?;
    let cursor: Cursor = serde_json::from_slice(&bytes)
        .map_err(|_| s3s::s3_error!(InvalidArgument, "Invalid continuation token"))?;
    if cursor.bucket != bucket
        || cursor.prefix != prefix
        || cursor.delimiter != *delimiter
        || cursor.after.len() > MAX_CURSOR_BYTES
        || cursor
            .skip_prefix
            .as_ref()
            .is_some_and(|p| p.len() > MAX_CURSOR_BYTES)
    {
        return Err(s3s::s3_error!(InvalidArgument));
    }
    Ok(cursor)
}

fn has_keys_after_group(
    query: &ListQuery<'_>,
    cursor: &mut Cursor,
    group: &str,
    scanned: &mut usize,
) -> S3Result<bool> {
    let mut probe_limit = 1usize;
    loop {
        if *scanned >= MAX_LIST_SCANNED {
            return Ok(true);
        }
        let page = query
            .state
            .storage
            .list_objects(
                query.dataset,
                query.prefix,
                (!cursor.after.is_empty()).then_some(cursor.after.as_str()),
                probe_limit,
            )
            .map_err(storage_error)?;
        if page.objects.len() > probe_limit {
            return Err(s3s::s3_error!(InternalError));
        }
        if page.objects.is_empty() {
            return Ok(false);
        }
        let page_len = page.objects.len();
        for (idx, object) in page.objects.into_iter().enumerate() {
            if object.key <= cursor.after || !object.key.starts_with(query.prefix) {
                return Err(s3s::s3_error!(InternalError));
            }
            *scanned += 1;
            if !object.key.starts_with(group) {
                return Ok(true);
            }
            cursor.after = object.key;
            if *scanned >= MAX_LIST_SCANNED {
                return Ok(idx + 1 < page_len || page.next_cursor.is_some());
            }
        }
        if page.next_cursor.is_none() {
            return Ok(false);
        }
        probe_limit = contracts::MAX_OBJECT_BATCH;
    }
}

struct ListPageAcc {
    cursor: Cursor,
    contents: Vec<Object>,
    common_prefixes: Vec<CommonPrefix>,
    scanned: usize,
    more: bool,
}

fn collect_list_page(
    query: &ListQuery<'_>,
    cursor: Cursor,
) -> S3Result<(Vec<Object>, Vec<CommonPrefix>, Option<String>)> {
    let mut acc = ListPageAcc {
        cursor,
        contents: Vec::new(),
        common_prefixes: Vec::new(),
        scanned: 0,
        more: false,
    };
    if query.limit == 0 {
        return Ok((acc.contents, acc.common_prefixes, None));
    }
    loop {
        let page = fetch_list_batch(
            query,
            &acc.cursor,
            acc.contents.len() + acc.common_prefixes.len(),
        )?;
        if page.objects.is_empty() {
            break;
        }
        let has_next = page.next_cursor.is_some();
        if process_list_batch(query, &mut acc, page.objects, has_next)? {
            break;
        }
        if !has_next {
            break;
        }
        if acc.scanned >= MAX_LIST_SCANNED {
            acc.more = true;
            break;
        }
    }
    let next = if acc.more {
        Some(encode_list_cursor(&acc.cursor)?)
    } else {
        None
    };
    Ok((acc.contents, acc.common_prefixes, next))
}

fn fetch_list_batch(
    query: &ListQuery<'_>,
    cursor: &Cursor,
    collected_len: usize,
) -> S3Result<model::object::ObjectPage> {
    let batch_limit = if query.delimiter.is_none() && cursor.skip_prefix.is_none() {
        let remaining = query.limit - collected_len;
        remaining.clamp(1, contracts::MAX_OBJECT_BATCH)
    } else {
        contracts::MAX_OBJECT_BATCH
    };
    let page = query
        .state
        .storage
        .list_objects(
            query.dataset,
            query.prefix,
            (!cursor.after.is_empty()).then_some(cursor.after.as_str()),
            batch_limit,
        )
        .map_err(storage_error)?;
    if page.objects.len() > batch_limit {
        return Err(s3s::s3_error!(InternalError));
    }
    Ok(page)
}

fn process_list_batch(
    query: &ListQuery<'_>,
    acc: &mut ListPageAcc,
    objects: Vec<model::object::ObjectInfo>,
    has_next_cursor: bool,
) -> S3Result<bool> {
    let mut objects = objects.into_iter();
    while let Some(object) = objects.next() {
        if object.key <= acc.cursor.after || !object.key.starts_with(query.prefix) {
            return Err(s3s::s3_error!(InternalError));
        }
        acc.cursor.after = object.key.clone();
        acc.scanned += 1;
        if acc
            .cursor
            .skip_prefix
            .as_ref()
            .is_some_and(|skip| object.key.starts_with(skip))
        {
            continue;
        }
        acc.cursor.skip_prefix = None;
        let group = query.delimiter.and_then(|delim| {
            object.key[query.prefix.len()..]
                .find(delim)
                .map(|pos| object.key[..query.prefix.len() + pos + delim.len()].to_owned())
        });
        if let Some(group) = group {
            let has_non_group_in_page = objects
                .as_slice()
                .iter()
                .any(|next| !next.key.starts_with(&group));
            match handle_delimited_group(query, acc, group, has_non_group_in_page, has_next_cursor)?
            {
                BatchStep::Stop => return Ok(true),
                BatchStep::JumpPage => break,
                BatchStep::Continue => {}
            }
        } else if push_listed_object(
            query,
            acc,
            object,
            !objects.as_slice().is_empty() || has_next_cursor,
        )? {
            return Ok(true);
        }
    }
    Ok(false)
}

enum BatchStep {
    Continue,
    JumpPage,
    Stop,
}

fn handle_delimited_group(
    query: &ListQuery<'_>,
    acc: &mut ListPageAcc,
    group: String,
    has_non_group_in_page: bool,
    has_next_cursor: bool,
) -> S3Result<BatchStep> {
    if query.start_after.is_none_or(|after| group.as_str() > after) {
        acc.common_prefixes.push(CommonPrefix {
            prefix: Some(group.clone()),
        });
    }
    acc.cursor.skip_prefix = Some(group.clone());
    if acc.contents.len() + acc.common_prefixes.len() >= query.limit {
        try_jump_cursor(&mut acc.cursor, &group);
        acc.more = if has_non_group_in_page {
            true
        } else if !has_next_cursor {
            false
        } else {
            has_keys_after_group(query, &mut acc.cursor, &group, &mut acc.scanned)?
        };
        return Ok(BatchStep::Stop);
    }
    if acc.scanned >= MAX_LIST_SCANNED {
        try_jump_cursor(&mut acc.cursor, &group);
        acc.more = has_non_group_in_page || has_next_cursor;
        return Ok(BatchStep::Stop);
    }
    if !has_non_group_in_page {
        if !has_next_cursor {
            acc.more = false;
            return Ok(BatchStep::Stop);
        }
        if try_jump_cursor(&mut acc.cursor, &group) {
            return Ok(BatchStep::JumpPage);
        }
    }
    Ok(BatchStep::Continue)
}

fn push_listed_object(
    query: &ListQuery<'_>,
    acc: &mut ListPageAcc,
    object: model::object::ObjectInfo,
    has_more_items: bool,
) -> S3Result<bool> {
    let metadata = read_meta(&object)?;
    acc.contents.push(Object {
        key: Some(object.key),
        size: Some(object.size as i64),
        e_tag: Some(ETag::Strong(metadata.etag)),
        last_modified: Some(timestamp(metadata.modified)),
        ..Default::default()
    });
    if acc.contents.len() + acc.common_prefixes.len() >= query.limit
        || acc.scanned >= MAX_LIST_SCANNED
    {
        acc.more = has_more_items;
        return Ok(true);
    }
    Ok(false)
}

fn encode_list_cursor(cursor: &Cursor) -> S3Result<String> {
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(cursor).map_err(|_| s3s::s3_error!(InternalError))?))
}

fn apply_url_encoding(output: &mut ListObjectsV2Output) {
    output.prefix = output
        .prefix
        .take()
        .map(|value| model::encoding::uri_encode(value.as_bytes()));
    output.delimiter = output
        .delimiter
        .take()
        .map(|value| model::encoding::uri_encode(value.as_bytes()));
    output.start_after = output
        .start_after
        .take()
        .map(|value| model::encoding::uri_encode(value.as_bytes()));
    if let Some(contents) = output.contents.as_mut() {
        for object in contents {
            object.key = object
                .key
                .take()
                .map(|key| model::encoding::uri_encode(key.as_bytes()));
        }
    }
    if let Some(prefixes) = output.common_prefixes.as_mut() {
        for prefix in prefixes {
            prefix.prefix = prefix
                .prefix
                .take()
                .map(|prefix| model::encoding::uri_encode(prefix.as_bytes()));
        }
    }
}

pub(crate) async fn list(
    gateway: &Gateway,
    req: S3Request<ListObjectsV2Input>,
) -> S3Result<S3Response<ListObjectsV2Output>> {
    let dataset = authorize(&gateway.state, &req, &req.input.bucket, false)?;
    let parsed = parse_list_request(req.input)?;
    let response_prefix = parsed.prefix.clone();
    let response_delimiter = parsed.delimiter.clone();
    let response_start = parsed.start_after.clone();
    let state = gateway.state.clone();
    let (prefix, delimiter, start_after, limit, cursor) = (
        parsed.prefix,
        parsed.delimiter,
        parsed.start_after,
        parsed.limit,
        parsed.cursor,
    );
    let (contents, common_prefixes, next) = gateway
        .blocking(move || {
            let query = ListQuery {
                state: &state,
                dataset,
                prefix: &prefix,
                delimiter: delimiter.as_deref(),
                start_after: start_after.as_deref(),
                limit,
            };
            collect_list_page(&query, cursor)
        })
        .await?;
    let mut output = ListObjectsV2Output {
        name: Some(parsed.bucket),
        prefix: Some(response_prefix),
        delimiter: response_delimiter,
        max_keys: Some(limit as i32),
        key_count: Some((contents.len() + common_prefixes.len()) as i32),
        continuation_token: parsed.token,
        is_truncated: Some(next.is_some()),
        next_continuation_token: next,
        contents: Some(contents),
        common_prefixes: Some(common_prefixes),
        encoding_type: parsed.encoding.clone(),
        start_after: response_start,
        ..Default::default()
    };
    if parsed.encoding.is_some() {
        apply_url_encoding(&mut output);
    }
    Ok(S3Response::new(output))
}

pub(crate) async fn buckets(
    gateway: &Gateway,
    req: S3Request<ListBucketsInput>,
) -> S3Result<S3Response<ListBucketsOutput>> {
    let prefix = req.input.prefix.clone().unwrap_or_default();
    let after = req.input.continuation_token.clone().unwrap_or_default();
    let maximum = req.input.max_buckets.unwrap_or(128);
    if maximum < 0 {
        return Err(s3s::s3_error!(InvalidArgument));
    }
    let maximum = (maximum as usize).min(128);
    if prefix.len() > 1024 || after.len() > 1024 {
        return Err(s3s::s3_error!(InvalidArgument));
    }
    let mut buckets = Vec::new();
    let mut next = None;
    let names: Vec<_> = gateway
        .state
        .config
        .security
        .bucket_directory
        .containers(contracts::containers::Kind::Bucket)
        .map_err(crate::object::storage_error)?
        .into_iter()
        .collect();
    for container in names
        .iter()
        .filter(|c| c.name.starts_with(&prefix) && c.name.as_str() > after.as_str())
    {
        let bucket = &container.name;
        if !crate::authentication::allowed(
            &gateway.state,
            &req,
            "s3:ListBucket",
            Some(bucket),
            container
                .bucket_instance()
                .map_err(crate::object::storage_error)?,
            None,
        )
        .await?
        {
            continue;
        }
        if buckets.len() == maximum {
            next = buckets
                .last()
                .and_then(|bucket: &Bucket| bucket.name.clone());
            break;
        }
        buckets.push(Bucket {
            name: Some(bucket.clone()),
            ..Default::default()
        });
    }
    Ok(S3Response::new(ListBucketsOutput {
        buckets: Some(buckets),
        continuation_token: next,
        prefix: Some(prefix),
        ..Default::default()
    }))
}
