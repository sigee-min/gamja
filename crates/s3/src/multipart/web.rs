//! Trusted in-process adapter over the same durable native multipart state machine.
mod jobs;
use super::{records::*, *};
use crate::{Config, Gateway};
use contracts::uploads::{Page, Part as WebPart, Session as WebSession, Source, Status};
pub(crate) use jobs::Jobs;
use model::ObjectVersion;
pub use s3s::S3Error as UploadError;
pub use s3s::dto::StreamingBlob;
use s3s::{S3Request, S3Result, dto::*};
use std::sync::{Arc, Weak};
#[derive(Clone)]
pub struct Target {
    pub namespace: String,
    pub dataset: u64,
    pub key: String,
    pub owner: String,
    pub lease: Option<Arc<dyn Send + Sync>>,
}
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Metadata {
    #[serde(deserialize_with = "Option::deserialize")]
    pub completion: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub failure: Option<String>,
    pub source: Source,
    pub part_bytes: u64,
    pub expected: Option<[u8; 32]>,
}
#[derive(Clone)]
pub(crate) struct Identity {
    pub target: Target,
    pub metadata: Option<Metadata>,
}
#[derive(Clone)]
pub(crate) struct Memory {
    pub _lease: Arc<parking_lot::Mutex<Option<Box<dyn Send>>>>,
}
#[derive(Clone)]
pub struct Uploads(Weak<crate::server::State>);
impl Gateway {
    pub fn native_uploads(
        storage: Arc<dyn contracts::ObjectService>,
        config: Config,
    ) -> model::Result<Self> {
        Self::build(storage, config, true)
    }
    pub fn uploads(&self) -> Uploads {
        Uploads(Arc::downgrade(&self.state))
    }
}
fn request<T>(input: T, target: Target, metadata: Option<Metadata>) -> S3Request<T> {
    let mut extensions = http::Extensions::new();
    extensions.insert(Identity { target, metadata });
    S3Request {
        input,
        method: http::Method::POST,
        uri: http::Uri::from_static("/"),
        headers: http::HeaderMap::new(),
        extensions,
        credentials: None,
        region: None,
        service: None,
        trailing_headers: None,
    }
}
fn view(upload: &Upload, ttl: u64) -> S3Result<WebSession> {
    let meta = upload
        .web
        .as_ref()
        .ok_or_else(|| s3s::s3_error!(NoSuchUpload))?;
    Ok(WebSession {
        id: upload.id.clone(),
        path: upload.session.key.clone(),
        source: meta.source.clone(),
        part_bytes: meta.part_bytes,
        expires_at: if meta.completion.is_some() && !matches!(upload.phase, Phase::Done) {
            None
        } else {
            Some(upload.session.touched.saturating_add(ttl))
        },
        status: if matches!(upload.phase, Phase::Done) {
            "done"
        } else if matches!(upload.phase, Phase::Aborting) {
            "aborting"
        } else if meta.failure.is_some() {
            "failed"
        } else if meta.completion.is_some() {
            "completing"
        } else {
            match upload.phase {
                Phase::Open => "open",
                Phase::Completing { .. } => "completing",
                Phase::Done => "done",
                Phase::Aborting => "aborting",
            }
        }
        .into(),
    })
}
pub fn part_bytes(size: u64) -> Option<u64> {
    if size == 0 {
        return None;
    }
    let mib = 1024 * 1024;
    let bytes = size.div_ceil(10000).max(8 * mib).div_ceil(mib) * mib;
    (bytes <= 5 * 1024 * 1024 * 1024).then_some(bytes)
}
impl Uploads {
    fn gateway(&self) -> S3Result<Gateway> {
        Ok(Gateway {
            background: false,
            state: self
                .0
                .upgrade()
                .ok_or_else(|| s3s::s3_error!(ServiceUnavailable))?,
        })
    }
    pub async fn begin(
        &self,
        target: Target,
        source: Source,
        expected: Option<ObjectVersion>,
    ) -> S3Result<WebSession> {
        let g = self.gateway()?;
        if source.size == 0
            || source.size > g.state.config.limits.max_object_bytes
            || source.name.is_empty()
            || source.name.len() > 255
            || source.fingerprint.len() != 64
            || !source.fingerprint.bytes().all(|b| b.is_ascii_hexdigit())
            || source.content_type.len() > 1024
            || source.modified > i64::MAX as u64
        {
            return Err(s3s::s3_error!(InvalidArgument));
        }
        let part_bytes = part_bytes(source.size).ok_or_else(|| s3s::s3_error!(EntityTooLarge))?;
        let metadata = Metadata {
            completion: None,
            failure: None,
            source: source.clone(),
            part_bytes,
            expected: expected.map(|v| v.0),
        };
        let input = CreateMultipartUploadInput {
            bucket: target.namespace.clone(),
            key: target.key.clone(),
            content_type: Some(source.content_type),
            ..Default::default()
        };
        let response = super::create(&g, request(input, target.clone(), Some(metadata))).await?;
        let id = response
            .output
            .upload_id
            .ok_or_else(|| s3s::s3_error!(InternalError))?;
        self.status(target, &id, 0).await.map(|s| s.session)
    }
    pub async fn status(&self, target: Target, id: &str, after: i32) -> S3Result<Status> {
        if !(0..=10000).contains(&after) {
            return Err(s3s::s3_error!(InvalidArgument));
        }
        let g = self.gateway()?;
        let state = g.state.clone();
        let id = id.to_owned();
        g.blocking(move || {
            let upload = load_upload(&state, &id, &target.namespace, &target.key, &target.owner)?;
            if upload.value.dataset != target.dataset {
                return Err(s3s::s3_error!(NoSuchUpload));
            }
            let session = view(
                &upload.value,
                state.config.multipart.multipart_ttl.as_secs(),
            )?;
            if matches!(upload.value.phase, Phase::Done | Phase::Aborting)
                || upload
                    .value
                    .web
                    .as_ref()
                    .is_some_and(|w| w.completion.is_some())
            {
                return Ok(Status {
                    session,
                    parts: Vec::new(),
                    next_part: None,
                });
            }
            let page = state
                .s3_tables
                .client
                .tables()
                .query(&contracts::table::QueryReq {
                    table_id: state.s3_tables.parts,
                    index_name: None,
                    key_condition: contracts::table::KeyCondition {
                        expression: "upload_id = :id AND part_number > :m".to_owned(),
                        expr_attr_names: BTreeMap::new(),
                        expr_attr_values: BTreeMap::from([
                            (
                                ":id".to_owned(),
                                contracts::table::AttributeValue::S(id.clone()),
                            ),
                            (
                                ":m".to_owned(),
                                contracts::table::AttributeValue::N(after.to_string()),
                            ),
                        ]),
                    },
                    filter: None,
                    projection_expr: None,
                    expr_attr_names: BTreeMap::new(),
                    scan_index_forward: true,
                    consistent_read: true,
                    limit: 64,
                    exclusive_start_key: None,
                })
                .map_err(error)?;
            let mut parts = Vec::new();
            for item in &page.items {
                let record = decode_item::<PartRecord>(item)?;
                let number = record.value.part.number;
                if validate_part_record(&state, &upload.value, number, &record.value).is_err() {
                    let current =
                        load_upload(&state, &id, &target.namespace, &target.key, &target.owner)?;
                    if matches!(current.value.phase, Phase::Done | Phase::Aborting)
                        || current
                            .value
                            .web
                            .as_ref()
                            .is_some_and(|w| w.completion.is_some())
                    {
                        return Ok(Status {
                            session: view(
                                &current.value,
                                state.config.multipart.multipart_ttl.as_secs(),
                            )?,
                            parts: Vec::new(),
                            next_part: None,
                        });
                    }
                    return Err(s3s::s3_error!(OperationAborted));
                }
                let p = record.value.part;
                parts.push(WebPart {
                    number,
                    size: p.bytes,
                    sha256: p
                        .checksums
                        .get("sha256")
                        .cloned()
                        .ok_or_else(|| s3s::s3_error!(InternalError))?,
                });
            }
            Ok(Status {
                session,
                next_part: page
                    .last_evaluated_key
                    .and_then(|_| parts.last().map(|p| p.number)),
                parts,
            })
        })
        .await
    }
    pub async fn sessions(&self, target: Target, after: Option<String>) -> S3Result<Page> {
        let g = self.gateway()?;
        let state = g.state.clone();
        g.blocking(move || {
            let prefix = web_index_prefix(&target.namespace, &target.owner);
            if after
                .as_ref()
                .is_some_and(|a| a.len() > 5600 || !a.starts_with(&prefix))
            {
                return Err(s3s::s3_error!(InvalidArgument));
            }
            let mut expr_vals = BTreeMap::from([(
                ":ds".to_owned(),
                contracts::table::AttributeValue::S(dataset_key_val(target.dataset)),
            )]);
            let key_expr = if let Some(a) = after.as_deref() {
                expr_vals.insert(
                    ":a".to_owned(),
                    contracts::table::AttributeValue::S(a.to_owned()),
                );
                "dataset_key = :ds AND object_sort > :a".to_owned()
            } else {
                expr_vals.insert(
                    ":p".to_owned(),
                    contracts::table::AttributeValue::S(prefix.clone()),
                );
                "dataset_key = :ds AND begins_with(object_sort, :p)".to_owned()
            };
            let page = state
                .s3_tables
                .client
                .tables()
                .query(&contracts::table::QueryReq {
                    table_id: state.s3_tables.uploads,
                    index_name: Some("by_dataset".to_owned()),
                    key_condition: contracts::table::KeyCondition {
                        expression: key_expr,
                        expr_attr_names: BTreeMap::new(),
                        expr_attr_values: expr_vals,
                    },
                    filter: None,
                    projection_expr: None,
                    expr_attr_names: BTreeMap::new(),
                    scan_index_forward: true,
                    consistent_read: false,
                    limit: 21,
                    exclusive_start_key: None,
                })
                .map_err(error)?;
            let mut sessions = Vec::new();
            let mut last_sort = None;
            let mut hit_prefix_end = false;
            let mut count = 0usize;
            for item in &page.items {
                let Some(contracts::table::AttributeValue::S(sort_k)) = item.get("object_sort")
                else {
                    return Err(s3s::s3_error!(InternalError));
                };
                if !sort_k.starts_with(&prefix) {
                    hit_prefix_end = true;
                    break;
                }
                count += 1;
                if count > 20 {
                    break;
                }
                last_sort = Some(sort_k.clone());
                let upload = decode_item::<Upload>(item)?;
                if upload.value.web.is_some()
                    && upload.value.dataset == target.dataset
                    && upload.value.session.key.starts_with(&target.key)
                    && upload.value.session.owner == target.owner
                    && !matches!(upload.value.phase, Phase::Done | Phase::Aborting)
                {
                    sessions.push(view(
                        &upload.value,
                        state.config.multipart.multipart_ttl.as_secs(),
                    )?);
                }
            }
            let more = !hit_prefix_end && (count > 20 || page.last_evaluated_key.is_some());
            Ok(Page {
                sessions,
                next_cursor: more.then_some(last_sort).flatten(),
            })
        })
        .await
    }
    pub async fn part(
        &self,
        target: Target,
        id: &str,
        number: i32,
        length: u64,
        sha256: String,
        body: StreamingBlob,
    ) -> S3Result<WebPart> {
        let status = self.status(target.clone(), id, 0).await?;
        let count = status
            .session
            .source
            .size
            .div_ceil(status.session.part_bytes);
        if number <= 0 || number as u64 > count {
            return Err(s3s::s3_error!(InvalidPart));
        }
        let expected = (status.session.source.size
            - (number as u64 - 1) * status.session.part_bytes)
            .min(status.session.part_bytes);
        if length != expected {
            return Err(s3s::s3_error!(IncompleteBody));
        }
        use base64::Engine;
        if base64::engine::general_purpose::STANDARD
            .decode(&sha256)
            .map_or(true, |b| b.len() != 32)
        {
            return Err(s3s::s3_error!(BadDigest));
        }
        let input = UploadPartInput {
            bucket: target.namespace.clone(),
            key: target.key.clone(),
            upload_id: id.into(),
            part_number: number,
            content_length: Some(length as i64),
            checksum_sha256: Some(sha256.clone()),
            body: Some(body),
            ..Default::default()
        };
        let mut r = request(input, target, None);
        r.headers.insert(
            contracts::headers::amz::CHECKSUM_SHA256,
            sha256.parse().map_err(|_| s3s::s3_error!(BadDigest))?,
        );
        super::upload(&self.gateway()?, r).await?;
        Ok(WebPart {
            number,
            size: length,
            sha256,
        })
    }
    pub(super) async fn finish(&self, target: Target, id: &str, sha256: String) -> S3Result<()> {
        let mut g = self.gateway()?;
        g.background = true;
        let state = g.state.clone();
        let inspect = target.clone();
        let upload_id = id.to_owned();
        let lease = g
            .state
            .config
            .admission
            .memory_reserve
            .as_ref()
            .map(|r| r(10000 * (std::mem::size_of::<CompletedPart>() + 128) + 128 * 1024))
            .transpose()
            .map_err(error)?;
        let memory = Memory {
            _lease: Arc::new(parking_lot::Mutex::new(lease)),
        };
        let selected_memory = memory.clone();
        let checksum = sha256.clone();
        let selected = g
            .blocking(move || {
                let _memory = selected_memory;
                let upload = load_upload(
                    &state,
                    &upload_id,
                    &inspect.namespace,
                    &inspect.key,
                    &inspect.owner,
                )?;
                if matches!(upload.value.phase, Phase::Done) {
                    if upload.value.session.metadata.checksums.get("sha256") != Some(&checksum) {
                        return Err(s3s::s3_error!(BadDigest));
                    }
                    return Ok(None);
                }
                let meta = upload
                    .value
                    .web
                    .as_ref()
                    .ok_or_else(|| s3s::s3_error!(NoSuchUpload))?;
                let count = meta.source.size.div_ceil(meta.part_bytes);
                if count > 10000 {
                    return Err(s3s::s3_error!(InvalidPart));
                }
                let mut selected = Vec::with_capacity(count as usize);
                for number in 1..=count {
                    let p = load_part(&state, &upload.value, number as i32)?
                        .ok_or_else(|| s3s::s3_error!(InvalidPart))?
                        .value
                        .part;
                    if p.bytes
                        != (meta.source.size - (number - 1) * meta.part_bytes).min(meta.part_bytes)
                    {
                        return Err(s3s::s3_error!(InvalidPart));
                    }
                    selected.push(CompletedPart {
                        part_number: Some(number as i32),
                        e_tag: Some(ETag::Strong(p.etag)),
                        ..Default::default()
                    });
                }
                Ok(Some(selected))
            })
            .await?;
        let Some(selected) = selected else {
            return Ok(());
        };
        let input = CompleteMultipartUploadInput {
            bucket: target.namespace.clone(),
            key: target.key.clone(),
            upload_id: id.into(),
            multipart_upload: Some(CompletedMultipartUpload {
                parts: Some(selected),
            }),
            checksum_sha256: Some(sha256),
            ..Default::default()
        };
        let mut r = request(input, target, None);
        r.extensions.insert(memory);
        let result = super::complete(&g, r).await;
        result.map(|_| ())
    }
    pub async fn abort(&self, target: Target, id: &str) -> S3Result<()> {
        let input = AbortMultipartUploadInput {
            bucket: target.namespace.clone(),
            key: target.key.clone(),
            upload_id: id.into(),
            ..Default::default()
        };
        super::abort(&self.gateway()?, request(input, target, None))
            .await
            .map(|_| ())
    }
    pub async fn cleanup(&self) -> S3Result<usize> {
        let g = self.gateway()?;
        let state = g.state.clone();
        g.blocking(move || super::cleanup_state(&state)).await
    }
}

/// Keeps lifecycle admission valid even while a protocol listener is disabled.
pub fn activity(
    persistent: crate::PersistentState,
) -> model::Result<Arc<dyn contracts::containers::UploadActivity>> {
    let (tables, _) = super::initialize(&persistent)?;
    Ok(Arc::new(Activity(Arc::new(tables))))
}
struct Activity(Arc<S3Tables>);
impl contracts::containers::UploadActivity for Activity {
    fn has_pending(&self, dataset: model::DatasetId) -> model::Result<bool> {
        let resp = self.0.client.tables().query(&contracts::table::QueryReq {
            table_id: self.0.uploads,
            index_name: Some("by_dataset".to_owned()),
            key_condition: contracts::table::KeyCondition {
                expression: "dataset_key = :ds".to_owned(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(
                    ":ds".to_owned(),
                    contracts::table::AttributeValue::S(dataset_key_val(dataset.0)),
                )]),
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            scan_index_forward: true,
            consistent_read: false,
            limit: 1,
            exclusive_start_key: None,
        })?;
        Ok(!resp.items.is_empty())
    }
}

#[cfg(feature = "test-support")]
#[allow(clippy::unwrap_used)]
pub fn queue_completion(g: &Gateway, id: &str, digest: String) {
    let mut u = load_upload(&g.state, id, "web:bucket:data:1", "durable.bin", "owner").unwrap();
    let old_ttl = ttl_sk(&u.value);
    u.value.web.as_mut().unwrap().completion = Some(digest);
    u.value.session.touched = 1;
    let (web_item, _) = build_multipart_item(MP_PK_WEB, id, id.as_bytes(), None).unwrap();
    save_upload(
        &g.state,
        &mut u,
        &old_ttl,
        vec![contracts::table::TransactWriteAction::Put {
            table_id: g.state.s3_tables.multipart,
            item: web_item,
            condition: Some(missing_cond("pk")),
        }],
    )
    .unwrap();
}

#[cfg(feature = "test-support")]
pub async fn finish_now(
    uploads: &Uploads,
    target: Target,
    id: &str,
    digest: String,
) -> S3Result<()> {
    uploads.finish(target, id, digest).await
}

#[cfg(test)]
mod tests;
