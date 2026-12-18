pub(crate) mod blobs;
mod gc;
mod manifests;
pub(crate) mod quota_stripes;
pub(crate) mod repos;
mod tag_index;
mod uploads;
pub(crate) use repos::recover_deletes;
pub(crate) use tag_index::digest_tags;

use crate::{
    server::State,
    wire::{self, Error, Result},
};
use contracts::table::{
    AttributeValue, ConditionExpr, Item, KeyCondition, PlatformTableClient, QueryReq, QueryResp,
    TableConflict, TableId,
};
use model::ChunkId;
use serde::{Serialize, de::DeserializeOwned};
use std::collections::BTreeMap;

pub(crate) use gc::{delete_manifest_gc, list_manifest_gc, put_manifest_gc};
pub(crate) use manifests::{
    Publication, batch_get_manifests, delete_manifest_tx, delete_tag_if_rev, list_manifests,
    list_referrers, list_tags, load_manifest, load_tag, put_manifest_bundle,
};
pub(crate) use quota_stripes::load_counters;
pub use repos::{ImageTagMutability, RepoRecord};
pub(crate) use repos::{
    RepoError, active_repo, create_repo, create_repo_strict, delete_repo, ensure_repo,
    list_repo_records, list_repos, load_repo, repo_exists,
};
pub(crate) use uploads::{
    AppendPartCommit, CleanupQueue, bind_reservation, claim_intent, cleanup_page, cleanup_part_tx,
    clear_gc_marker, commit_append_part, create_upload_tx, load_upload_kv, pending_intents,
    put_intent, put_upload_kv_rev, remove_settled_upload, repo_uploads, settle_intent,
    terminal_upload_tx,
};

#[cfg(test)]
type Hook = std::sync::Arc<parking_lot::Mutex<Option<Box<dyn FnOnce() + Send>>>>;

#[derive(Clone)]
pub(crate) struct RegistryTables {
    #[cfg(test)]
    pub before_retire: Hook,
    #[cfg(test)]
    pub before_delete: Hook,
    #[cfg(test)]
    pub before_stage: Hook,
    #[cfg(test)]
    pub after_blob_commit: Hook,
    #[cfg(test)]
    pub before_blob_commit: Hook,
    #[cfg(test)]
    pub after_credit: Hook,
    #[cfg(test)]
    pub before_charge: Hook,
    #[cfg(test)]
    pub quota_reads: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    #[cfg(test)]
    pub quota_writes: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    #[cfg(test)]
    pub quota_conflicts: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    #[cfg(test)]
    pub quota_retries: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    pub client: PlatformTableClient,
    pub(crate) part_after: std::sync::Arc<parking_lot::Mutex<Option<String>>>,
    blob_after: std::sync::Arc<parking_lot::Mutex<Option<String>>>,
    upload_after: std::sync::Arc<[parking_lot::Mutex<Option<String>>; 5]>,
    repo_after: std::sync::Arc<parking_lot::Mutex<Option<contracts::table::TableKey>>>,
    pub gc_after: std::sync::Arc<parking_lot::Mutex<Option<String>>>,
}

impl RegistryTables {
    pub fn ensure(client: PlatformTableClient) -> model::Result<Self> {
        client.ensure_tables(&[
            contracts::table::platform_specs::registry_manifests_spec(),
            contracts::table::platform_specs::registry_tags_spec(),
            contracts::table::platform_specs::registry_uploads_spec(),
            contracts::table::platform_specs::registry_repos_spec(),
            contracts::table::platform_specs::registry_gc_spec(),
        ])?;
        Ok(Self::lazy(client))
    }

    pub fn lazy(client: PlatformTableClient) -> Self {
        Self {
            #[cfg(test)]
            quota_conflicts: Default::default(),
            #[cfg(test)]
            quota_retries: Default::default(),
            client,
            part_after: Default::default(),
            blob_after: Default::default(),
            upload_after: Default::default(),
            repo_after: Default::default(),
            gc_after: Default::default(),
            #[cfg(test)]
            before_retire: Default::default(),
            #[cfg(test)]
            before_delete: Default::default(),
            #[cfg(test)]
            before_stage: Default::default(),
            #[cfg(test)]
            after_blob_commit: Default::default(),
            #[cfg(test)]
            before_blob_commit: Default::default(),
            #[cfg(test)]
            after_credit: Default::default(),
            #[cfg(test)]
            before_charge: Default::default(),
            #[cfg(test)]
            quota_reads: Default::default(),
            #[cfg(test)]
            quota_writes: Default::default(),
        }
    }

    pub fn manifests_opt(&self) -> model::Result<Option<TableId>> {
        self.client
            .ensure_or_resolve(&contracts::table::platform_specs::registry_manifests_spec())
    }

    pub fn tags_opt(&self) -> model::Result<Option<TableId>> {
        self.client
            .ensure_or_resolve(&contracts::table::platform_specs::registry_tags_spec())
    }

    pub fn uploads_opt(&self) -> model::Result<Option<TableId>> {
        self.client
            .ensure_or_resolve(&contracts::table::platform_specs::registry_uploads_spec())
    }

    pub fn repos_opt(&self) -> model::Result<Option<TableId>> {
        self.client
            .ensure_or_resolve(&contracts::table::platform_specs::registry_repos_spec())
    }

    pub fn gc_opt(&self) -> model::Result<Option<TableId>> {
        self.client
            .ensure_or_resolve(&contracts::table::platform_specs::registry_gc_spec())
    }

    pub fn manifests(&self) -> model::Result<TableId> {
        self.client
            .ensure_table(&contracts::table::platform_specs::registry_manifests_spec())
    }

    pub fn tags(&self) -> model::Result<TableId> {
        self.client
            .ensure_table(&contracts::table::platform_specs::registry_tags_spec())
    }

    pub fn uploads(&self) -> model::Result<TableId> {
        self.client
            .ensure_table(&contracts::table::platform_specs::registry_uploads_spec())
    }

    pub fn repos(&self) -> model::Result<TableId> {
        self.client
            .ensure_table(&contracts::table::platform_specs::registry_repos_spec())
    }

    pub fn gc(&self) -> model::Result<TableId> {
        self.client
            .ensure_table(&contracts::table::platform_specs::registry_gc_spec())
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) struct Counters {
    pub uploads: u64,
    pub bytes: u64,
}

pub(crate) fn now() -> u64 {
    model::time::now_secs()
}

pub(crate) fn encoded(value: &impl Serialize) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(value)
        .map_err(|_| Error::new(500, "UNKNOWN", "registry state encoding failed"))?;
    if bytes.len() > 60 * 1024 {
        return Err(Error::new(
            413,
            "SIZE_INVALID",
            "registry metadata record too large",
        ));
    }
    Ok(bytes)
}

pub(crate) fn decode<T: DeserializeOwned>(raw: &[u8]) -> Result<(T, ChunkId)> {
    if raw.len() > 60 * 1024 {
        return Err(Error::new(
            500,
            "UNKNOWN",
            "oversized registry state record",
        ));
    }
    let value = serde_json::from_slice(raw)
        .map_err(|_| Error::new(500, "UNKNOWN", "invalid registry state record"))?;
    Ok((value, ChunkId::from_bytes(raw)))
}

pub(crate) fn counters(state: &State) -> Result<Counters> {
    load_counters(&state.tables)
}

pub(crate) fn manifest_sk(digest: &str) -> String {
    format!("m/{}", wire::digest_hex(digest))
}

pub(crate) fn referrer_prefix(subject: &str) -> String {
    format!("f/{}/", wire::digest_hex(subject))
}

pub(crate) fn referrer_sk(subject: &str, digest: &str) -> String {
    format!("{}{}", referrer_prefix(subject), wire::digest_hex(digest))
}

pub(crate) fn tag_sk(tag: &str) -> String {
    format!("{}!{tag}", tag.to_ascii_lowercase())
}

/// Guarded uploads fan out to several RPC workers per prepare. Back off on
/// lock contention or rejected admission, including for competing catalog reads.
/// Never retry failed conditions or indeterminate outcomes.
fn retry_table_contention<T>(operation: impl Fn() -> model::Result<T>) -> model::Result<T> {
    let mut backoff = model::ExponentialBackoff::from_millis(8, 128);
    loop {
        match operation() {
            Err(err)
                if err.kind().is_backpressure()
                    || TableConflict::of(&err) == Some(TableConflict::ItemLocked) =>
            {
                if backoff.attempt() >= 16 {
                    return Err(model::Error::resource_exhausted("registry table busy"));
                }
                let mut jitter = model::JitterSchedule::new_random(backoff.next_delay(), 5_000);
                std::thread::park_timeout(jitter.next_interval());
            }
            result => return result,
        }
    }
}

pub(crate) fn map_table_err(err: model::Error) -> Error {
    err.into()
}

pub(super) fn extract_val<T: DeserializeOwned>(item: &Item) -> Result<(T, ChunkId)> {
    let Some(AttributeValue::B(raw)) = item.get("val") else {
        return Err(Error::new(500, "UNKNOWN", "registry row missing payload"));
    };
    let (val, rev) = decode::<T>(raw)?;
    if !matches!(item.get("rev"), Some(AttributeValue::B(bytes)) if bytes == &rev.0) {
        return Err(Error::new(500, "UNKNOWN", "invalid registry revision"));
    }
    Ok((val, rev))
}

pub(super) fn rev_cond(rev: ChunkId) -> ConditionExpr {
    ConditionExpr {
        expression: "rev = :rev".to_owned(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: BTreeMap::from([(":rev".to_owned(), AttributeValue::B(rev.0.to_vec()))]),
    }
}

pub(super) fn ordered_query_req(
    table_id: TableId,
    index_name: Option<&str>,
    expression: impl Into<String>,
    expr_attr_values: BTreeMap<String, AttributeValue>,
    consistent_read: bool,
    limit: usize,
) -> QueryReq {
    QueryReq {
        table_id,
        index_name: index_name.map(str::to_owned),
        key_condition: KeyCondition {
            expression: expression.into(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values,
        },
        filter: None,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
        consistent_read,
        scan_index_forward: true,
        limit,
        exclusive_start_key: None,
    }
}

pub(super) fn query_ordered(
    state: &State,
    table_id: TableId,
    index_name: Option<&str>,
    expression: impl Into<String>,
    expr_attr_values: BTreeMap<String, AttributeValue>,
    consistent_read: bool,
    limit: usize,
) -> Result<QueryResp> {
    let req = ordered_query_req(
        table_id,
        index_name,
        expression,
        expr_attr_values,
        consistent_read,
        limit,
    );
    state
        .tables
        .client
        .tables()
        .query(&req)
        .map_err(map_table_err)
}
