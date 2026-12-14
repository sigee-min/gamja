//! Remote OCI registry browser adapter over `PooledObjectClient("protocol:registry")`
//! and `PlatformTableClient` (`_gamja.registry.*`) (zero local storage state).

#[cfg(feature = "user")]
use crate::user_storage::registry::{Grants, Registry as ConsoleUserRegistry};
#[cfg(feature = "user")]
use auth::identity::Identity;
#[cfg(feature = "user")]
use contracts::registry::{Image, Manifest, Page};
use contracts::{
    ObjectService,
    registry::Registry,
    table::PlatformTableClient,
    usage::{MAX_USAGE_SPACES, StorageSpaceKind, StorageSpaceUsage},
};
use model::{DatasetId, Result, exec::global_fanout_pool};
use std::{collections::BTreeSet, sync::Arc};

const REGISTRY_FANOUT_CONCURRENCY: usize = 16;

pub struct RemoteRegistryView {
    console: registry::console::Console,
    /// Public registry endpoint advertised to the User Portal.
    #[cfg(feature = "user")]
    endpoint: String,
}

impl RemoteRegistryView {
    pub fn new(
        objects: Arc<dyn ObjectService>,
        tables: PlatformTableClient,
        endpoint: String,
    ) -> Result<Arc<Self>> {
        let mut cfg = registry::Config::stateless(DatasetId::SYSTEM);
        cfg.storage_workers = REGISTRY_FANOUT_CONCURRENCY;
        let console = registry::console::Console::new(objects, tables, cfg)?;
        #[cfg(not(feature = "user"))]
        let _ = endpoint;
        Ok(Arc::new(Self {
            console,
            #[cfg(feature = "user")]
            endpoint: endpoint.trim_end_matches('/').to_owned(),
        }))
    }

    /// Collect bounded logical usage across OCI container registry repositories.
    /// Deduplicates layer digests per repository and marks `truncated` when scan caps are hit.
    pub fn collect_usage(
        &self,
        filter: Option<&[String]>,
        max_repos: usize,
        max_images_per_repo: usize,
    ) -> Result<(Vec<StorageSpaceUsage>, bool)> {
        let cap = max_repos.min(MAX_USAGE_SPACES);
        let mut repos = Vec::new();
        let mut list_truncated = false;

        if let Some(allowed) = filter {
            for repo in allowed {
                if repos.len() >= cap {
                    list_truncated = true;
                    break;
                }
                repos.push(repo.clone());
            }
        } else {
            let mut after: Option<String> = None;
            loop {
                let page = self.console.repositories("", after.as_deref(), 64)?;
                for (idx, repo) in page.items.iter().enumerate() {
                    repos.push(repo.clone());
                    if repos.len() >= cap {
                        list_truncated = idx + 1 < page.items.len() || page.next_cursor.is_some();
                        break;
                    }
                }
                if repos.len() >= cap {
                    break;
                }
                match page.next_cursor {
                    Some(cursor) if !page.items.is_empty() => after = Some(cursor),
                    _ => break,
                }
            }
        }

        let mut spaces = Vec::with_capacity(repos.len());
        let mut iter = repos.into_iter();
        loop {
            let batch: Vec<String> = iter.by_ref().take(REGISTRY_FANOUT_CONCURRENCY).collect();
            if batch.is_empty() {
                break;
            }
            let console = self.console.clone();
            let measured = global_fanout_pool().map(batch, move |repo| {
                measure_repository(&console, &repo, max_images_per_repo)
            })?;
            spaces.extend(measured);
        }
        Ok((spaces, list_truncated))
    }
}

fn measure_repository(
    console: &registry::console::Console,
    repo: &str,
    max_images: usize,
) -> StorageSpaceUsage {
    let mut after: Option<String> = None;
    let mut images_scanned = 0usize;
    let mut logical_bytes = 0u64;
    let mut any_measured = false;
    let mut truncated = false;
    let mut seen_layers = BTreeSet::new();

    loop {
        let Ok(page) = console.images(repo, true, after.as_deref(), 20) else {
            return StorageSpaceUsage {
                kind: StorageSpaceKind::Registry,
                id: repo.to_owned(),
                name: repo.to_owned(),
                dataset: None,
                logical_bytes: if any_measured {
                    Some(logical_bytes)
                } else {
                    None
                },
                stored_bytes: None,
                item_count: if images_scanned > 0 {
                    Some(images_scanned as u64)
                } else {
                    None
                },
                truncated: true,
                read_only: false,
                owner: None,
                updated_at_ms: None,
            };
        };
        if page.items.is_empty() && images_scanned == 0 {
            return StorageSpaceUsage {
                kind: StorageSpaceKind::Registry,
                id: repo.to_owned(),
                name: repo.to_owned(),
                dataset: None,
                logical_bytes: Some(0),
                stored_bytes: None,
                item_count: Some(0),
                truncated: false,
                read_only: false,
                owner: None,
                updated_at_ms: None,
            };
        }
        for (idx, img) in page.items.iter().enumerate() {
            images_scanned += 1;
            if let Ok(manifest) = console.manifest(repo, &img.digest) {
                any_measured = true;
                logical_bytes = logical_bytes.saturating_add(manifest.image.manifest_bytes);
                if manifest.layers.is_empty() {
                    if let Some(bytes) = manifest.image_bytes {
                        logical_bytes = logical_bytes.saturating_add(bytes);
                    }
                } else {
                    for layer in &manifest.layers {
                        if seen_layers.insert(layer.digest.clone()) {
                            logical_bytes = logical_bytes.saturating_add(layer.size);
                        }
                    }
                }
                truncated |= manifest.descriptors_truncated;
            } else {
                truncated = true;
            }
            if images_scanned >= max_images {
                truncated |= idx + 1 < page.items.len() || page.next_cursor.is_some();
                return StorageSpaceUsage {
                    kind: StorageSpaceKind::Registry,
                    id: repo.to_owned(),
                    name: repo.to_owned(),
                    dataset: None,
                    logical_bytes: if any_measured {
                        Some(logical_bytes)
                    } else {
                        None
                    },
                    stored_bytes: None,
                    item_count: Some(images_scanned as u64),
                    truncated,
                    read_only: false,
                    owner: None,
                    updated_at_ms: None,
                };
            }
        }
        match page.next_cursor {
            Some(cursor) if !page.items.is_empty() => after = Some(cursor),
            _ => break,
        }
    }

    StorageSpaceUsage {
        kind: StorageSpaceKind::Registry,
        id: repo.to_owned(),
        name: repo.to_owned(),
        dataset: None,
        logical_bytes: if any_measured || images_scanned == 0 {
            Some(logical_bytes)
        } else {
            None
        },
        stored_bytes: None,
        item_count: Some(images_scanned as u64),
        truncated,
        read_only: false,
        owner: None,
        updated_at_ms: None,
    }
}

/// User Portal registry browsing (`gamja-console-user` only).
#[cfg(feature = "user")]
impl Registry for RemoteRegistryView {
    fn repositories(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Page<String>> {
        self.console.repositories(prefix, after, limit)
    }

    fn images(
        &self,
        repo: &str,
        manifests: bool,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Page<Image>> {
        self.console.images(repo, manifests, after, limit)
    }

    fn manifest(&self, repo: &str, reference: &str) -> Result<Manifest> {
        self.console.manifest(repo, reference)
    }

    fn create_repository(&self, repo: &str) -> Result<()> {
        self.console.create_repository(repo)
    }

    fn delete(&self, repo: &str, reference: &str, revision: &str) -> Result<()> {
        self.console.delete(repo, reference, revision)
    }
}

#[cfg(feature = "user")]
impl ConsoleUserRegistry for RemoteRegistryView {
    fn has_native_grants(&self) -> bool {
        false
    }

    fn endpoint(&self) -> &str {
        &self.endpoint
    }

    fn policy_revision(&self) -> &str {
        "authz"
    }

    fn grants(&self, _identity: &Identity, _repo: Option<&str>) -> Grants {
        Grants {
            any_access: true,
            any_pull: true,
            any_push: true,
            catalog: true,
            pull: true,
            push: true,
            delete: true,
            pull_aliases: Vec::new(),
            push_aliases: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::{
        table::{
            AbortTransactReq, AttributeValue, BatchGetReq, BatchGetResp, BatchWriteReq,
            BatchWriteResp, CommitTransactReq, DeleteItemReq, DeleteItemResp,
            EnsurePlatformTablesReply, EnsurePlatformTablesRequest, GetItemReq, GetItemResp,
            PlatformTableEnsurePort, PrepareTransactReq, PrepareTransactResp, PutItemReq,
            PutItemResp, QueryReq, QueryResp, TableId, TableMetricsSnapshot, TablePort,
            TransactWriteReq, TransactWriteResp, UpdateItemReq, UpdateItemResp,
        },
        test_support::MemTable,
    };
    use model::{Error, ObjectCondition, ObjectInfo, ObjectPage};
    use parking_lot::{Condvar, Mutex};
    use std::{
        collections::BTreeSet,
        io::{Read, Write},
        time::Duration,
    };

    struct EmptyObjects;
    impl ObjectService for EmptyObjects {
        fn head_object(&self, _: DatasetId, _: &str) -> Result<ObjectInfo> {
            Err(Error::NotFound)
        }
        fn put_object(
            &self,
            _: DatasetId,
            _: &str,
            _: &mut dyn Read,
            _: ObjectCondition,
            _: &[u8],
        ) -> Result<model::PutOutcome> {
            Err(Error::NotFound)
        }
        fn get_range(&self, _: &ObjectInfo, _: u64, _: u64, _: &mut dyn Write) -> Result<()> {
            Err(Error::NotFound)
        }
        fn delete_object(&self, _: DatasetId, _: &str, _: ObjectCondition) -> Result<()> {
            Err(Error::NotFound)
        }
        fn list_objects(
            &self,
            _: DatasetId,
            _: &str,
            _: Option<&str>,
            _: usize,
        ) -> Result<ObjectPage> {
            Ok(ObjectPage {
                objects: Vec::new(),
                next_cursor: None,
            })
        }
        fn rename_object(&self, _: DatasetId, _: &str, _: &str) -> Result<()> {
            Err(Error::NotFound)
        }
    }

    struct StubTables {
        inner: MemTable,
        fail_repos: BTreeSet<String>,
        barrier_repos: BTreeSet<String>,
        arrived: Mutex<usize>,
        cv: Condvar,
    }

    impl StubTables {
        fn new(fail_repos: BTreeSet<String>, barrier_repos: BTreeSet<String>) -> Self {
            Self {
                inner: MemTable::new(),
                fail_repos,
                barrier_repos,
                arrived: Mutex::new(0),
                cv: Condvar::new(),
            }
        }
    }

    impl PlatformTableEnsurePort for StubTables {
        fn ensure_platform_tables(
            &self,
            req: &EnsurePlatformTablesRequest,
        ) -> Result<EnsurePlatformTablesReply> {
            self.inner.ensure_platform_tables(req)
        }
    }

    impl TablePort for StubTables {
        fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
            self.inner.put_item(req)
        }
        fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
            self.inner.get_item(req)
        }
        fn update_item(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
            self.inner.update_item(req)
        }
        fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
            self.inner.delete_item(req)
        }
        fn query(&self, req: &QueryReq) -> Result<QueryResp> {
            if req.index_name.is_none()
                && let Some(AttributeValue::S(repo)) = req.key_condition.expr_attr_values.get(":r")
            {
                if self.barrier_repos.contains(repo.as_str()) {
                    let mut guard = self.arrived.lock();
                    *guard += 1;
                    self.cv.notify_all();
                    while *guard < self.barrier_repos.len() {
                        let res = self.cv.wait_for(&mut guard, Duration::from_secs(5));
                        assert!(
                            !res.timed_out(),
                            "expected {} parallel registry tasks, got {}",
                            self.barrier_repos.len(),
                            *guard
                        );
                    }
                }
                if self.fail_repos.contains(repo.as_str()) {
                    return Err(Error::Io(std::io::Error::other("injected query failure")));
                }
            }
            self.inner.query(req)
        }
        fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
            self.inner.batch_get(req)
        }
        fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
            self.inner.batch_write(req)
        }
        fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
            self.inner.transact_write(req)
        }
        fn prepare_transact_item(&self, req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
            self.inner.prepare_transact_item(req)
        }
        fn commit_transact(&self, req: &CommitTransactReq) -> Result<()> {
            self.inner.commit_transact(req)
        }
        fn abort_transact(&self, req: &AbortTransactReq) -> Result<()> {
            self.inner.abort_transact(req)
        }
        fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
            self.inner.table_metrics(table_id)
        }
    }

    #[test]
    fn collect_usage_parallel_preserves_order_and_partial_errors() -> Result<()> {
        let tables = Arc::new(StubTables::new(
            BTreeSet::from(["repo-bad".to_owned()]),
            BTreeSet::from(["repo-a".to_owned(), "repo-c".to_owned()]),
        ));
        let client = PlatformTableClient::new(tables.clone(), tables);
        let view = RemoteRegistryView::new(
            Arc::new(EmptyObjects),
            client,
            "https://registry.local".into(),
        )?;

        let (empty, trunc_empty) = view.collect_usage(None, 16, 16)?;
        assert!(empty.is_empty() && !trunc_empty);
        let (empty_filter, _) = view.collect_usage(Some(&[]), 16, 16)?;
        assert!(empty_filter.is_empty());

        view.console.create_repository("repo-a")?;
        view.console.create_repository("repo-bad")?;
        view.console.create_repository("repo-c")?;

        let (single, _) = view.collect_usage(Some(&["repo-b-missing".into()]), 16, 16)?;
        assert_eq!(single.len(), 1);
        assert_eq!(single[0].name, "repo-b-missing");
        assert!(single[0].logical_bytes.is_none() && single[0].truncated);

        let (spaces, trunc) = view.collect_usage(
            Some(&["repo-a".into(), "repo-bad".into(), "repo-c".into()]),
            16,
            16,
        )?;
        assert!(!trunc);
        let names: Vec<&str> = spaces.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, vec!["repo-a", "repo-bad", "repo-c"]);
        assert_eq!(spaces[0].logical_bytes, Some(0));
        assert!(!spaces[0].truncated);
        assert!(spaces[1].logical_bytes.is_none());
        assert!(spaces[1].truncated);
        assert_eq!(spaces[2].logical_bytes, Some(0));
        assert!(!spaces[2].truncated);
        Ok(())
    }
}
