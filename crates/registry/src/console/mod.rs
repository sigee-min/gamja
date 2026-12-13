//! Console handle: metadata requests share registry admission without creating an HTTP owner cycle.
mod detail;
use crate::{
    Config, PersistentState,
    manifest::{self, Record, Tag},
    server::{Gateway, State, init_state},
    storage, wire,
};
use contracts::{
    ObjectService,
    registry::{Image, Manifest, Page, Registry},
    table::PlatformTableClient,
};
use model::{ChunkId, Error, Result};
use std::{
    collections::HashSet,
    sync::{Arc, Weak},
};

#[derive(Clone)]
enum ConsoleState {
    Strong(Arc<State>),
    Weak(Weak<State>),
}

#[derive(Clone)]
pub struct Console {
    state: ConsoleState,
}

impl Gateway {
    pub fn console(&self) -> Console {
        Console {
            state: ConsoleState::Weak(Arc::downgrade(&self.state)),
        }
    }
}

impl Console {
    /// Construct a standalone registry metadata/console handle backed by `objects` and `tables`
    /// without starting an HTTP [`Gateway`] or requiring an HTTP [`Authorizer`](crate::Authorizer).
    pub fn new(
        objects: Arc<dyn ObjectService>,
        tables: PlatformTableClient,
        config: Config,
    ) -> Result<Self> {
        let state = init_state(PersistentState::new(objects, tables), config, None, false)?;
        Ok(Self {
            state: ConsoleState::Strong(state),
        })
    }

    fn work<T>(&self, bytes: usize, f: impl FnOnce(&State) -> wire::Result<T>) -> Result<T> {
        let state = match &self.state {
            ConsoleState::Strong(state) => Arc::clone(state),
            ConsoleState::Weak(state) => state.upgrade().ok_or(Error::NotFound)?,
        };
        if state.is_closed() {
            return Err(Error::ResourceExhausted("registry is draining".into()));
        }
        let _worker = state
            .workers
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::ResourceExhausted("registry workers busy".into()))?;
        let _memory = state
            .memory
            .clone()
            .try_acquire_many_owned(bytes as u32)
            .map_err(|_| Error::ResourceExhausted("registry memory busy".into()))?;
        let _external = state
            .config
            .memory_reserve
            .as_ref()
            .map(|r| r(bytes))
            .transpose()?;
        f(&state).map_err(Error::from)
    }
}

fn bounds(after: Option<&str>, limit: usize) -> Result<()> {
    if !(1..=64).contains(&limit) || after.is_some_and(|s| s.len() > 1024) {
        return Err(Error::InvalidArgument("invalid registry page".into()));
    }
    Ok(())
}

fn image(reference: String, r: Record, rev: ChunkId) -> wire::Result<Image> {
    wire::digest(&r.digest)?;
    if r.media.len() > 256 {
        return Err(wire::Error::new(500, "UNKNOWN", "invalid media type"));
    }
    Ok(Image {
        reference,
        digest: r.digest,
        revision: manifest::revision(rev),
        media_type: r.media,
        manifest_bytes: r.size,
    })
}

fn append_tag_page(
    state: &State,
    repo: &str,
    tags: Vec<(Tag, ChunkId)>,
    items: &mut Vec<Image>,
) -> wire::Result<()> {
    let mut seen_digests = HashSet::new();
    let mut digests = Vec::new();
    for (tag, _) in &tags {
        wire::digest(&tag.digest)?;
        if !wire::tag(&tag.name) {
            return Err(wire::Error::new(500, "UNKNOWN", "invalid tag"));
        }
        if seen_digests.insert(tag.digest.clone()) {
            digests.push(tag.digest.clone());
        }
    }
    if digests.is_empty() {
        return Ok(());
    }
    let records = storage::batch_get_manifests(state, repo, &digests)?;
    for (tag, rev) in tags {
        if let Some(record) = records.get(&tag.digest)
            && record.incarnation == tag.incarnation
        {
            items.push(image(tag.name, record.clone(), rev)?);
        }
    }
    Ok(())
}

impl Registry for Console {
    fn repositories(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Page<String>> {
        bounds(after, limit)?;
        if prefix.len() > 255
            || !prefix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-/".contains(&b))
        {
            return Err(Error::InvalidArgument("invalid repository prefix".into()));
        }
        self.work(64 * 1024, |state| {
            if let Some(after) = after {
                wire::repository(after)?;
            }
            let (items, more) = storage::list_repos(state, prefix, after, limit)?;
            for name in &items {
                wire::repository(name)?;
            }
            let next_cursor = if more { items.last().cloned() } else { None };
            Ok(Page { items, next_cursor })
        })
    }

    fn images(
        &self,
        repo: &str,
        manifests: bool,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Page<Image>> {
        bounds(after, limit)?;
        self.work(128 * 1024, |state| {
            wire::repository(repo)?;
            if !storage::repo_exists(state, repo)? {
                return Err(wire::Error::new(404, "NAME_UNKNOWN", "repository unknown"));
            }
            if let Some(last) = after {
                if manifests {
                    wire::digest(last)?;
                } else if !wire::tag(last) {
                    return Err(wire::Error::new(400, "UNKNOWN", "invalid registry cursor"));
                }
            }
            let mut cursor = after.map(str::to_owned);
            let mut items = Vec::new();
            let mut more = false;
            let mut scanned = 0;
            while items.len() < limit && scanned < 256 {
                let want = (limit - items.len()).max(1).min(256 - scanned);
                if manifests {
                    let (page, has_more) =
                        storage::list_manifests(state, repo, cursor.as_deref(), want)?;
                    if page.is_empty() {
                        more = false;
                        break;
                    }
                    scanned += page.len();
                    for (record, rev) in page {
                        cursor = Some(record.digest.clone());
                        items.push(image(record.digest.clone(), record, rev)?);
                    }
                    more = has_more;
                } else {
                    let (page, has_more) =
                        storage::list_tags(state, repo, cursor.as_deref(), want)?;
                    if page.is_empty() {
                        more = false;
                        break;
                    }
                    scanned += page.len();
                    cursor = page.last().map(|(t, _)| t.name.clone());
                    append_tag_page(state, repo, page, &mut items)?;
                    more = has_more;
                }
                if !more {
                    break;
                }
            }
            Ok(Page {
                items,
                next_cursor: if more { cursor } else { None },
            })
        })
    }

    fn manifest(&self, repo: &str, reference: &str) -> Result<Manifest> {
        self.work(2 * 1024 * 1024, |state| {
            detail::read(state, repo, reference)
        })
    }

    fn create_repository(&self, repo: &str) -> Result<()> {
        self.work(4096, |state| {
            wire::repository(repo)?;
            storage::create_repo_strict(state, repo)?;
            Ok(())
        })
    }

    fn delete(&self, repo: &str, reference: &str, revision: &str) -> Result<()> {
        self.work(8192, |state| {
            wire::repository(repo)?;
            if revision.len() != 64 {
                return Err(wire::Error::new(
                    400,
                    "UNKNOWN",
                    "expected registry revision required",
                ));
            }
            manifest::remove(state, repo, reference, Some(revision))
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use contracts::{
        table::{
            AbortTransactReq, AttributeValue, BatchGetReq, BatchGetResp, BatchWriteReq,
            BatchWriteResp, CommitTransactReq, DeleteItemReq, DeleteItemResp,
            EnsurePlatformTablesReply, EnsurePlatformTablesRequest, GetItemReq, GetItemResp,
            KeyScalar, PartitionDirectoryPort, PartitionDirectorySnapshot, PartitionRange,
            PlatformTableClient, PlatformTableEnsurePort, PrepareTransactReq, PrepareTransactResp,
            PutItemReq, PutItemResp, QueryReq, QueryResp, ReturnValues, TableId, TableKey,
            TableMetricsSnapshot, TableName, TablePort, TableSchema, TransactWriteReq,
            TransactWriteResp, UpdateItemReq, UpdateItemResp,
            platform_specs::{registry_manifests_spec, registry_tags_spec},
        },
        test_support::MemTable,
    };
    use model::{DatasetId, ObjectCondition, ObjectInfo, ObjectPage};
    use parking_lot::Mutex;
    use std::collections::BTreeMap;
    use std::io::{Read, Write};

    pub(crate) struct EmptyObjects;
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

    #[derive(Clone, Default)]
    pub(crate) enum BatchGetFault {
        #[default]
        None,
        ScriptedUnprocessed {
            trailing_attempts: usize,
            final_keys: Option<Vec<TableKey>>,
        },
        AlwaysUnprocessed,
        UnexpectedTableId,
        ResourceExhausted,
    }

    type BatchRead = Box<dyn FnOnce(&MemTable, &BatchGetReq) -> Result<BatchGetResp> + Send>;

    #[derive(Default)]
    pub(crate) struct CountingTables {
        pub(crate) next_batch: Mutex<Option<BatchRead>>,
        inner: MemTable,
        pub(crate) fail_write_after: Mutex<Option<usize>>,
        pub(crate) get_calls: Mutex<Vec<String>>,
        pub(crate) query_calls: Mutex<usize>,
        pub(crate) batch_calls: Mutex<Vec<usize>>,
        pub(crate) batch_keys: Mutex<Vec<TableKey>>,
        batch_fault: Mutex<BatchGetFault>,
    }

    impl CountingTables {
        fn check_write(&self) -> Result<()> {
            let mut remaining = self.fail_write_after.lock();
            match *remaining {
                Some(0) => {
                    *remaining = None;
                    Err(Error::ResourceExhausted(
                        "injected table write failure".into(),
                    ))
                }
                Some(n) => {
                    *remaining = Some(n - 1);
                    Ok(())
                }
                None => Ok(()),
            }
        }

        pub(crate) fn client(self: &Arc<Self>) -> PlatformTableClient {
            PlatformTableClient::from_unified(Arc::clone(self))
        }
        pub(crate) fn reset_counts(&self) {
            self.get_calls.lock().clear();
            *self.query_calls.lock() = 0;
            self.batch_calls.lock().clear();
            self.batch_keys.lock().clear();
        }
        pub(crate) fn set_batch_fault(&self, fault: BatchGetFault) {
            *self.batch_fault.lock() = fault;
        }
    }

    impl TablePort for CountingTables {
        fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
            self.check_write()?;
            self.inner.put_item(req)
        }
        fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
            self.get_calls.lock().push(format!("{:?}", req.key.sk));
            self.inner.get_item(req)
        }
        fn update_item(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
            self.inner.update_item(req)
        }
        fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
            self.check_write()?;
            self.inner.delete_item(req)
        }
        fn query(&self, req: &QueryReq) -> Result<QueryResp> {
            *self.query_calls.lock() += 1;
            self.inner.query(req)
        }
        fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
            let total: usize = req.tables.iter().map(|t| t.keys.len()).sum();
            self.batch_calls.lock().push(total);
            self.batch_keys
                .lock()
                .extend(req.tables.iter().flat_map(|t| t.keys.iter().cloned()));
            let read = self.next_batch.lock().take();
            if let Some(read) = read {
                return read(&self.inner, req);
            }
            let mut fault = self.batch_fault.lock();
            match &mut *fault {
                BatchGetFault::None => self.inner.batch_get(req),
                BatchGetFault::ResourceExhausted => {
                    Err(Error::ResourceExhausted("table busy".into()))
                }
                BatchGetFault::ScriptedUnprocessed {
                    trailing_attempts,
                    final_keys,
                } => {
                    if *trailing_attempts == 0 {
                        if let Some(keys) = final_keys.take() {
                            assert_eq!(req.tables.len(), 1);
                            return Ok(BatchGetResp {
                                tables: vec![contracts::table::BatchGetTableItems {
                                    table_id: req.tables[0].table_id,
                                    items: Vec::new(),
                                    unprocessed_keys: keys,
                                }],
                            });
                        }
                        return self.inner.batch_get(req);
                    }
                    *trailing_attempts -= 1;
                    let mut partial_req = req.clone();
                    let mut held = Vec::new();
                    for table in &mut partial_req.tables {
                        if let Some(last) = table.keys.pop() {
                            held.push((table.table_id, last));
                        }
                    }
                    let mut resp = if partial_req.tables.iter().any(|t| !t.keys.is_empty()) {
                        self.inner.batch_get(&partial_req)?
                    } else {
                        BatchGetResp {
                            tables: req
                                .tables
                                .iter()
                                .map(|t| contracts::table::BatchGetTableItems {
                                    table_id: t.table_id,
                                    items: Vec::new(),
                                    unprocessed_keys: Vec::new(),
                                })
                                .collect(),
                        }
                    };
                    for (tid, key) in held {
                        if let Some(entry) = resp.tables.iter_mut().find(|e| e.table_id == tid) {
                            entry.unprocessed_keys.push(key);
                        }
                    }
                    Ok(resp)
                }
                BatchGetFault::AlwaysUnprocessed => Ok(BatchGetResp {
                    tables: req
                        .tables
                        .iter()
                        .map(|t| contracts::table::BatchGetTableItems {
                            table_id: t.table_id,
                            items: Vec::new(),
                            unprocessed_keys: t.keys.clone(),
                        })
                        .collect(),
                }),
                BatchGetFault::UnexpectedTableId => {
                    let mut resp = self.inner.batch_get(req)?;
                    for entry in &mut resp.tables {
                        entry.table_id = TableId(entry.table_id.0.wrapping_add(1));
                    }
                    Ok(resp)
                }
            }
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

    impl PartitionDirectoryPort for CountingTables {
        fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema> {
            self.inner.get_table_schema(table_id)
        }
        fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
            self.inner.get_table_schema_by_name(name)
        }
        fn get_directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
            self.inner.get_directory(table_id)
        }
        fn route_key(&self, table_id: TableId, pk_bytes: &[u8]) -> Result<PartitionRange> {
            self.inner.route_key(table_id, pk_bytes)
        }
        fn is_platform_managed_table(&self, table_id: TableId) -> Option<bool> {
            self.inner.is_platform_managed_table(table_id)
        }
    }

    impl PlatformTableEnsurePort for CountingTables {
        fn ensure_platform_tables(
            &self,
            req: &EnsurePlatformTablesRequest,
        ) -> Result<EnsurePlatformTablesReply> {
            self.inner.ensure_platform_tables(req)
        }
    }

    #[test]
    fn standalone_console_operates_without_gateway() {
        let tables = PlatformTableClient::from_unified(Arc::new(MemTable::new()));
        let console = Console::new(
            Arc::new(EmptyObjects),
            tables,
            Config::stateless(DatasetId::SYSTEM),
        )
        .unwrap();
        console.create_repository("team/app").unwrap();
        let page = console.repositories("", None, 10).unwrap();
        assert_eq!(page.items, vec!["team/app".to_owned()]);
    }

    pub(crate) fn seed_manifest_record(
        tables: &Arc<CountingTables>,
        repo: &str,
        digest: &str,
        inc: &str,
    ) -> Vec<u8> {
        let record = Record {
            digest: digest.to_owned(),
            key: format!(
                "r/{}/manifests/{}",
                model::hex::encode(repo.as_bytes()),
                &digest[7..]
            ),
            media: "application/vnd.oci.image.manifest.v1+json".to_owned(),
            size: 512,
            incarnation: inc.to_owned(),
            subject: None,
            artifact_type: None,
            annotations: BTreeMap::new(),
            pushed_at_secs: 0,
        };
        let bytes = serde_json::to_vec(&record).unwrap();
        let rev = ChunkId::from_bytes(&bytes);
        let tid = tables
            .client()
            .ensure_table(&registry_manifests_spec())
            .unwrap();
        let sk = storage::manifest_sk(digest);
        let item = BTreeMap::from([
            ("repo".to_owned(), AttributeValue::S(repo.to_owned())),
            ("digest".to_owned(), AttributeValue::S(sk.clone())),
            ("kind".to_owned(), AttributeValue::S("manifest".to_owned())),
            (
                "repo_digest".to_owned(),
                AttributeValue::S(format!("{repo}\0{sk}")),
            ),
            ("val".to_owned(), AttributeValue::B(bytes.clone())),
            ("rev".to_owned(), AttributeValue::B(rev.0.to_vec())),
        ]);
        tables
            .inner
            .put_item(&PutItemReq {
                table_id: tid,
                item,
                condition: None,
                return_values: ReturnValues::None,
            })
            .unwrap();
        bytes
    }

    pub(crate) fn seed_tag_record(
        tables: &Arc<CountingTables>,
        repo: &str,
        tag_name: &str,
        digest: &str,
        inc: &str,
    ) -> Vec<u8> {
        let tag = Tag {
            digest: digest.to_owned(),
            incarnation: inc.to_owned(),
            name: tag_name.to_owned(),
        };
        let bytes = serde_json::to_vec(&tag).unwrap();
        let rev = ChunkId::from_bytes(&bytes);
        let tid = tables.client().ensure_table(&registry_tags_spec()).unwrap();
        let item = BTreeMap::from([
            ("repo".to_owned(), AttributeValue::S(repo.to_owned())),
            (
                "tag".to_owned(),
                AttributeValue::S(storage::tag_sk(tag_name)),
            ),
            ("digest".to_owned(), AttributeValue::S(digest.to_owned())),
            (
                "repo_tag".to_owned(),
                AttributeValue::S(format!("{repo}\0{tag_name}")),
            ),
            ("val".to_owned(), AttributeValue::B(bytes.clone())),
            ("rev".to_owned(), AttributeValue::B(rev.0.to_vec())),
        ]);
        tables
            .inner
            .put_item(&PutItemReq {
                table_id: tid,
                item,
                condition: None,
                return_values: ReturnValues::None,
            })
            .unwrap();
        bytes
    }

    #[test]
    fn repositories_and_images_use_batch_queries_with_zero_entry_loads() {
        let tables = Arc::new(CountingTables::default());
        let console = Console::new(
            Arc::new(EmptyObjects),
            tables.client(),
            Config::stateless(DatasetId::SYSTEM),
        )
        .unwrap();

        let expected_repos: Vec<String> = (0..20).map(|i| format!("team/repo-{i:02}")).collect();
        for repo in &expected_repos {
            console.create_repository(repo).unwrap();
        }

        // 1. repositories() with 20 repos: 1 GSI query call, 0 single-key gets.
        tables.reset_counts();
        let repo_page = console.repositories("", None, 20).unwrap();
        assert_eq!(repo_page.items, expected_repos);
        assert!(tables.get_calls.lock().is_empty());
        assert_eq!(*tables.query_calls.lock(), 1);

        // 2. images() for 20 tags pointing to 10 distinct manifests (2 tags per manifest).
        let repo = "team/repo-00";
        let mut expected_digests = Vec::new();
        let mut expected_tag_revs = Vec::new();
        let mut expected_manifest_revs = Vec::new();
        for m in 0..10usize {
            let digest = format!("sha256:{m:064x}");
            let mraw = seed_manifest_record(&tables, repo, &digest, "inc-1");
            expected_manifest_revs.push((
                digest.clone(),
                manifest::revision(ChunkId::from_bytes(&mraw)),
            ));
            expected_digests.push(digest);
        }
        for i in 0..20usize {
            let tag_name = format!("v{i:02}");
            let digest = &expected_digests[i % 10];
            let traw = seed_tag_record(&tables, repo, &tag_name, digest, "inc-1");
            expected_tag_revs.push((
                tag_name,
                digest.clone(),
                manifest::revision(ChunkId::from_bytes(&traw)),
            ));
        }

        tables.reset_counts();
        let tag_page = console.images(repo, false, None, 20).unwrap();
        assert_eq!(tag_page.items.len(), 20);
        for (item, (exp_tag, exp_digest, exp_rev)) in
            tag_page.items.iter().zip(expected_tag_revs.iter())
        {
            assert_eq!(&item.reference, exp_tag);
            assert_eq!(&item.digest, exp_digest);
            assert_eq!(&item.revision, exp_rev);
            assert_eq!(item.manifest_bytes, 512);
        }
        assert_eq!(tables.get_calls.lock().len(), 1);
        assert_eq!(*tables.query_calls.lock(), 1);
        assert_eq!(tables.batch_calls.lock().as_slice(), &[10]);

        // 3. images() for manifests == true: 1 query, 0 entry single gets.
        tables.reset_counts();
        let manifest_page = console.images(repo, true, None, 20).unwrap();
        assert_eq!(manifest_page.items.len(), 10);
        for (item, (exp_digest, exp_rev)) in manifest_page
            .items
            .iter()
            .zip(expected_manifest_revs.iter())
        {
            assert_eq!(&item.reference, exp_digest);
            assert_eq!(&item.digest, exp_digest);
            assert_eq!(&item.revision, exp_rev);
        }
        assert_eq!(tables.get_calls.lock().len(), 1);
        assert_eq!(*tables.query_calls.lock(), 1);
        assert!(tables.batch_calls.lock().is_empty());
    }

    #[test]
    fn console_batch_handles_empty_pages_missing_manifests_and_stale_incarnations() {
        let tables = Arc::new(CountingTables::default());
        let console = Console::new(
            Arc::new(EmptyObjects),
            tables.client(),
            Config::stateless(DatasetId::SYSTEM),
        )
        .unwrap();

        tables.reset_counts();
        let empty_repos = console.repositories("", None, 10).unwrap();
        assert!(empty_repos.items.is_empty());
        assert!(empty_repos.next_cursor.is_none());
        assert!(tables.batch_calls.lock().is_empty());

        console.create_repository("team/edge").unwrap();
        tables.reset_counts();
        let empty_tags = console.images("team/edge", false, None, 10).unwrap();
        assert!(empty_tags.items.is_empty());
        assert!(empty_tags.next_cursor.is_none());
        assert!(tables.batch_calls.lock().is_empty());

        let d_valid = format!("sha256:{:064x}", 1);
        let d_missing = format!("sha256:{:064x}", 2);
        seed_manifest_record(&tables, "team/edge", &d_valid, "inc-live");
        seed_tag_record(&tables, "team/edge", "a-valid", &d_valid, "inc-live");
        seed_tag_record(&tables, "team/edge", "b-stale", &d_valid, "inc-old");
        seed_tag_record(&tables, "team/edge", "c-dangling", &d_missing, "inc-1");

        tables.reset_counts();
        let page = console.images("team/edge", false, None, 10).unwrap();
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].reference, "a-valid");
        assert_eq!(page.items[0].digest, d_valid);
        assert_eq!(tables.get_calls.lock().len(), 1);
        assert_eq!(tables.batch_calls.lock().as_slice(), &[2]);
    }

    pub(crate) fn seed_raw_manifest_item(
        tables: &Arc<CountingTables>,
        repo: &str,
        digest: &str,
        val: Option<AttributeValue>,
    ) {
        let tid = tables
            .client()
            .ensure_table(&registry_manifests_spec())
            .unwrap();
        let sk = storage::manifest_sk(digest);
        let mut item = BTreeMap::from([
            ("repo".to_owned(), AttributeValue::S(repo.to_owned())),
            ("digest".to_owned(), AttributeValue::S(sk.clone())),
            ("kind".to_owned(), AttributeValue::S("manifest".to_owned())),
            (
                "repo_digest".to_owned(),
                AttributeValue::S(format!("{repo}\0{sk}")),
            ),
        ]);
        if let Some(val) = val {
            item.insert("val".to_owned(), val);
        }
        tables
            .inner
            .put_item(&PutItemReq {
                table_id: tid,
                item,
                condition: None,
                return_values: ReturnValues::None,
            })
            .unwrap();
    }

    #[test]
    fn console_batch_retries_transient_unprocessed_keys_and_preserves_all_tags() {
        let tables = Arc::new(CountingTables::default());
        let console = Console::new(
            Arc::new(EmptyObjects),
            tables.client(),
            Config::stateless(DatasetId::SYSTEM),
        )
        .unwrap();
        let repo = "team/retry";
        console.create_repository(repo).unwrap();

        for i in 0..3usize {
            let digest = format!("sha256:{i:064x}");
            seed_manifest_record(&tables, repo, &digest, "inc-1");
            seed_tag_record(&tables, repo, &format!("v{i}"), &digest, "inc-1");
        }

        tables.reset_counts();
        tables.set_batch_fault(BatchGetFault::ScriptedUnprocessed {
            trailing_attempts: 2,
            final_keys: None,
        });
        let page = console.images(repo, false, None, 10).unwrap();
        let refs: Vec<&str> = page.items.iter().map(|i| i.reference.as_str()).collect();
        assert_eq!(refs, vec!["v0", "v1", "v2"]);
        assert_eq!(tables.batch_calls.lock().as_slice(), &[3, 1, 1]);
    }

    #[test]
    fn console_batch_fails_closed_when_unprocessed_keys_exhaust_retries() {
        let tables = Arc::new(CountingTables::default());
        let console = Console::new(
            Arc::new(EmptyObjects),
            tables.client(),
            Config::stateless(DatasetId::SYSTEM),
        )
        .unwrap();
        let repo = "team/incomplete";
        console.create_repository(repo).unwrap();

        for i in 0..2usize {
            let digest = format!("sha256:{i:064x}");
            seed_manifest_record(&tables, repo, &digest, "inc-1");
            seed_tag_record(&tables, repo, &format!("v{i}"), &digest, "inc-1");
        }

        tables.reset_counts();
        tables.set_batch_fault(BatchGetFault::AlwaysUnprocessed);
        let err = console
            .images(repo, false, None, 10)
            .err()
            .expect("expected incomplete batch read error");
        assert_eq!(err.kind(), model::ErrorKind::Backend);
        assert!(
            err.to_string().contains("unprocessed keys"),
            "unexpected error: {err}"
        );
        assert_eq!(tables.batch_calls.lock().as_slice(), &[2, 2, 2, 2, 2]);
    }

    #[test]
    fn console_batch_rejects_inconsistent_unprocessed_key_identities() {
        let tables = Arc::new(CountingTables::default());
        let console = Console::new(
            Arc::new(EmptyObjects),
            tables.client(),
            Config::stateless(DatasetId::SYSTEM),
        )
        .unwrap();
        let repo = "team/invalid-retry";
        console.create_repository(repo).unwrap();

        let key = |repo: &str, i: usize| TableKey {
            pk: KeyScalar::String(repo.to_owned()),
            sk: Some(KeyScalar::String(storage::manifest_sk(&format!(
                "sha256:{i:064x}"
            )))),
        };
        for i in 0..3usize {
            let digest = format!("sha256:{i:064x}");
            seed_manifest_record(&tables, repo, &digest, "inc-1");
            seed_tag_record(&tables, repo, &format!("v{i}"), &digest, "inc-1");
        }

        // All malformed responses fit within the requested key count. The
        // later retry would otherwise succeed and silently omit requested tags.
        for (case, trailing_attempts, final_keys, expected_calls) in [
            ("different repo", 0, vec![key("team/other", 0)], &[3][..]),
            ("unknown digest", 0, vec![key(repo, 3)], &[3][..]),
            (
                "duplicate key",
                0,
                vec![key(repo, 0), key(repo, 0)],
                &[3][..],
            ),
            ("already processed", 1, vec![key(repo, 0)], &[3, 1][..]),
        ] {
            tables.reset_counts();
            tables.set_batch_fault(BatchGetFault::ScriptedUnprocessed {
                trailing_attempts,
                final_keys: Some(final_keys),
            });
            let err = console
                .images(repo, false, None, 10)
                .err()
                .unwrap_or_else(|| panic!("{case}: expected unprocessed key corruption error"));
            assert_eq!(err.kind(), model::ErrorKind::Corruption, "{case}");
            assert!(err.to_string().contains("unprocessed key"), "{case}: {err}");
            assert_eq!(
                tables.batch_calls.lock().as_slice(),
                expected_calls,
                "{case}"
            );
        }
    }

    #[test]
    fn console_batch_propagates_decode_errors_and_unexpected_table_id() {
        let tables = Arc::new(CountingTables::default());
        let console = Console::new(
            Arc::new(EmptyObjects),
            tables.client(),
            Config::stateless(DatasetId::SYSTEM),
        )
        .unwrap();
        let repo = "team/corrupt";
        console.create_repository(repo).unwrap();

        let d_valid = format!("sha256:{:064x}", 1);
        let d_bad = format!("sha256:{:064x}", 2);
        seed_manifest_record(&tables, repo, &d_valid, "inc-1");
        seed_raw_manifest_item(
            &tables,
            repo,
            &d_bad,
            Some(AttributeValue::B(b"{not-valid-json".to_vec())),
        );
        seed_tag_record(&tables, repo, "a-valid", &d_valid, "inc-1");
        seed_tag_record(&tables, repo, "b-corrupt", &d_bad, "inc-1");

        let err = console
            .images(repo, false, None, 10)
            .err()
            .expect("expected decode error");
        assert_eq!(err.kind(), model::ErrorKind::Backend);
        assert!(
            err.to_string().contains("invalid registry state record"),
            "unexpected error: {err}"
        );

        // Missing payload attribute also fails closed instead of omitting the tag.
        seed_raw_manifest_item(&tables, repo, &d_bad, None);
        let err = console
            .images(repo, false, None, 10)
            .err()
            .expect("expected missing payload error");
        assert_eq!(err.kind(), model::ErrorKind::Backend);
        assert!(
            err.to_string().contains("registry row missing payload"),
            "unexpected error: {err}"
        );

        // Unexpected table_id in batch_get response fails closed as Corruption.
        seed_manifest_record(&tables, repo, &d_bad, "inc-1");
        tables.set_batch_fault(BatchGetFault::UnexpectedTableId);
        let err = console
            .images(repo, false, None, 10)
            .err()
            .expect("expected table_id corruption error");
        assert_eq!(err.kind(), model::ErrorKind::Corruption);
    }

    #[test]
    fn console_tag_pagination_filters_absent_and_stale_across_cursors() {
        let tables = Arc::new(CountingTables::default());
        let console = Console::new(
            Arc::new(EmptyObjects),
            tables.client(),
            Config::stateless(DatasetId::SYSTEM),
        )
        .unwrap();
        let repo = "team/paged";
        console.create_repository(repo).unwrap();

        let d0 = format!("sha256:{:064x}", 10);
        let d_missing = format!("sha256:{:064x}", 11);
        let d3 = format!("sha256:{:064x}", 13);
        let d4 = format!("sha256:{:064x}", 14);
        seed_manifest_record(&tables, repo, &d0, "inc-live");
        seed_manifest_record(&tables, repo, &d3, "inc-live");
        seed_manifest_record(&tables, repo, &d4, "inc-live");

        seed_tag_record(&tables, repo, "t0", &d0, "inc-live");
        seed_tag_record(&tables, repo, "t1", &d_missing, "inc-live");
        seed_tag_record(&tables, repo, "t2", &d0, "inc-stale");
        seed_tag_record(&tables, repo, "t3", &d3, "inc-live");
        seed_tag_record(&tables, repo, "t4", &d4, "inc-live");

        let page1 = console.images(repo, false, None, 2).unwrap();
        let refs1: Vec<&str> = page1.items.iter().map(|i| i.reference.as_str()).collect();
        assert_eq!(refs1, vec!["t0", "t3"]);
        assert_eq!(page1.next_cursor.as_deref(), Some("t3"));

        let page2 = console
            .images(repo, false, page1.next_cursor.as_deref(), 2)
            .unwrap();
        let refs2: Vec<&str> = page2.items.iter().map(|i| i.reference.as_str()).collect();
        assert_eq!(refs2, vec!["t4"]);
        assert!(page2.next_cursor.is_none());
    }
}
