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
            AttributeValue, BatchGetReq, BatchGetResp, PlatformTableClient, PutItemReq,
            ReturnValues, TableKey, TablePort,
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
        AlwaysUnprocessed,
    }

    type BatchRead = Box<dyn FnOnce(&MemTable, &BatchGetReq) -> Result<BatchGetResp> + Send>;

    #[derive(Default)]
    pub(crate) struct CountingTables {
        pub(crate) next_batch: Mutex<Option<BatchRead>>,
        inner: Arc<MemTable>,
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
            let s_put = Arc::clone(self);
            let s_get = Arc::clone(self);
            let s_del = Arc::clone(self);
            let s_q = Arc::clone(self);
            let s_bg = Arc::clone(self);
            contracts::test_support::HookedTable::new(self.inner.clone())
                .on_put(move |port, req| {
                    s_put.check_write()?;
                    port.put_item(req)
                })
                .on_get(move |port, req| {
                    s_get.get_calls.lock().push(format!("{:?}", req.key.sk));
                    port.get_item(req)
                })
                .on_delete(move |port, req| {
                    s_del.check_write()?;
                    port.delete_item(req)
                })
                .on_query(move |port, req| {
                    *s_q.query_calls.lock() += 1;
                    port.query(req)
                })
                .on_batch_get(move |port, req| {
                    let total: usize = req.tables.iter().map(|t| t.keys.len()).sum();
                    s_bg.batch_calls.lock().push(total);
                    s_bg.batch_keys
                        .lock()
                        .extend(req.tables.iter().flat_map(|t| t.keys.iter().cloned()));
                    let read = s_bg.next_batch.lock().take();
                    if let Some(read) = read {
                        return read(&s_bg.inner, req);
                    }
                    let fault = s_bg.batch_fault.lock();
                    match &*fault {
                        BatchGetFault::None => port.batch_get(req),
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
                    }
                })
                .platform_client(Arc::clone(&self.inner))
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
        let tid = tables.client().ensure_table(&registry_tags_spec()).unwrap();
        let repos = tables
            .client()
            .ensure_table(&contracts::table::platform_specs::registry_repos_spec())
            .unwrap();
        let item = storage::repos::tests::tag_fixture(tables.inner.as_ref(), repos, repo, &tag);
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

}
