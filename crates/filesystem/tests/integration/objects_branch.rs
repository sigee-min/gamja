#![allow(clippy::disallowed_types)]
use super::objects_support::*;
use contracts::branch::{AsOfPoint, BranchId, BranchSelector};
use filesystem::objects::{
    BranchedObjectService, FileObjects, ObjectBranchStore, ObjectBranchView,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Cursor,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

type HistMap = BTreeMap<(Vec<u8>, u64), Option<Vec<u8>>>;

struct BranchStore {
    store: Arc<volume::Store>,
    ts: Mutex<BTreeMap<u64, u64>>,
    hist: Mutex<HistMap>,
    parents: Mutex<BTreeMap<BranchId, BranchId>>,
    scans: Arc<AtomicUsize>,
    rows: Arc<AtomicUsize>,
    cap: AtomicUsize,
}

impl BranchStore {
    fn new(store: Arc<volume::Store>) -> Self {
        Self {
            store,
            ts: Mutex::default(),
            hist: Mutex::default(),
            parents: Mutex::default(),
            scans: Arc::default(),
            rows: Arc::default(),
            cap: AtomicUsize::new(0),
        }
    }
}

struct BranchView {
    store: Arc<volume::Store>,
    id: BranchId,
    parent: Option<BranchId>,
    as_of: u64,
    hist: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    scans: Arc<AtomicUsize>,
    rows: Arc<AtomicUsize>,
    cap: usize,
}

impl BranchView {
    fn pfx_for(id: &BranchId) -> Vec<u8> {
        [b"\x82br/".as_slice(), id.as_bytes(), &[0]].concat()
    }
    fn pfx(&self) -> Vec<u8> {
        Self::pfx_for(&self.id)
    }
    fn okey(&self, k: &[u8]) -> Vec<u8> {
        [self.pfx().as_slice(), k].concat()
    }
}

impl ObjectBranchView for BranchView {
    fn branch_id(&self) -> &BranchId {
        &self.id
    }
    fn as_of_generation(&self) -> u64 {
        self.as_of
    }
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let snap = self.store.snapshot()?;
        if !self.id.is_main()
            && let Some(raw) = snap.get(&self.okey(key))?
        {
            return match raw.as_slice().split_first() {
                Some((&0, _)) => Ok(None),
                Some((&1, rest)) => Ok(Some(rest.to_vec())),
                _ => Err(Error::Corruption("overlay".into())),
            };
        }
        if let Some(parent) = &self.parent
            && !parent.is_main()
            && let Some(raw) = snap.get(&[Self::pfx_for(parent).as_slice(), key].concat())?
        {
            return match raw.as_slice().split_first() {
                Some((&0, _)) => Ok(None),
                Some((&1, rest)) => Ok(Some(rest.to_vec())),
                _ => Err(Error::Corruption("overlay".into())),
            };
        }
        if let Some(v) = self.hist.get(key) {
            return Ok(v.clone());
        }
        Ok(snap.get(key)?.map(|v| v.as_slice().to_vec()))
    }
    fn publish(
        &self,
        key: &[u8],
        input: &mut dyn std::io::Read,
        encode: &dyn Fn(&model::PreparedReceipt) -> model::Result<Vec<u8>>,
        check: &dyn Fn(Option<&[u8]>) -> model::Result<model::ObjectMutation>,
    ) -> model::Result<(contracts::PreparedBlob, model::ObjectMutation)> {
        let (ds, _) = filesystem::objects::parse_dataset_obj_key(key).ok_or(Error::Unauthorized)?;
        let body = TestBlob(self.store.clone()).prepare_with_size(
            ds,
            OperationId((self.store.generation()? as u128) << 64),
            input,
        )?;
        let mutation = self.edit(&[(key, &encode(&body.receipt)?)], check)?;
        Ok((body, mutation))
    }
    fn edit(
        &self,
        edits: &[(&[u8], &[u8])],
        check: &dyn Fn(Option<&[u8]>) -> Result<ObjectMutation>,
    ) -> Result<ObjectMutation> {
        if self.id.is_main() {
            return Err(Error::InvalidArgument("main write".into()));
        }
        let mutation = check(self.get(edits[0].0)?.as_deref())?;
        self.store.transaction_wait(Duration::from_secs(2), |tx| {
            for (key, value) in edits {
                tx.put(&self.okey(key), &[&[1u8][..], *value].concat())?;
            }
            Ok(())
        })?;
        Ok(mutation)
    }
    fn scan_prefix(
        &self,
        pfx: &[u8],
        after: Option<&[u8]>,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        if self.id.is_main() {
            return Ok(Vec::new());
        }
        self.scans.fetch_add(1, Ordering::Relaxed);
        let eff = if self.cap > 0 {
            limit.min(self.cap)
        } else {
            limit
        }
        .min(128);
        let snap = self.store.snapshot()?;
        let bp = self.pfx();
        let sp = [bp.as_slice(), pfx].concat();
        let ak = after.map(|a| self.okey(a));
        let page = snap.scan_prefix(&sp, ak.as_deref(), eff)?;
        let out: Vec<_> = page
            .entries
            .iter()
            .filter_map(|(k, v)| {
                k.strip_prefix(bp.as_slice())
                    .zip(v.as_slice().split_first())
                    .and_then(|(uk, (&t, r))| (t == 1).then(|| (uk.to_vec(), r.to_vec())))
            })
            .collect();
        self.rows.fetch_add(out.len(), Ordering::Relaxed);
        Ok(out)
    }
}

impl BranchStore {
    fn resolve_as_of(&self, as_of: AsOfPoint) -> Result<u64> {
        match as_of {
            AsOfPoint::Latest => self.store.generation(),
            AsOfPoint::Generation(g) => Ok(g),
            AsOfPoint::TimestampMs(ts) => self
                .ts
                .lock()
                .unwrap()
                .range(..=ts)
                .next_back()
                .map(|(_, &g)| g)
                .ok_or(Error::NotFound),
        }
    }
}

impl ObjectBranchStore for BranchStore {
    fn open_view(
        &self,
        id: &BranchId,
        as_of: Option<AsOfPoint>,
    ) -> Result<Arc<dyn ObjectBranchView>> {
        let g = match as_of {
            Some(p) => self.resolve_as_of(p)?,
            None => self.store.generation()?,
        };
        let mut hist = BTreeMap::new();
        for ((k, wg), v) in self.hist.lock().unwrap().iter() {
            if *wg > g {
                hist.entry(k.clone()).or_insert_with(|| v.clone());
            }
        }
        let parent = self.parents.lock().unwrap().get(id).cloned();
        Ok(Arc::new(BranchView {
            store: self.store.clone(),
            id: id.clone(),
            parent,
            as_of: g,
            hist,
            scans: self.scans.clone(),
            rows: self.rows.clone(),
            cap: self.cap.load(Ordering::Relaxed),
        }))
    }
}

type BranchFo = Arc<FileObjects<MetadataStore, TestBlob>>;

fn open_fo(
    img: &Path,
    create: bool,
) -> (
    Arc<BranchStore>,
    Arc<TestBlob>,
    BranchFo,
    Arc<BranchedObjectService>,
) {
    let (store, _, blob, fs) = open_fs_ports(img, create);
    let bs = Arc::new(BranchStore::new(store));
    let fo = Arc::new(FileObjects::new(fs).unwrap());
    let branched = Arc::new(BranchedObjectService::new(fo.clone(), bs.clone()));
    (bs, blob, fo, branched)
}

fn sel(name: &str, as_of_ms: Option<u64>) -> BranchSelector {
    BranchSelector {
        branch_name: Some(name.into()),
        as_of_ms,
    }
}

fn put_br(svc: &BranchedObjectService, k: &str, b: &[u8], m: &[u8], s: Option<&BranchSelector>) {
    svc.put_object_branch(DATASET, k, &mut Cursor::new(b), ObjectCondition::Any, m, s)
        .unwrap();
}

fn read_br(
    svc: &BranchedObjectService,
    k: &str,
    s: Option<&BranchSelector>,
) -> (ObjectInfo, Vec<u8>) {
    let info = svc.head_object_branch(DATASET, k, s).unwrap();
    let mut buf = Vec::new();
    svc.get_range_branch(&info, 0, info.size, &mut buf, s)
        .unwrap();
    (info, buf)
}

fn assert_paginated(
    svc: &BranchedObjectService,
    pfx: &str,
    limit: usize,
    s: &BranchSelector,
    want: &BTreeMap<String, (Vec<u8>, u64)>,
) {
    let (mut cur, mut seen, mut obs, mut prev) =
        (None, BTreeSet::new(), BTreeMap::new(), None::<String>);
    loop {
        let p = svc
            .list_objects_branch(DATASET, pfx, cur.as_deref(), limit, Some(s))
            .unwrap();
        assert!(p.objects.len() <= limit);
        for o in &p.objects {
            assert!(
                o.key.starts_with(pfx)
                    && prev.as_ref().is_none_or(|x| x < &o.key)
                    && seen.insert(o.key.clone())
            );
            obs.insert(o.key.clone(), (o.application_metadata.clone(), o.size));
            prev = Some(o.key.clone());
        }
        assert_eq!(p.next_cursor.is_some(), obs.len() < want.len());
        if p.next_cursor.is_some() {
            assert_eq!(p.objects.len(), limit);
            cur = p.next_cursor;
        } else {
            break;
        }
    }
    assert_eq!(&obs, want);
}

#[test]
fn branch_envelope_isolation_reopen_time_travel_and_bounded_pagination() {
    // 1. Envelope roundtrip & validation.
    let s = sel("exp/v1", Some(1_700_000_000_000));
    let enc = s.encode_envelope("dir/file.txt").unwrap();
    assert_eq!(
        BranchSelector::decode_envelope(&enc).unwrap().unwrap(),
        (s, "dir/file.txt")
    );
    assert!(
        BranchSelector::decode_envelope("plain/key.txt")
            .unwrap()
            .is_none()
    );
    assert!(sel("../escape", None).encode_envelope("a").is_err());
    for bad in ["\x1ebr\x1e../bad\x1e\x1ea", "\x1ebr\x1efeat\x1enonnum\x1ea"] {
        assert!(BranchSelector::decode_envelope(bad).is_err());
    }

    // 2. Branch isolation, delete masking, and reopen durability.
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("obj-branch.img");
    let (fa, fb) = (sel("feat/a", None), sel("feat/b", None));
    {
        let (_, _, fo, branched) = open_fo(&img, true);
        put_br(&branched, "shared.txt", b"main-v1", b"meta-main", None);
        put_br(
            &branched,
            "to-delete.txt",
            b"keep-on-main",
            b"",
            Some(&BranchSelector::default()),
        );
        put_br(&branched, "shared.txt", b"feat-a-v1", b"meta-a", Some(&fa));
        // Branch writes report the outcome their overlay owner committed.
        let put_on_a = |key: &str, body: &[u8]| {
            branched
                .put_object_branch(
                    DATASET,
                    key,
                    &mut Cursor::new(body),
                    ObjectCondition::Any,
                    b"",
                    Some(&fa),
                )
                .unwrap()
                .info()
                .mutation
        };
        assert_eq!(
            put_on_a("only-a.txt", b"draft-a"),
            Some(ObjectMutation::Created)
        );
        assert_eq!(
            put_on_a("only-a.txt", b"secret-a"),
            Some(ObjectMutation::Replaced)
        );
        branched
            .delete_object_branch(DATASET, "to-delete.txt", ObjectCondition::Any, Some(&fa))
            .unwrap();

        assert_eq!(read_all(fo.as_ref(), "shared.txt").unwrap(), b"main-v1");
        assert!(matches!(
            fo.head_object(DATASET, "only-a.txt"),
            Err(Error::NotFound)
        ));
        assert_eq!(read_br(&branched, "shared.txt", Some(&fb)).1, b"main-v1");
        assert!(matches!(
            branched.head_object_branch(DATASET, "only-a.txt", Some(&fb)),
            Err(Error::NotFound)
        ));
        let (ia, ba) = read_br(&branched, "shared.txt", Some(&fa));
        assert_eq!(
            (ia.application_metadata.as_slice(), ba.as_slice()),
            (b"meta-a".as_slice(), b"feat-a-v1".as_slice())
        );
        assert!(matches!(
            branched.head_object_branch(DATASET, "to-delete.txt", Some(&fa)),
            Err(Error::NotFound)
        ));
        let list = |s| {
            branched
                .list_objects_branch(DATASET, "", None, 16, s)
                .unwrap()
                .objects
                .into_iter()
                .map(|o| o.key)
                .collect::<Vec<_>>()
        };
        assert_eq!(list(None), vec!["shared.txt", "to-delete.txt"]);
        assert_eq!(list(Some(&fa)), vec!["only-a.txt", "shared.txt"]);
    }
    let (bs, blob, fo, branched) = open_fo(&img, false);
    assert_eq!(read_all(fo.as_ref(), "shared.txt").unwrap(), b"main-v1");
    assert_eq!(read_br(&branched, "shared.txt", Some(&fa)).1, b"feat-a-v1");
    assert!(matches!(
        branched.head_object_branch(DATASET, "to-delete.txt", Some(&fa)),
        Err(Error::NotFound)
    ));

    // Large (> 48 KiB) and small payloads both route through immutable receipts and support rename.
    let large = vec![0x5Au8; 64 * 1024];
    put_br(&branched, "large.bin", &large, b"meta-lg", Some(&fa));
    assert_eq!(read_br(&branched, "large.bin", Some(&fa)).1, large);
    branched
        .rename_object_branch(DATASET, "large.bin", "large-renamed.bin", Some(&fa))
        .unwrap();
    assert!(matches!(
        branched.head_object_branch(DATASET, "large.bin", Some(&fa)),
        Err(Error::NotFound)
    ));
    assert_eq!(read_br(&branched, "large-renamed.bin", Some(&fa)).1, large);
    branched
        .delete_object_branch(
            DATASET,
            "large-renamed.bin",
            ObjectCondition::Any,
            Some(&fa),
        )
        .unwrap();

    // 3. as_of time-travel and read-only guard.
    put_any(fo.as_ref(), "doc.txt", b"v1-main", b"");
    let g1 = bs.store.generation().unwrap();
    bs.ts.lock().unwrap().insert(1_000, g1);
    let rcpt = blob
        .prepare(DATASET, OperationId(999), &mut Cursor::new(b"v1-main"))
        .unwrap();
    let v1 = [
        contracts::branch::BRANCH_RECEIPT_MAGIC,
        &rcpt.dataset_id.0.to_be_bytes(),
        &rcpt.operation_id.0.to_be_bytes(),
        &rcpt.content_hash.0,
        &rcpt.logical_bytes.to_be_bytes(),
        &[0u8],
        &0u64.to_be_bytes(),
        &0u32.to_be_bytes(),
    ]
    .concat();
    let okey = [
        b"\x82obj/".as_slice(),
        &DATASET.0.to_be_bytes(),
        b"/doc.txt",
    ]
    .concat();
    put_any(fo.as_ref(), "doc.txt", b"v2-main", b"");
    bs.hist.lock().unwrap().insert((okey, g1 + 1), Some(v1));

    let hist_sel = sel("exp/tt", Some(1_000));
    assert_eq!(read_br(&branched, "doc.txt", Some(&hist_sel)).1, b"v1-main");
    assert!(matches!(
        branched.put_object_branch(
            DATASET,
            "doc.txt",
            &mut Cursor::new(b"m"),
            ObjectCondition::Any,
            b"",
            Some(&hist_sel),
        ),
        Err(Error::InvalidArgument(_))
    ));
    let live_sel = sel("exp/tt", None);
    put_br(&branched, "doc.txt", b"v3-branch", b"", Some(&live_sel));
    assert_eq!(
        (
            read_br(&branched, "doc.txt", Some(&live_sel)).1,
            read_all(fo.as_ref(), "doc.txt").unwrap()
        ),
        (b"v3-branch".to_vec(), b"v2-main".to_vec())
    );

    // 4. Mixed overlay (new/overwrite/tombstone) paginated parity, bounded streaming, & trailing tombstones.
    let feat = sel("feat/list", None);
    let mut want = BTreeMap::new();
    for i in 0..48usize {
        let k = format!("mix/k-{i:03}");
        if i % 3 != 0 {
            let b = format!("main-{i:03}");
            put_br(&branched, &k, b.as_bytes(), b"base", None);
            want.insert(k.clone(), (b"base".to_vec(), b.len() as u64));
        }
        if i % 3 == 0 {
            let b = format!("new-{i:03}");
            put_br(&branched, &k, b.as_bytes(), b"new", Some(&feat));
            want.insert(k, (b"new".to_vec(), b.len() as u64));
        } else if i % 6 == 1 {
            let b = format!("ovr-payload-{i:03}");
            put_br(&branched, &k, b.as_bytes(), b"ovr", Some(&feat));
            want.insert(k, (b"ovr".to_vec(), b.len() as u64));
        } else if i % 6 == 4 {
            branched
                .delete_object_branch(DATASET, &k, ObjectCondition::Any, Some(&feat))
                .unwrap();
            want.remove(&k);
        }
    }
    bs.scans.store(0, Ordering::Relaxed);
    bs.rows.store(0, Ordering::Relaxed);
    let p1 = branched
        .list_objects_branch(DATASET, "mix/", None, 5, Some(&feat))
        .unwrap();
    assert_eq!(
        (
            p1.objects.len(),
            p1.next_cursor.is_some(),
            bs.scans.load(Ordering::Relaxed)
        ),
        (5, true, 1)
    );
    assert!(bs.rows.load(Ordering::Relaxed) <= 16);
    assert_paginated(&branched, "mix/", 7, &feat, &want);
    bs.cap.store(4, Ordering::Relaxed);
    assert_paginated(&branched, "mix/", 7, &feat, &want);
    bs.cap.store(0, Ordering::Relaxed);

    let mut edge = BTreeMap::new();
    for i in 0..5usize {
        let k = format!("edge/k-{i:02}");
        put_br(&branched, &k, b"v", b"e", Some(&feat));
        edge.insert(k, (b"e".to_vec(), 1));
    }
    for i in 5..9usize {
        let k = format!("edge/k-{i:02}");
        put_br(&branched, &k, b"b", b"b", None);
        branched
            .delete_object_branch(DATASET, &k, ObjectCondition::Any, Some(&feat))
            .unwrap();
    }
    let ex = branched
        .list_objects_branch(DATASET, "edge/", None, 5, Some(&feat))
        .unwrap();
    assert_eq!((ex.objects.len(), ex.next_cursor.is_none()), (5, true));
    assert_paginated(&branched, "edge/", 5, &feat, &edge);
}

#[test]
fn branch_range_reads_stay_bound_to_supplied_object_version() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("branch_range_version.img");
    let (bs, blob, fo, branched) = open_fo(&img, true);
    let parent_sel = sel("feat/parent", None);
    let child_sel = sel("feat/child", None);
    bs.parents.lock().unwrap().insert(
        child_sel.branch_id().unwrap().unwrap(),
        parent_sel.branch_id().unwrap().unwrap(),
    );

    // 1. Equal-sized replacement on the same branch between metadata lookup and range read.
    let v1_bytes = b"version-AAAA-1111";
    let v2_bytes = b"version-BBBB-2222";
    assert_eq!(v1_bytes.len(), v2_bytes.len());
    put_br(&branched, "same.txt", v1_bytes, b"v1", Some(&parent_sel));
    let v1_info = branched
        .head_object_branch(DATASET, "same.txt", Some(&parent_sel))
        .unwrap();
    let opened_v1 = branched
        .open_read_branch(DATASET, "same.txt", Some(&parent_sel))
        .unwrap()
        .unwrap();
    put_br(&branched, "same.txt", v2_bytes, b"v2", Some(&parent_sel));

    let mut full_v1 = Vec::new();
    branched
        .get_range_branch(&v1_info, 0, v1_info.size, &mut full_v1, Some(&parent_sel))
        .unwrap();
    assert_eq!(full_v1, v1_bytes);

    let mut slice_v1 = Vec::new();
    branched
        .get_range_branch(&v1_info, 8, 4, &mut slice_v1, Some(&parent_sel))
        .unwrap();
    assert_eq!(slice_v1, b"AAAA");

    let mut opened_out = Vec::new();
    opened_v1
        .body
        .copy(0, opened_v1.object.size, &mut opened_out)
        .unwrap();
    assert_eq!(opened_out, v1_bytes);

    // Current version reads return v2 bytes.
    let (v2_info, v2_read) = read_br(&branched, "same.txt", Some(&parent_sel));
    assert_ne!(v1_info.version, v2_info.version);
    assert_eq!(v2_read, v2_bytes);

    // 2. Delete between head and range read (still readable from immutable receipt until reclaimed).
    branched
        .delete_object_branch(DATASET, "same.txt", ObjectCondition::Any, Some(&parent_sel))
        .unwrap();
    let mut after_delete = Vec::new();
    branched
        .get_range_branch(
            &v2_info,
            0,
            v2_info.size,
            &mut after_delete,
            Some(&parent_sel),
        )
        .unwrap();
    assert_eq!(after_delete, v2_bytes);
    let ObjectReference::Blob(v2_receipt) = &v2_info.reference else {
        panic!("expected blob receipt reference");
    };
    blob.apply_decision(&OperationDecision::Aborted(UploadRequest {
        dataset_id: v2_receipt.dataset_id,
        operation_id: v2_receipt.operation_id,
        key: "same.txt".into(),
        expected_generation: 0,
    }))
    .unwrap();
    let mut after_reclaim = Vec::new();
    assert!(matches!(
        branched.get_range_branch(
            &v2_info,
            0,
            v2_info.size,
            &mut after_reclaim,
            Some(&parent_sel),
        ),
        Err(Error::NotFound)
    ));
    assert!(after_reclaim.is_empty());

    // 3. Inherited parent-branch overlay object replaced with equal-sized object on child branch.
    let parent_bytes = b"parent-XXXX-0000";
    let child_bytes = b"child--YYYY-9999";
    assert_eq!(parent_bytes.len(), child_bytes.len());
    put_br(
        &branched,
        "inherited-branch.txt",
        parent_bytes,
        b"p",
        Some(&parent_sel),
    );
    let inherited_info = branched
        .head_object_branch(DATASET, "inherited-branch.txt", Some(&child_sel))
        .unwrap();
    put_br(
        &branched,
        "inherited-branch.txt",
        child_bytes,
        b"c",
        Some(&child_sel),
    );
    let mut inherited_out = Vec::new();
    branched
        .get_range_branch(
            &inherited_info,
            0,
            inherited_info.size,
            &mut inherited_out,
            Some(&child_sel),
        )
        .unwrap();
    assert_eq!(inherited_out, parent_bytes);
    assert_eq!(
        read_br(&branched, "inherited-branch.txt", Some(&child_sel)).1,
        child_bytes
    );

    // 4. Inherited main filesystem object replaced (and later deleted/replaced on main) on child branch.
    let main_bytes = b"main---MMMM-1111";
    let main_child_bytes = b"branch-CCCC-2222";
    assert_eq!(main_bytes.len(), main_child_bytes.len());
    put_br(&branched, "from-main.txt", main_bytes, b"m", None);
    let main_info = branched
        .head_object_branch(DATASET, "from-main.txt", Some(&child_sel))
        .unwrap();
    put_br(
        &branched,
        "from-main.txt",
        main_child_bytes,
        b"c",
        Some(&child_sel),
    );
    let mut main_out = Vec::new();
    branched
        .get_range_branch(
            &main_info,
            0,
            main_info.size,
            &mut main_out,
            Some(&child_sel),
        )
        .unwrap();
    assert_eq!(main_out, main_bytes);
    // Replace on main too -> old FileReference becomes stale/not-found, never leaks branch or new main bytes.
    put_any(fo.as_ref(), "from-main.txt", b"main---NNNN-3333", b"m2");
    let mut stale_main_out = Vec::new();
    assert!(matches!(
        branched.get_range_branch(
            &main_info,
            0,
            main_info.size,
            &mut stale_main_out,
            Some(&child_sel),
        ),
        Err(Error::NotFound | Error::Conflict(_))
    ));
    assert!(stale_main_out.is_empty());

    // 5. Zero-length, boundary, overflow, and tampered ObjectInfo validation write zero bytes on error.
    let mut empty = Vec::new();
    branched
        .get_range_branch(&v1_info, 0, 0, &mut empty, Some(&parent_sel))
        .unwrap();
    assert!(empty.is_empty());
    branched
        .get_range_branch(&v1_info, v1_info.size, 0, &mut empty, Some(&parent_sel))
        .unwrap();
    assert!(empty.is_empty());
    assert!(matches!(
        branched.get_range_branch(&v1_info, v1_info.size + 1, 0, &mut empty, Some(&parent_sel)),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        branched.get_range_branch(&v1_info, u64::MAX, 1, &mut empty, Some(&parent_sel)),
        Err(Error::InvalidArgument(_))
    ));
    assert!(empty.is_empty());

    let mut bad_version = v1_info.clone();
    bad_version.version.0[0] ^= 0xFF;
    assert!(matches!(
        branched.get_range_branch(&bad_version, 0, 4, &mut empty, Some(&parent_sel)),
        Err(Error::InvalidArgument(_))
    ));
    assert!(empty.is_empty());

    let mut bad_size = v1_info.clone();
    bad_size.size += 1;
    assert!(matches!(
        branched.get_range_branch(&bad_size, 0, 4, &mut empty, Some(&parent_sel)),
        Err(Error::Corruption(_))
    ));
    assert!(empty.is_empty());

    let mut bad_hash = v1_info.clone();
    bad_hash.content_hash = Some(ChunkId::from_bytes(b"wrong"));
    assert!(matches!(
        branched.get_range_branch(&bad_hash, 0, 4, &mut empty, Some(&parent_sel)),
        Err(Error::Corruption(_))
    ));
    assert!(empty.is_empty());
}
