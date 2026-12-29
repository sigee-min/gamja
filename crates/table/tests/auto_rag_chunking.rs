use contracts::{auto_rag::*, embedding::EmbeddingProviderSpec, table::*};
use std::sync::{Arc, atomic::*};
use table::auto_rag::{ContentFormat as F, *};
use volume::{Store, device::Group};

#[test]
fn frozen_base_chunks_and_keys() {
    let (mut h, mut counts) = (blake3::Hasher::new(), Vec::new());
    let mut chk = |text: &str, fmt: F, b, o| {
        let chunks = chunk_text(text, fmt, b, o);
        counts.push(chunks.len());
        for (i, c) in chunks.iter().enumerate() {
            assert_eq!((c.index, &text[c.byte_start..c.byte_end]), (i, &*c.text));
            if let Some(p) = i.checked_sub(1).map(|j| &chunks[j]) {
                assert_ne!((p.byte_start, p.byte_end), (c.byte_start, c.byte_end));
            }
            let (sk, len) = (chunk_sort_key(c.index), c.text.len() as u64);
            let hdr = [c.index as u64, c.byte_start as u64, c.byte_end as u64];
            h.update(&hdr.map(u64::to_le_bytes).concat())
                .update(sk.as_bytes())
                .update(&len.to_le_bytes())
                .update(c.text.as_bytes());
        }
    };
    let (m, j, c, p) = (F::Markdown, F::Json, F::Code, F::PlainText);
    let md = "# Title\n\n- a\n  - b\n    ```rs\n    # no\n\n    let x=1;\n    ```\n- c\n\n# End\n";
    let mc = "# H1\r\n\r\n- a\r\n  ```t\r\n  l1\r\n\r\n  l2\r\n  ```\r\n# H2\r\n";
    let js = r#"[{"a":[1,2,{"b":"x, y \"z\" ] }"}]},"s",42,{},[]]"#;
    let cd = "pub fn a(){\n let x=1;\n}\n\nimpl T{\n fn b(){}\n}\n";
    chk(md, m, 8, 7);
    chk(mc, m, 6, 0);
    chk(js, j, 6, 5);
    chk("  \nalpha\nbeta\n", j, 3, 2);
    chk(cd, c, 6, 2);
    chk("  \r\nl1\r\nl2 l3\r\n\r\n", p, 2, 0);
    chk("p1 a\np1 b\n\np2 c\n", p, 4, 0);
    chk("안녕 세계! 🚀 日本語 😀 alpha_beta_gamma", p, 4, 3);
    chk("a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6 안녕🚀한글", p, 3, 2);
    chk("hello world", p, 0, 0);
    assert_eq!(counts, [18, 4, 29, 1, 6, 2, 2, 11, 11, 0]);
    let exp = "ad40e09a906ee680ce0b74d1c7775ec186f85b022625114dae8ccbb45ecce7a3";
    assert_eq!(h.finalize().to_hex().as_str(), exp);
}

#[test]
fn streaming_alloc_count_independent_of_segments() {
    use F::*;
    let a = |u: &str, n, f| {
        let m =
            |t: &str| allocation_counter::measure(|| drop(chunk_text(t, f, 2048, 0))).count_total;
        assert_eq!(m(&u.repeat(20)), m(&u.repeat(n)), "{f:?}");
    };
    a("a\n", 1200, PlainText);
    a("- a\n", 600, Markdown);
    a("fn f(){}\n", 300, Code);
}

#[test]
fn deterministic_index_and_retrieval() {
    let dir = tempfile::tempdir().unwrap();
    let open = |grp| {
        let lim = volume::Limits {
            max_write_operations: 8192,
            ..Default::default()
        };
        let store = Arc::new(Store::new(grp, lim).unwrap());
        let bc = store.block_container();
        let slab = replication::slab::SlabFabric::open_embedded_container(bc, Some(store.clone()));
        table::engine::TableEngine::new(store, Arc::new(slab.unwrap()))
    };
    let eng = open(Group::create_image(dir.path().join("t.img"), 96 << 20).unwrap());
    let mut pol: AutoRagPolicy = serde_json::from_str(r#"{"policy_id":"p1","source_bucket":"docs","target_table":"rag.docs","vector_index_name":"vec","chunk_tokens":16,"chunk_overlap":4,"sparse_bm25":false,"provider_dims":8,"provider_id":"det","max_object_bytes":1048576,"enabled":true,"created_at_ms":0,"updated_at_ms":0}"#).unwrap();
    pol.binding = Some(PolicyBinding::new(PolicyOwner::Operator).unwrap());
    let version = Some(contracts::Ulid::try_new().unwrap().to_string());
    ensure_rag_table(&eng, TableId(7), &pol, "root", version.clone()).unwrap();
    let emb =
        DeterministicV1::from_spec(EmbeddingProviderSpec::deterministic("det", 8, 42)).unwrap();
    let body = "# Guide\n\n- alpha\n  - nested beta\n    ```rs\n    # lit\n    let v=1;\n    ```\n\n# Next\n\nEnd.\n";
    let exp = chunk_text(body, F::Markdown, 16, 4);
    let out = AutoRagIndexer::new(&eng, Some(&emb), Default::default())
        .index_object(IndexObjectRequest {
            policy: &pol,
            bucket: "docs",
            object_key: "g.md",
            etag: Some("e1"),
            content_type: Some("text/markdown"),
            payload: body.as_bytes(),
            exact_source_chunks: None,
            prev_record: None,
            now_ms: 1,
        })
        .unwrap();
    assert_eq!(out.indexed_chunks, exp.len() as u64);
    let compact = |engine: &table::engine::TableEngine, valid, absent| {
        let table_id = TableId(7);
        let id = table::keys::deterministic_index_id("vec");
        let prefix = table::keys::vec_delta_index_prefix(table_id, id).unwrap();
        let key = table::engine::codec::VecIndexManifest::meta_key(table_id, id).unwrap();
        let store = engine.store();
        let pending = || {
            store
                .scan_prefix(&prefix, None, volume::tree::MAX_SCAN)
                .unwrap()
                .into_entries()
                .collect::<Vec<_>>()
        };
        let manifest = || store.get(&key).unwrap().map(|v| v.to_vec());
        let run = |partition_id| {
            engine.compact_vectors(&CompactVectorsReq {
                table_id,
                index_name: "vec".into(),
                partition_id,
            })
        };
        let writes = || (store.generation().unwrap(), store.overlay_pending_ops());
        let before = (writes(), manifest(), pending());
        assert!(!before.2.is_empty());
        let rejected = run(Some(PartitionId(absent)));
        assert!(
            matches!(rejected, Err(model::Error::NotFound)),
            "{rejected:?}"
        );
        assert_eq!((writes(), manifest(), pending()), before);
        let count = run(Some(PartitionId(valid))).unwrap().compacted_vectors;
        assert!(count > 0 && pending().is_empty() && manifest().is_some());
        assert_ne!(writes(), before.0);
        assert_eq!(run(None).unwrap().compacted_vectors, count);
    };
    compact(&eng, 1, 2);
    let sealed = eng.seal_cold_vector_lists(TableId(7), "vec", None).unwrap();
    assert!(sealed.sealed_lists > 0);
    let get_t = |t, k: &str, i| {
        let j = format!(
            r#"{{"table_id":{t},"key":{{"pk":{{"String":"{k}"}},"sk":{{"String":"{}"}}}},"consistent_read":true,"projection_expr":null,"expr_attr_names":{{}}}}"#,
            chunk_sort_key(i)
        );
        eng.get_item_branch(&serde_json::from_str::<GetItemReq>(&j).unwrap(), None)
            .unwrap()
            .item
    };
    let get = |k: &str, i| get_t(7, k, i);
    let pk = object_partition_key("docs", "g.md");
    for c in &exp {
        let body = get(&pk, c.index).unwrap().remove("body");
        assert_eq!(body, Some(AttributeValue::S(c.text.clone())));
    }
    struct CE<'a>(
        &'a DeterministicV1,
        AtomicUsize,
        parking_lot::Mutex<Vec<String>>,
        AtomicU8,
        parking_lot::Mutex<Vec<usize>>,
        AtomicUsize,
    );
    impl Embedder for CE<'_> {
        fn spec(&self) -> &EmbeddingProviderSpec {
            self.0.spec()
        }
        fn embed(&self, t: &[&str]) -> model::Result<Vec<Vec<f32>>> {
            self.1.fetch_add(t.len(), Ordering::SeqCst);
            self.2.lock().extend(t.iter().map(|s| (*s).into()));
            let (mut lens, fa) = (self.4.lock(), self.5.load(Ordering::SeqCst));
            lens.push(t.len());
            let mode = if fa == 0 || lens.len() == fa {
                self.3.load(Ordering::SeqCst)
            } else {
                0
            };
            drop(lens);
            match mode {
                1 => Err(model::Error::backend_message("down")),
                2 => Ok(vec![]),
                3 => Ok(vec![vec![0.0; 7]; t.len()]),
                4 => Ok(vec![vec![f32::NAN; 8]; t.len()]),
                _ => self.0.embed(t),
            }
        }
    }
    let ce = CE(
        &emb,
        0.into(),
        Default::default(),
        0.into(),
        Default::default(),
        0.into(),
    );
    let cdc = model::cdc::FastCdcParams::new(64, 64, 64);
    let ix = AutoRagIndexer::new(&eng, Some(&ce), cdc).with_embed_batch_size(2);
    let no_e = AutoRagIndexer::new(&eng, None, cdc);
    (pol.chunk_tokens, pol.chunk_overlap) = (32, 0);
    let run = |i: &AutoRagIndexer<'_>,
               p,
               k: &str,
               ex,
               ch: &[Vec<u8>],
               pr: Option<&DocChunkIndexRecord>| {
        let j: Vec<u8> = ch.iter().flat_map(|x| x.iter().copied()).collect();
        let req = IndexObjectRequest {
            policy: p,
            bucket: "docs",
            object_key: k,
            etag: Some("e"),
            content_type: Some("text/plain"),
            payload: if ex { b"" } else { &j },
            exact_source_chunks: ex.then_some(ch),
            prev_record: pr,
            now_ms: 2,
        };
        i.index_object(req)
    };
    let u = [b"alpha ", b"beta  ", b"gamma "].map(|p| [p, &[b'x'; 57][..], b"\n"].concat());
    let seq: &[&[usize]] = &[&[0, 1], &[1, 0], &[0, 0, 1], &[0, 1, 0], &[0, 2, 1], &[0]];
    let vc = |ids: &[usize]| ids.iter().map(|&i| u[i].clone()).collect::<Vec<_>>();
    for (k, ex) in [("e.txt", true), ("f.txt", false)] {
        let pk = object_partition_key("docs", k);
        let mut pr = run(&ix, &pol, k, ex, &vc(seq[0]), None).unwrap().record;
        if ex {
            compact(
                &eng.clone().with_partition_id(PartitionId(7)).unwrap(),
                7,
                1,
            );
        }
        for (i, ids) in seq.iter().enumerate() {
            ce.1.store(0, Ordering::SeqCst);
            let o = run(&ix, &pol, k, ex, &vc(ids), Some(&pr)).unwrap();
            let (got, oh, ph) = (
                (o.indexed_chunks, ce.1.load(Ordering::SeqCst)),
                &o.record.source_chunk_hashes,
                &pr.source_chunk_hashes,
            );
            match (i, ex) {
                (0, _) => assert_eq!((got, oh), ((0, 0), ph)),
                (1 | 3, _) => assert_ne!(oh, ph),
                (4, true) => assert_eq!(got, (2, 1)),
                (5, true) => assert_eq!(got, (0, 0)),
                _ => {}
            }
            if i == 0 {
                assert_eq!(o.record.chunk_item_keys, pr.chunk_item_keys);
            }
            pr = o.record;
        }
        assert!(get(&pk, 1).is_none() && get(&pk, 0).is_some());
        assert!(run(&no_e, &pol, k, ex, &vc(&[2]), Some(&pr)).is_err());
        let dj = format!(
            r#"{{"table_id":7,"key":{{"pk":{{"String":"{pk}"}},"sk":{{"String":"{}"}}}},"condition":null,"return_values":"None"}}"#,
            chunk_sort_key(0)
        );
        eng.delete_item_branch(&serde_json::from_str(&dj).unwrap(), None)
            .unwrap();
        let rep = run(&ix, &pol, k, ex, &vc(seq[5]), Some(&pr)).unwrap();
        assert_eq!((rep.indexed_chunks, get(&pk, 0).is_some()), (1, true));
    }
    let sc = [b"aaa".to_vec(), b"aaa".to_vec(), b"bbb".to_vec()];
    let d = diff_source_chunks(&[blake3_hex(b"aaa")], &from_exact_source_chunks(&sc));
    assert!(!d.exact_match && d.unchanged_count == 1 && d.changed_count == 2);
    let mk = |n| {
        (0..n)
            .map(|i| [format!("\0{i:05}").as_bytes(), &[b'x'; 58]].concat())
            .collect::<Vec<_>>()
    };
    let (c1, c128) = (mk(1), mk(128));
    let p1 = run(&ix, &pol, "b1", true, &c1, None).unwrap().record;
    let p128 = run(&ix, &pol, "b128", true, &c128, None).unwrap().record;
    let a1 = allocation_counter::measure(|| drop(run(&ix, &pol, "b1", true, &c1, Some(&p1))))
        .count_total;
    let mut o128 = None;
    let a128 = allocation_counter::measure(|| {
        o128 = Some(run(&ix, &pol, "b128", true, &c128, Some(&p128)).unwrap())
    })
    .count_total;
    assert_eq!(o128.unwrap().record.source_chunk_hashes.capacity(), 128);
    assert!(a128 - a1 < 620, "edit-plan alloc: {a1} -> {a128}");
    let q = || std::mem::take(&mut *ce.2.lock());
    let drop_e = |k: &str, i| {
        let mut it = get(k, i).unwrap();
        it.remove("emb");
        let j = serde_json::json!({"table_id":7,"item":it,"condition":null,"return_values":"None"});
        eng.put_item_branch(&serde_json::from_value(j).unwrap(), None)
            .unwrap();
    };
    let tx = |i: usize| std::str::from_utf8(&u[i][..63]).unwrap().to_owned();
    let (pk, mut dup) = (object_partition_key("docs", "d.txt"), vc(&[0, 1, 0, 2, 1]));
    dup[2].push(b'\n');
    let _ = (q(), ce.1.swap(0, Ordering::SeqCst));
    let pr = run(&ix, &pol, "d.txt", true, &dup, None).unwrap();
    let (r0, r2) = (get(&pk, 0).unwrap(), get(&pk, 2).unwrap());
    assert_eq!((pr.indexed_chunks, ce.1.swap(0, Ordering::SeqCst)), (5, 3));
    assert_eq!(q(), vec![tx(0), tx(1), tx(2)]);
    assert!(r0["body"] == r2["body"] && r0["chunk_hash"] == r2["chunk_hash"]);
    assert!(r0["emb"] == r2["emb"] && r0["source_chunk_hash"] != r2["source_chunk_hash"]);
    for (d2, eq, ix_c, sk_c) in [(false, vec![], 1, 5), (true, vec![tx(0)], 2, 3)] {
        drop_e(&pk, 0);
        if d2 {
            drop_e(&pk, 2);
        }
        let o = run(&ix, &pol, "d.txt", true, &dup, Some(&pr.record)).unwrap();
        assert_eq!((o.indexed_chunks, o.skipped_unchanged_chunks), (ix_c, sk_c));
        assert_eq!(q(), eq);
        assert_eq!(get(&pk, 0).unwrap()["emb"], get(&pk, 2).unwrap()["emb"]);
    }
    let mut stale = pr.record.clone();
    stale.policy_id = "other".into();
    let os = run(&ix, &pol, "d.txt", true, &dup, Some(&stale)).unwrap();
    assert_eq!((os.indexed_chunks, os.skipped_unchanged_chunks), (0, 0));
    assert_eq!(q().len(), 3);
    for (m, s) in [(1, "down"), (2, "mismatch"), (3, "dim"), (4, "dim")] {
        ce.3.store(m, Ordering::SeqCst);
        let e = run(&ix, &pol, "e", true, &vc(&[0]), None).unwrap_err();
        assert!(e.to_string().contains(s));
    }
    ce.3.store(0, Ordering::SeqCst);
    let bl = || std::mem::take(&mut *ce.4.lock());
    let t65: Vec<_> = (0..65)
        .map(|i| format!("c{i:05}{}", "x".repeat(58)))
        .collect();
    let c65: Vec<_> = t65.iter().map(|s| s.as_bytes().to_vec()).collect();
    let ix_b = |n| AutoRagIndexer::new(&eng, Some(&ce), cdc).with_embed_batch_size(n);
    let _ = (q(), bl());
    let p65 = run(&ix_b(64), &pol, "c65", true, &c65, None).unwrap();
    assert!(p65.indexed_chunks == 65 && bl() == [64, 1] && q() == t65);
    let z65 = run(&no_e, &pol, "c65", true, &c65, Some(&p65.record)).unwrap();
    assert!((z65.indexed_chunks, z65.skipped_unchanged_chunks) == (0, 65) && bl().is_empty());
    for i in [0, 2, 64] {
        drop_e(&object_partition_key("docs", "c65"), i);
    }
    let m65 = run(&ix_b(2), &pol, "c65", true, &c65, Some(&p65.record)).unwrap();
    assert!((m65.indexed_chunks, m65.skipped_unchanged_chunks) == (3, 62));
    assert!(bl() == [2, 1] && q() == [t65[0].as_str(), &t65[2], &t65[64]]);
    let _ = run(&ix_b(usize::MAX), &pol, "c65m", true, &c65, None).unwrap();
    assert!(bl() == [65] && q() == t65);
    ce.5.store(2, Ordering::SeqCst);
    for (m, s) in [(1, "down"), (2, "mismatch"), (3, "dim"), (4, "dim")] {
        ce.3.store(m, Ordering::SeqCst);
        let e = run(&ix_b(64), &pol, "lb", true, &c65, None).unwrap_err();
        let none = get(&object_partition_key("docs", "lb"), 0).is_none();
        assert!(e.to_string().contains(s) && bl() == [64, 1] && none);
    }
    ce.3.store(0, Ordering::SeqCst);
    ce.5.store(0, Ordering::SeqCst);
    let mut sp: AutoRagPolicy = serde_json::from_str(r#"{"policy_id":"sp","source_bucket":"docs","target_table":"rag.sp","vector_index_name":"vec","chunk_tokens":32,"chunk_overlap":0,"sparse_bm25":true,"provider_dims":null,"provider_id":null,"max_object_bytes":1048576,"enabled":true,"created_at_ms":0,"updated_at_ms":0}"#).unwrap();
    sp.binding = pol.binding.clone();
    ensure_rag_table(&eng, TableId(8), &sp, "root", None).unwrap();
    let spk = object_partition_key("docs", "s");
    let mv = vc(&[1, 0, 0]);
    let s1 = run(&no_e, &sp, "s", true, &dup, None).unwrap();
    let s2 = run(&no_e, &sp, "s", true, &dup, Some(&s1.record)).unwrap();
    let s3 = run(&no_e, &sp, "s", true, &mv, Some(&s1.record)).unwrap();
    let s4 = run(&no_e, &sp, "s", true, &mv, Some(&stale)).unwrap();
    assert_eq!((s1.indexed_chunks, s2.indexed_chunks), (5, 0));
    assert_eq!((s3.indexed_chunks, s3.skipped_unchanged_chunks), (3, 3));
    assert_eq!(s2.skipped_unchanged_chunks + s4.skipped_unchanged_chunks, 5);
    assert!(s4.skipped_unchanged_chunks == 0 && get_t(8, &spk, 3).is_none());
    assert!(!get_t(8, &spk, 0).unwrap().contains_key("emb"));
    let s65: Vec<_> = (0..65)
        .map(|i| [format!("s{i:04}").as_bytes(), &[b'y'; 58], b"\n"].concat())
        .collect();
    let r65 = run(&no_e, &sp, "s65", true, &s65, None).unwrap();
    let e65 = run(&no_e, &sp, "s65", true, &s65, Some(&r65.record)).unwrap();
    assert_eq!((e65.indexed_chunks, e65.skipped_unchanged_chunks), (0, 65));
    let mut t65 = get_t(8, &object_partition_key("docs", "s65"), 64).unwrap();
    t65.insert("body".into(), AttributeValue::S("drift".into()));
    let pj = serde_json::json!({"table_id":8,"item":t65,"condition":null,"return_values":"None"});
    eng.put_item_branch(&serde_json::from_value(pj).unwrap(), None)
        .unwrap();
    let m65 = run(&no_e, &sp, "s65", true, &s65, Some(&r65.record)).unwrap();
    assert_eq!((m65.indexed_chunks, m65.skipped_unchanged_chunks), (1, 64));
    let mut ap = sp.clone();
    (ap.policy_id, ap.target_table) = ("ap".into(), "rag.ap".into());
    let mut aschema = default_rag_table_schema(TableId(9), &ap, "root", None, 0).unwrap();
    aschema.sparse_indexes[0].attribute = "chunk_hash".into();
    eng.create_table(&aschema).unwrap();
    let a1 = run(&no_e, &ap, "a", true, &mv, None).unwrap();
    let a2 = run(&no_e, &ap, "a", true, &mv, Some(&a1.record)).unwrap();
    let apk = object_partition_key("docs", "a");
    let ar0 = get_t(9, &apk, 0).unwrap();
    let mut ae = ar0.clone();
    ae.insert("extra".into(), AttributeValue::Bool(true));
    let pj = serde_json::json!({"table_id":9,"item":ae,"condition":null,"return_values":"None"});
    eng.put_item_branch(&serde_json::from_value(pj).unwrap(), None)
        .unwrap();
    let a3 = run(&no_e, &ap, "a", true, &mv, Some(&a2.record)).unwrap();
    assert!(
        (
            a1.indexed_chunks,
            a2.indexed_chunks,
            a2.skipped_unchanged_chunks,
            a3.indexed_chunks,
            a3.skipped_unchanged_chunks,
        ) == (3, 0, 0, 1, 0)
            && get_t(9, &apk, 0).unwrap() == ar0
    );
    let mut dp = pol.clone();
    (dp.policy_id, dp.target_table, dp.sparse_bm25) = ("dp".into(), "rag.dp".into(), false);
    let mut dschema =
        default_rag_table_schema(TableId(10), &dp, "root", version.clone(), 0).unwrap();
    dschema.vector_indexes[0].vector_attr = "body".into();
    eng.create_table(&dschema).unwrap();
    let d1 = run(&ix, &dp, "d", true, &mv, None).unwrap();
    let d2 = run(&ix, &dp, "d", true, &mv, Some(&d1.record)).unwrap();
    assert!(
        (
            d1.indexed_chunks,
            d2.indexed_chunks,
            d2.skipped_unchanged_chunks
        ) == (3, 0, 3)
    );
    let _ = (q(), ce.1.swap(0, Ordering::SeqCst));
    for n in [1usize, 100, 1000] {
        let rep = vec![u[0].clone(); n];
        let dst: Vec<_> = (0..n)
            .map(|i| [format!("{i:05} ").as_bytes(), &[b'x'; 57], b"\n"].concat())
            .collect();
        let meas = |k: &str, ex, c: &[Vec<u8>], pr, want| {
            let mut r = None;
            let m = allocation_counter::measure(|| r = Some(run(&ix, &pol, k, ex, c, pr)));
            assert_eq!(ce.1.swap(0, Ordering::SeqCst), want);
            let _ = q();
            (r.unwrap().unwrap(), m.bytes_total)
        };
        let (rk, qk) = (format!("r{n}"), format!("q{n}"));
        let (ro, _) = meas(&rk, true, &rep, None, 1);
        let (do_, _) = meas(&qk, true, &dst, None, n);
        assert_eq!(ro.indexed_chunks + do_.indexed_chunks, 2 * n as u64);
        if n == 1000 {
            let (_, br) = meas(&rk, true, &rep, Some(&ro.record), 0);
            let (_, bd) = meas(&qk, true, &dst, Some(&do_.record), 0);
            assert!(meas("rf", false, &rep, None, 1).0.indexed_chunks == 1000 && br < bd);
        }
    }
    type Pg = model::Result<(Vec<Item>, Option<TableKey>)>;
    type M<T> = parking_lot::Mutex<T>;
    type Q<T> = std::collections::VecDeque<T>;
    type E = table::engine::TableEngine;
    type C = Vec<Option<TableKey>>;
    type U = AtomicUsize;
    type Pr = Vec<(Option<String>, Vec<String>)>;
    type Ks = Vec<Vec<String>>;
    struct P(Arc<E>, M<Q<Pg>>, M<C>, U, DeterministicV1, U, M<Pr>, M<Ks>);
    macro_rules! st { ($s:ident; $($f:ident($($a:ident:$t:ty),*)->$r:ty $b:block)*) => { $(fn $f(&$s,$($a:$t),*)->model::Result<$r>$b)* }; }
    impl TablePort for P {
        st! { self;
            put_item(_r:&PutItemReq)->PutItemResp{Err(model::Error::FeatureNotActive)} get_item(_r:&GetItemReq)->GetItemResp{Err(model::Error::FeatureNotActive)}
            update_item(_r:&UpdateItemReq)->UpdateItemResp{Err(model::Error::FeatureNotActive)} delete_item(_r:&DeleteItemReq)->DeleteItemResp{Err(model::Error::FeatureNotActive)}
            batch_get(_r:&BatchGetReq)->BatchGetResp{Err(model::Error::FeatureNotActive)} batch_write(_r:&BatchWriteReq)->BatchWriteResp{Err(model::Error::FeatureNotActive)}
            transact_write(_r:&TransactWriteReq)->TransactWriteResp{Err(model::Error::FeatureNotActive)} prepare_transact_item(_r:&PrepareTransactReq)->PrepareTransactResp{Err(model::Error::FeatureNotActive)}
            commit_transact(_r:&CommitTransactReq)->(){Err(model::Error::FeatureNotActive)} abort_transact(_r:&AbortTransactReq)->(){Err(model::Error::FeatureNotActive)} table_metrics(_t:TableId)->TableMetricsSnapshot{Err(model::Error::FeatureNotActive)}
            query(r:&QueryReq)->QueryResp{{
                assert!(r.consistent_read && r.scan_index_forward && r.limit == MAX_QUERY_LIMIT);
                self.2.lock().push(r.exclusive_start_key.clone());
                self.6.lock().push((r.selection.expression().map(str::to_owned), r.expr_attr_names.values().cloned().collect()));
                let q = match self.1.lock().pop_front() {
                    Some(pg) => { let (items, last_evaluated_key) = pg?; QueryResp { items, last_evaluated_key, scanned_count: 0 } }
                    None => self.0.query(&QueryReq { limit: 2, ..r.clone() })?,
                };
                self.7.lock().extend(q.items.iter().map(|it| it.keys().cloned().collect()));
                Ok(q)
            }}
        }
    }
    impl AutoRagTableTarget for P {
        st! { self;
            publication_owner()->&E{Ok(&self.0)}
            target_revision(t:TableId,o:&[u8;32])->TargetRevision{self.0.target_revision(t,o)}
            settle_publication(t:TableId,o:TargetRevision)->(){self.0.settle_publication(t,o)}
            publish_object(c:TargetChange<'_>)->(){self.3.fetch_add(1,Ordering::SeqCst);self.0.publish_object(c)}
            get_table_schema_by_name(n:&TableName)->TableSchema{AutoRagTableTarget::get_table_schema_by_name(&*self.0,n)}
            get_table_schema_by_id(i:TableId)->TableSchema{AutoRagTableTarget::get_table_schema_by_id(&*self.0,i)}
        }
    }
    impl Embedder for P {
        fn spec(&self) -> &EmbeddingProviderSpec {
            self.4.spec()
        }
        st! { self; embed(t:&[&str])->Vec<Vec<f32>>{self.5.fetch_add(t.len(),Ordering::SeqCst);self.4.embed(t)} }
    }
    let e = DeterministicV1::from_spec(EmbeddingProviderSpec::deterministic("det", 8, 42)).unwrap();
    let (a, d) = (Arc::new(eng.clone()), M::default());
    let (x, y) = (M::default, M::default);
    let pg = Arc::new(P(a, d, x(), 0.into(), e, 0.into(), y(), Default::default()));
    let w = AutoRagWorker::new(eng.clone(), pg.clone()).with_table_target(pg.clone());
    w.upsert_policy(&pol).unwrap();
    let ck = |s: &str| TableKey {
        pk: KeyScalar::String("c".into()),
        sk: Some(KeyScalar::String(s.into())),
    };
    let r = |v: &[&Item], k: Option<&str>| Ok((v.iter().copied().cloned().collect(), k.map(ck)));
    let own = ["bucket", "object_key", "pk", "policy_id", "sk"];
    let dp = "#d0, #d1, #d2, #d3, #d4";
    let (p6, p7) = (|| pg.6.lock(), || pg.7.lock());
    let rp = |ps: Vec<Pg>, id: &str, k: &str, ch: Option<&[Vec<u8>]>| {
        let kd = if ch.is_some() { "put" } else { "delete" };
        let j = serde_json::json!({"event_id":id,"kind":kd,"bucket":"docs","object_key":k,"etag":"1","content_type":"text/plain","timestamp_ms":1,"source_chunks":ch});
        *pg.1.lock() = ps.into();
        pg.5.store(0, Ordering::SeqCst);
        pg.2.lock().clear();
        p6().clear();
        p7().clear();
        let w0 = pg.3.load(Ordering::SeqCst);
        let ev = serde_json::from_value(j).unwrap();
        let o = w.process_event_for_policy(&pol, &ev).unwrap().unwrap();
        let (s, ec) = (pg.2.lock().clone(), pg.5.load(Ordering::SeqCst));
        let (wp, wk) = (ch.is_none().then_some(dp), ch.map_or(&own[..], |_| &[]));
        assert!(p6().iter().all(|(e, ns)| e.as_deref() == wp && ns == wk));
        (o, s, ec, pg.3.load(Ordering::SeqCst) - w0)
    };
    let (ab, ba, aa, pk) = (vc(&[0, 1]), vc(&[1, 0]), vc(&[0, 0]), |k| {
        object_partition_key("docs", k)
    });
    let (pk_k, pk_m) = (pk("pk"), pk("pm"));
    let _ = rp(vec![r(&[], None)], "p0", "pk", Some(&ab));
    let (r0, r1) = (get(&pk_k, 0).unwrap(), get(&pk_k, 1).unwrap());
    let wi = |x: Item, k: &str, v| x.into_iter().chain([(k.into(), v)]).collect::<Item>();
    use AttributeValue::*;
    let (d0, mut bsk) = (wi(r0.clone(), "emb", V(vec![9.0; 8])), r0.clone());
    bsk.remove("sk");
    let bi = wi(r1.clone(), "chunk_index", N("00".into()));
    let sk3 = wi(r0.clone(), "sk", S(chunk_sort_key(3)));
    let fr = wi(r1.clone(), "policy_id", S("other".into()));
    let q = r(&[&r0, &d0, &bsk, &bi, &sk3], Some("2"));
    let p1 = vec![r(&[], Some("1")), q, r(&[], None)];
    let (o, s, ec, wr) = rp(p1, "p1", "pk", Some(&ab));
    assert!((o.indexed_chunks, o.skipped_unchanged_chunks, ec, wr) == (2, 2, 0, 1));
    assert!(s == [None, Some(ck("1")), Some(ck("2"))] && get(&pk_k, 3).is_none());
    assert_eq!(get(&pk_k, 0).unwrap().get("emb"), r0.get("emb"));
    let (o, _, ec, _) = rp(vec![r(&[&r1, &r0], None)], "p2", "pk", Some(&ba));
    assert!((o.indexed_chunks, o.skipped_unchanged_chunks, ec) == (2, 2, 0));
    let er = || Err(model::Error::backend_message("tail"));
    let f = |a: &Item, b| vec![r(&[a], Some("1")), b];
    let sl = Some(&ab[..]);
    for (id, ps, ch, m) in [
        ("f0", f(&r0, r(&[&fr], None)), sl, "foreign"),
        ("f1", f(&r0, er()), sl, "tail"),
        ("f2", f(&bsk, r(&[&fr], None)), None, "foreign"),
        ("f3", f(&fr, er()), None, "tail"),
    ] {
        let (o, s, ec, wr) = rp(ps, id, "pk", ch);
        assert!(!o.succeeded && o.error.unwrap().contains(m) && ec == 0 && wr == 0 && s.len() == 2);
    }
    let pd = vec![r(&[], Some("1")), r(&[&r0, &r1], Some("2")), r(&[], None)];
    let (o, s, _, wr) = rp(pd, "d0", "pk", None);
    assert!(o.deleted_chunks == 2 && wr == 1 && s.len() == 3 && get(&pk_k, 0).is_none());
    let _ = rp(vec![r(&[], None)], "m0", "pm", Some(&aa));
    let m0 = get(&pk_m, 0).unwrap();
    let m1 = wi(get(&pk_m, 1).unwrap(), "emb", V(vec![2.0; 8]));
    let ex = wi(m0.clone(), "sk", S(chunk_sort_key(2)));
    let pm = vec![r(&[&m0], Some("1")), r(&[&m1, &ex], None)];
    let (o, s, ec, wr) = rp(pm, "m1", "pm", Some(&aa));
    assert!((o.indexed_chunks, o.skipped_unchanged_chunks, ec, wr) == (1, 2, 0, 1));
    assert!(s.len() == 2 && get(&pk_m, 1).unwrap().get("emb") == m0.get("emb"));
    let (o, _, ec, wr) = rp(vec![r(&[&m1, &m0, &ex], None)], "m2", "pm", Some(&aa));
    assert!((o.indexed_chunks, o.skipped_unchanged_chunks, ec, wr) == (1, 2, 0, 1));
    assert_eq!(get(&pk_m, 0).unwrap().get("emb"), m1.get("emb"));
    let badv = wi(m0.clone(), "emb", V(vec![f32::NAN; 8]));
    let (o, _, ec, wr) = rp(vec![r(&[&badv, &m1], None)], "bv", "pm", Some(&aa));
    assert!((o.indexed_chunks, o.skipped_unchanged_chunks, ec, wr) == (1, 2, 0, 1));
    assert_eq!(get(&pk_m, 0).unwrap().get("emb"), m1.get("emb"));
    w.upsert_policy(&sp).unwrap();
    let (psk, ev) = (pk("ps"), |id: &str| {
        serde_json::from_value(serde_json::json!({"event_id":id,"kind":"put","bucket":"docs","object_key":"ps","etag":"1","content_type":"text/plain","timestamp_ms":1,"source_chunks":Some(&ab[..])})).unwrap()
    });
    *pg.1.lock() = vec![r(&[], None)].into();
    w.process_event_for_policy(&sp, &ev("s0")).unwrap().unwrap();
    let (sr0, sr1) = (get_t(8, &psk, 0).unwrap(), get_t(8, &psk, 1).unwrap());
    let ssk2 = wi(sr0.clone(), "sk", S(chunk_sort_key(2)));
    let bad_ci = wi(sr1.clone(), "chunk_index", N("01".into()));
    let bad_bd = wi(sr1.clone(), "body", S("drift".into()));
    let ext = wi(sr1.clone(), "extra", Bool(true));
    let mut rep_k = sr1.clone();
    rep_k.remove("source_chunk_hash");
    let rep_k = wi(rep_k, "extra", Bool(true));
    let bad_ck = wi(sr1.clone(), "chunk_index", S("1".into()));
    for (id, rows, want) in [
        ("s1", vec![&sr1, &sr0], (0, 2, 1)),
        ("s2", vec![&sr1, &sr0, &ssk2], (0, 2, 1)),
        ("s3", vec![&sr0, &sr0, &sr1], (0, 2, 1)),
        ("s4", vec![&sr0], (1, 1, 1)),
        ("s5", vec![&sr0, &bad_ci], (1, 2, 1)),
        ("s6", vec![&sr0, &bad_bd], (1, 1, 1)),
        ("s7", vec![&sr0, &ext], (1, 2, 1)),
        ("s8", vec![&sr0, &rep_k], (1, 2, 1)),
        ("s9", vec![&sr0, &bad_ck], (1, 2, 1)),
        ("s10", vec![&sr0, &sr1, &bad_bd], (1, 2, 1)),
        ("s11", vec![&bad_bd, &sr0, &sr1], (0, 2, 1)),
    ] {
        *pg.1.lock() = vec![r(&rows, None)].into();
        let w0 = pg.3.load(Ordering::SeqCst);
        let o = w.process_event_for_policy(&sp, &ev(id)).unwrap().unwrap();
        let got = (o.indexed_chunks, o.skipped_unchanged_chunks);
        assert!((got.0, got.1, pg.3.load(Ordering::SeqCst) - w0) == want);
    }
    assert!(get_t(8, &psk, 1).unwrap() == sr1 && get_t(8, &psk, 2).is_none());
    let kp = run(&no_e, &sp, "kc", true, &vc(&[0]), None).unwrap().record;
    assert_eq!(
        [
            chunk_sort_key(0),
            chunk_sort_key(999_999),
            chunk_sort_key(1_000_000)
        ],
        ["chunk#000000", "chunk#999999", "chunk#1000000"]
    );
    let mut bp = kp.clone();
    bp.chunk_item_keys[0].0 = "other".into();
    let o = run(&no_e, &sp, "kc", true, &vc(&[0]), Some(&bp)).unwrap();
    assert_eq!(o.record, kp);
    for bad in [
        "chunk#0",
        "chunk#00000",
        "chunk#0000000",
        "chunk#+00000",
        "chunk#-00000",
        "chunk# 00000",
        "chunk#00000 ",
        "chunk#0999999",
        "chunk#999999",
        "chunk#1000000",
        "chunk#18446744073709551616",
    ] {
        let mut pr = kp.clone();
        pr.chunk_item_keys[0].1 = bad.into();
        let o = run(&no_e, &sp, "kc", true, &vc(&[0]), Some(&pr)).unwrap();
        assert_eq!(
            (&o.record, o.indexed_chunks, o.skipped_unchanged_chunks),
            (&kp, 0, 1),
            "{bad}"
        );
    }
    let mut mp = pol.clone();
    (mp.policy_id, mp.chunk_tokens, mp.chunk_overlap) = ("mw".into(), 16, 4);
    assert_eq!(
        run(&no_e, &mp, "bin", true, &[b"\0bin".into()], None)
            .unwrap()
            .indexed_chunks,
        0
    );
    let ms: [Vec<u8>; 3] = [
        b"".into(),
        format!("# 안녕 🚀\n\n{}", "a b c d ".repeat(15)).into(),
        format!("{}\n", "a b c d ".repeat(4)).into(),
    ];
    let want: Vec<_> = ms[1..]
        .iter()
        .flat_map(|s| chunk_text(std::str::from_utf8(s).unwrap(), F::PlainText, 16, 4))
        .collect();
    let (mut uniq, mut seen) = (Vec::new(), std::collections::HashSet::new());
    for c in &want {
        if seen.insert(c.text.as_str()) {
            uniq.push(c.text.clone());
        }
    }
    ce.2.lock().clear();
    ce.1.store(0, Ordering::SeqCst);
    let mo = run(&ix, &mp, "mw", true, &ms, None).unwrap();
    let mpk = object_partition_key("docs", "mw");
    assert!(uniq.len() + 2 < want.len());
    assert_eq!(
        (mo.indexed_chunks, std::mem::take(&mut *ce.2.lock())),
        (want.len() as u64, uniq)
    );
    for (i, c) in want.iter().enumerate() {
        assert_eq!(get(&mpk, i).unwrap()["body"], S(c.text.clone()));
    }
    let last = want.len() - 1;
    let dup_i = want[..last]
        .iter()
        .position(|c| c.text == want[last].text)
        .unwrap();
    let (da, db) = (get(&mpk, dup_i).unwrap(), get(&mpk, last).unwrap());
    assert!(da["body"] == db["body"] && da["chunk_hash"] == db["chunk_hash"]);
    assert!(da["emb"] == db["emb"] && da["source_chunk_hash"] != db["source_chunk_hash"]);
    let mr = run(&no_e, &mp, "mw", true, &ms, Some(&mo.record)).unwrap();
    assert_eq!(
        (mr.indexed_chunks, mr.skipped_unchanged_chunks),
        (0, want.len() as u64)
    );
    let ws = b"   \t\n".to_vec();
    let (mut sp_f, mut sp_l) = (vec![ws.clone(); 256], vec![ws.clone(); 256]);
    (sp_f[0], sp_l[255]) = (b"alpha beta\n".to_vec(), b"alpha beta\n".to_vec());
    let han = "안녕 world\n".as_bytes();
    let sp_u = vec![ws.clone(), han[..1].to_vec(), han[1..].to_vec(), ws.clone()];
    let sp_b = vec![ws.clone(), b"\0bin".to_vec(), ws.clone()];
    let sp_z = vec![ws.clone(); 3];
    for (tag, ch) in [
        ("sf", sp_f),
        ("sl", sp_l),
        ("su", sp_u),
        ("sb", sp_b),
        ("sz", sp_z),
    ] {
        for ex in [true, false] {
            let k = format!("{tag}_{ex}");
            let j: Vec<u8> = ch.iter().flat_map(|x| x.iter().copied()).collect();
            let srcs = if ex {
                from_exact_source_chunks(&ch)
            } else {
                split_fastcdc_source_chunks(&j, cdc)
            };
            let want_h: Vec<String> = srcs.iter().map(|c| c.blake3_hex.clone()).collect();
            let want_c: Vec<_> = srcs
                .iter()
                .filter_map(|c| c.as_text())
                .flat_map(|t| chunk_text(t, F::PlainText, pol.chunk_tokens, pol.chunk_overlap))
                .collect();
            let exp_n = want_c.len() as u64;
            ce.2.lock().clear();
            ce.1.store(0, Ordering::SeqCst);
            let o = run(&ix, &pol, &k, ex, &ch, None).unwrap();
            assert_eq!(
                (
                    o.indexed_chunks,
                    o.skipped_unchanged_chunks,
                    ce.1.swap(0, Ordering::SeqCst),
                    &o.record.source_chunk_hashes,
                ),
                (exp_n, 0, want_c.len(), &want_h)
            );
            let calls = std::mem::take(&mut *ce.2.lock());
            assert_eq!(
                calls,
                want_c.iter().map(|c| c.text.as_str()).collect::<Vec<_>>()
            );
            let r = run(&no_e, &pol, &k, ex, &ch, Some(&o.record)).unwrap();
            assert_eq!(
                (r.indexed_chunks, r.skipped_unchanged_chunks, &r.record),
                (0, exp_n, &o.record)
            );
            if !want_c.is_empty() {
                let kpk = object_partition_key("docs", &k);
                let row0 = get(&kpk, 0).unwrap();
                assert_eq!(row0["body"], S(want_c[0].text.clone()));
                let dj = serde_json::json!({"table_id":7,"key":{"pk":{"String":kpk},"sk":{"String":chunk_sort_key(0)}},"condition":null,"return_values":"None"});
                eng.delete_item_branch(&serde_json::from_value(dj).unwrap(), None)
                    .unwrap();
                let rep = run(&ix, &pol, &k, ex, &ch, Some(&o.record)).unwrap();
                assert_eq!((rep.indexed_chunks, &rep.record), (1, &o.record));
                assert_eq!(get(&kpk, 0).unwrap(), row0);
            }
        }
    }
    let dk = object_partition_key("docs", "dv");
    let take_q = || std::mem::take(&mut *ce.2.lock());
    let _ = (take_q(), ce.1.swap(0, Ordering::SeqCst));
    let dv = run(&ix, &pol, "dv", true, &dup, None).unwrap();
    let drows: Vec<_> = (0..5).map(|i| get(&dk, i).unwrap()).collect();
    assert_eq!(
        (dv.indexed_chunks, take_q()),
        (5, vec![tx(0), tx(1), tx(2)])
    );
    let del_i = |i| {
        let dj = serde_json::json!({"table_id":7,"key":{"pk":{"String":dk},"sk":{"String":chunk_sort_key(i)}},"condition":null,"return_values":"None"});
        eng.delete_item_branch(&serde_json::from_value(dj).unwrap(), None)
            .unwrap();
    };
    for (miss, exp_idx, exp_skip, exp_q) in [
        (&[0, 1, 2, 3, 4][..], 5, 0, vec![tx(0), tx(1), tx(2)]),
        (&[0][..], 1, 5, vec![]),
        (&[2][..], 1, 5, vec![]),
        (&[4][..], 1, 5, vec![]),
        (&[0, 2][..], 2, 3, vec![tx(0)]),
        (&[0, 2, 4][..], 3, 3, vec![tx(0)]),
    ] {
        for &i in miss {
            del_i(i);
        }
        let _ = (take_q(), ce.1.swap(0, Ordering::SeqCst));
        let o = run(&ix, &pol, "dv", true, &dup, Some(&dv.record)).unwrap();
        assert_eq!(
            (
                o.indexed_chunks,
                o.skipped_unchanged_chunks,
                &o.record,
                take_q()
            ),
            (exp_idx, exp_skip, &dv.record, exp_q),
            "{miss:?}"
        );
        for (i, want_r) in drows.iter().enumerate() {
            assert_eq!(get(&dk, i).as_ref(), Some(want_r));
        }
        let h = run(&no_e, &pol, "dv", true, &dup, Some(&o.record)).unwrap();
        assert_eq!(
            (h.indexed_chunks, h.skipped_unchanged_chunks, &h.record),
            (0, 5, &dv.record)
        );
    }
    let alt = wi(drows[2].clone(), "emb", V(vec![2.0; 8]));
    let pj = serde_json::json!({"table_id":7,"item":alt,"condition":null,"return_values":"None"});
    eng.put_item_branch(&serde_json::from_value(pj).unwrap(), None)
        .unwrap();
    del_i(0);
    let _ = (take_q(), ce.1.swap(0, Ordering::SeqCst));
    let da = run(&ix, &pol, "dv", true, &dup, Some(&dv.record)).unwrap();
    assert_eq!(
        (
            da.indexed_chunks,
            da.skipped_unchanged_chunks,
            &da.record,
            take_q()
        ),
        (1, 5, &dv.record, Vec::<String>::new())
    );
    assert_eq!(get(&dk, 0).unwrap()["emb"], V(vec![2.0; 8]));
    assert_eq!(get(&dk, 2).unwrap()["emb"], V(vec![2.0; 8]));
    let (lk, ldata) = ("k".repeat(192), vc(&[0, 1]));
    let lpk = object_partition_key("docs", &lk);
    let lw = AutoRagWorker::new(
        eng.clone(),
        Arc::new(DeterministicV1::from_spec(emb.spec().clone()).unwrap()),
    );
    let lf = run(&ix, &pol, &lk, true, &ldata, None).unwrap();
    let lu = run(&no_e, &pol, &lk, true, &ldata, Some(&lf.record)).unwrap();
    assert_eq!(
        (lu.indexed_chunks, lu.skipped_unchanged_chunks),
        (0, ldata.len() as u64)
    );
    let ldel = format!(
        r#"{{"table_id":7,"key":{{"pk":{{"String":"{lpk}"}},"sk":{{"String":"{}"}}}},"condition":null,"return_values":"None"}}"#,
        chunk_sort_key(0)
    );
    eng.delete_item_branch(&serde_json::from_str(&ldel).unwrap(), None)
        .unwrap();
    let lr = run(&ix, &pol, &lk, true, &ldata, Some(&lu.record)).unwrap();
    assert_eq!(
        (lr.indexed_chunks, lr.skipped_unchanged_chunks, &lr.record),
        (1, 1, &lf.record)
    );
    let stored = || w.get_index_record_for_generation("p1", 0, "docs", &lk);
    assert_eq!(stored().unwrap().as_ref(), Some(&lr.record));
    let wev = |id, kd, ch: Option<&[Vec<u8>]>| {
        serde_json::from_value(serde_json::json!({
            "event_id": id, "kind": kd, "bucket": "docs", "object_key": lk,
            "etag": "e", "content_type": "text/plain", "timestamp_ms": 2, "source_chunks": ch,
        }))
        .unwrap()
    };
    let wp = lw
        .process_event_for_policy(&pol, &wev("lp", "put", Some(&ldata)))
        .unwrap()
        .unwrap();
    let mut norm = stored().unwrap().unwrap();
    norm.updated_at_ms = lr.record.updated_at_ms;
    assert_eq!(
        (wp.indexed_chunks, wp.skipped_unchanged_chunks, norm),
        (0, 2, lr.record)
    );
    let wd = lw
        .process_event_for_policy(&pol, &wev("ld", "delete", None))
        .unwrap()
        .unwrap();
    assert!(wd.deleted_chunks == 2 && stored().unwrap().is_none() && get(&lpk, 0).is_none());
    let del = |p: &AutoRagPolicy, id: &str, k: &str| {
        let j = serde_json::json!({"event_id":id,"kind":"delete","bucket":"docs","object_key":k,"etag":"e","content_type":"text/plain","timestamp_ms":3,"source_chunks":null});
        pg.1.lock().clear();
        pg.2.lock().clear();
        p6().clear();
        p7().clear();
        let ev = serde_json::from_value(j).unwrap();
        w.process_event_for_policy(p, &ev).unwrap().unwrap()
    };
    let kp = |wp: &str, wk: &[&str]| {
        p6().iter()
            .all(|(e, ns)| e.as_deref() == Some(wp) && ns == wk)
    };
    let oe = del(&pol, "de", "missing");
    assert!(oe.succeeded && oe.deleted_chunks == 0 && *pg.2.lock() == [None] && p7().is_empty());
    assert!(kp(dp, &own));
    let _ = run(&ix, &pol, "mp", true, &vc(&[0, 1, 2, 0, 1]), None).unwrap();
    let (om, mpk) = (del(&pol, "dm", "mp"), pk("mp"));
    let mc = |i| serde_json::json!({"pk":{"String":mpk},"sk":{"String":chunk_sort_key(i)}});
    let mcs = serde_json::json!([null, mc(1), mc(3)]);
    assert!(om.succeeded && om.deleted_chunks == 5 && serde_json::json!(*pg.2.lock()) == mcs);
    assert!(p7().len() == 5 && p7().iter().all(|k| k == &own));
    let put = |tid: u64, it| {
        eng.put_item(&serde_json::from_value(serde_json::json!({"table_id":tid,"item":it,"condition":null,"return_values":"None"})).unwrap()).unwrap()
    };
    // Keys that only resemble a planned slot never fill it, and each is deleted as stale.
    for sk in [
        "chunk#0000001",
        "chunk#000007",
        "chunk#18446744073709551616",
    ] {
        put(
            8,
            serde_json::to_value(wi(sr1.clone(), "sk", S(sk.into()))).unwrap(),
        );
    }
    let ko = w
        .process_event_for_policy(&sp, &ev("near"))
        .unwrap()
        .unwrap();
    assert_eq!((ko.indexed_chunks, ko.skipped_unchanged_chunks), (0, 2));
    assert_eq!(del(&sp, "near-del", "ps").deleted_chunks, 2);
    let mut cp = pol.clone();
    for (tid, tn, pkn, skn, we) in [
        (11, "rag.kw", "delete", Some("item-sk"), None),
        (12, "rag.col", "policy_id", Some("bucket"), Some("foreign")),
        (13, "rag.nosk", "pk", None, None),
    ] {
        (cp.policy_id, cp.target_table) = (tn.into(), tn.into());
        let mut sc =
            default_rag_table_schema(TableId(tid), &cp, "root", version.clone(), 0).unwrap();
        sc.key_schema.partition_key.name = pkn.into();
        let j = serde_json::json!({"name":skn,"kind":"String"});
        sc.key_schema.sort_key = skn.map(|_| serde_json::from_value(j).unwrap());
        (sc.vector_indexes, sc.sparse_indexes, sc.payload_indexes) = (vec![], vec![], vec![]);
        eng.create_table(&sc).unwrap();
        w.upsert_policy(&cp).unwrap();
        let n = skn.map_or(1, |_| 3);
        let mut wk = vec!["bucket", "object_key", "policy_id", pkn];
        wk.extend(skn);
        wk.sort_unstable();
        wk.dedup();
        for i in 0..n {
            let mut it = serde_json::json!({"policy_id":{"S":tn},"bucket":{"S":"docs"},"object_key":{"S":"ck"},"body":{"S":"x"},"emb":{"V":[1.0,2.0]}});
            it[pkn] = serde_json::json!({"S": pk("ck")});
            if let Some(sn) = skn {
                it[sn] = serde_json::json!({"S": chunk_sort_key(i)});
            }
            put(tid, it);
        }
        let (oc, wp) = (del(&cp, tn, "ck"), &dp[..wk.len() * 5 - 2]);
        assert!(kp(wp, &wk) && p7().len() == n && p7().iter().all(|k| k == &wk));
        let ok = oc.succeeded && oc.deleted_chunks == n as u64;
        assert!(we.map_or(ok, |m| !oc.succeeded && oc.error.unwrap().contains(m)));
    }
    let j = serde_json::json!({"pk":{"S":"np"},"m":{"M":{"a":{"S":"v"},"b":{"S":"d"}}},"l":{"L":[{"M":{"x":{"N":"1"}}},{"M":{"x":{"N":"3"},"y":{"N":"2"}}}]}});
    put(13, j);
    let nr = eng.query(&serde_json::from_value(serde_json::json!({"table_id":13,"index_name":null,"key_condition":{"expression":"pk = :p","expr_attr_names":{},"expr_attr_values":{":p":{"S":"np"}}},"filter":null,"projection_expr":"#m.a, l[1].x, l[9], #m.z, miss","expr_attr_names":{"#m":"m"},"consistent_read":true,"scan_index_forward":true,"limit":1,"exclusive_start_key":null})).unwrap()).unwrap();
    let got = serde_json::to_value(&nr.items[0]).unwrap();
    let exp = serde_json::json!({"m":{"M":{"a":{"S":"v"}}},"l":{"L":[{"M":{"x":{"N":"3"}}}]}});
    assert_eq!(got, exp);
    // Parallel Scan resumes after the last evaluated row, even on an empty filtered page.
    {
        use serde_json::json;
        let mut scan_policy = pol.clone();
        scan_policy.target_table = "rag.scan".into();
        ensure_rag_table(&eng, TableId(16), &scan_policy, "root", version.clone()).unwrap();
        let segments = [(0, "p1"), (1, "p0")];
        let row = |pk: &str, sk: &str| json!({"pk":{"S":pk},"sk":{"S":sk}});
        for (_, pk) in segments {
            for sk in ["a", "b"] {
                put(16, row(pk, sk));
            }
        }
        for (segment, pk) in segments {
            let mut req = ScanReq {
                table_id: TableId(16),
                index_name: None,
                filter: None,
                projection_expr: None,
                expr_attr_names: Default::default(),
                consistent_read: true,
                segment,
                total_segments: 2,
                limit: 1,
                exclusive_start_key: None,
            };
            let first = eng.scan(&req).unwrap();
            assert_eq!(json!(first.items), json!([row(pk, "a")]));
            req.filter = Some(FilterExpr {
                expression: "sk = :b".into(),
                expr_attr_names: Default::default(),
                expr_attr_values: [(":b".into(), S("b".into()))].into(),
            });
            let empty = eng.scan(&req).unwrap();
            assert!(empty.items.is_empty() && empty.scanned_count == 1);
            assert_eq!(empty.last_evaluated_key, first.last_evaluated_key);
            req.exclusive_start_key = Some(empty.last_evaluated_key.unwrap());
            req.segment = 1 - segment;
            assert!(matches!(
                eng.scan(&req),
                Err(model::Error::InvalidArgument(_))
            ));
            req.segment = segment;
            let second = eng.scan(&req).unwrap();
            assert_eq!(json!(second.items), json!([row(pk, "b")]));
            req.exclusive_start_key = second.last_evaluated_key;
            assert_eq!(eng.scan(&req).unwrap().scanned_count, 0);
        }
    }
    let mut hp = pol.clone();
    (hp.policy_id, hp.target_table) = ("d1536".into(), "rag.d1536".into());
    hp.provider_dims = Some(1536);
    ensure_rag_table(&eng, TableId(14), &hp, "root", version.clone()).unwrap();
    let e15 = DeterministicV1::from_spec(EmbeddingProviderSpec::deterministic("det", 1536, 42));
    let (e15, mut hd) = (e15.unwrap(), vc(&[0, 1, 0]));
    hd[2].push(b'\n');
    let ho = run(
        &AutoRagIndexer::new(&eng, Some(&e15), cdc),
        &hp,
        "h",
        true,
        &hd,
        None,
    )
    .unwrap();
    let (h0, h2) = (
        get_t(14, &pk("h"), 0).unwrap(),
        get_t(14, &pk("h"), 2).unwrap(),
    );
    assert!(ho.indexed_chunks == 3 && h0["emb"] == h2["emb"] && h0["body"] == h2["body"]);
    assert!(
        h0["chunk_hash"] == h2["chunk_hash"] && h0["source_chunk_hash"] != h2["source_chunk_hash"]
    );
    let hr = run(&no_e, &hp, "h", true, &hd, Some(&ho.record)).unwrap();
    put(
        14,
        serde_json::to_value(wi(h2.clone(), "body", S("drift".into()))).unwrap(),
    );
    let hm = run(&no_e, &hp, "h", true, &hd, Some(&ho.record)).unwrap();
    assert!((hr.indexed_chunks, hr.skipped_unchanged_chunks) == (0, 3));
    assert!(
        (hm.indexed_chunks, hm.skipped_unchanged_chunks) == (1, 3)
            && get_t(14, &pk("h"), 2) == Some(h2)
    );
    let hk0 = serde_json::json!({"table_id":14,"key":{"pk":{"String":pk("h")},"sk":{"String":chunk_sort_key(0)}},"condition":null,"return_values":"None"});
    eng.delete_item_branch(&serde_json::from_value(hk0).unwrap(), None)
        .unwrap();
    let hrep = run(&no_e, &hp, "h", true, &hd, Some(&ho.record)).unwrap();
    assert!(
        (hrep.indexed_chunks, hrep.skipped_unchanged_chunks) == (1, 3)
            && get_t(14, &pk("h"), 0) == Some(h0.clone())
    );
    let hsh = run(&no_e, &hp, "h", true, &hd[..1], Some(&ho.record)).unwrap();
    assert!(
        (hsh.indexed_chunks, hsh.skipped_unchanged_chunks) == (0, 1)
            && get_t(14, &pk("h"), 0) == Some(h0)
            && get_t(14, &pk("h"), 1).is_none()
            && get_t(14, &pk("h"), 2).is_none()
    );
    let mva = vc(&[0, 1, 0, 1]);
    let am0 = run(&no_e, &ap, "am", true, &mva, None).unwrap();
    let am1 = get_t(9, &pk("am"), 1).unwrap();
    put(
        9,
        serde_json::to_value(wi(am1.clone(), "extra", Bool(true))).unwrap(),
    );
    let amr = run(&no_e, &ap, "am", true, &mva[..3], Some(&am0.record)).unwrap();
    assert!(
        (amr.indexed_chunks, amr.skipped_unchanged_chunks) == (1, 0)
            && get_t(9, &pk("am"), 1) == Some(am1)
            && get_t(9, &pk("am"), 3).is_none()
    );
    let sdv = vc(&[0, 1, 2, 0]);
    let sh0 = run(&ix, &pol, "sh", true, &sdv, None).unwrap();
    let sr0 = get(&pk("sh"), 0).unwrap();
    let sh1 = run(&no_e, &pol, "sh", true, &vc(&[1, 0]), Some(&sh0.record)).unwrap();
    assert!(
        (sh1.indexed_chunks, sh1.skipped_unchanged_chunks) == (2, 2)
            && get(&pk("sh"), 1).unwrap()["body"] == sr0["body"]
            && get(&pk("sh"), 2).is_none()
            && get(&pk("sh"), 3).is_none()
    );
    let mut ap2 = pol.clone();
    (ap2.policy_id, ap2.target_table, ap2.sparse_bm25) = ("dp".into(), "rag.dp".into(), false);
    let mut hy = sp.clone();
    (hy.policy_id, hy.target_table, hy.provider_dims) = ("hy".into(), "rag.hy".into(), Some(8));
    hy.provider_id = pol.provider_id.clone();
    ensure_rag_table(&eng, TableId(15), &hy, "root", version.clone()).unwrap();
    let vector = |t: String| V(emb.embed(&[&t]).unwrap().remove(0));
    // A repeated body on every layout: stored rows, then repair of both of its rows.
    let _ = take_q();
    for (tid, p, dense, at_body, repaired) in [
        (7, &pol, true, false, vec![tx(0)]),
        (8, &sp, false, false, vec![]),
        (10, &ap2, true, true, vec![tx(0), tx(1)]),
        (15, &hy, true, false, vec![tx(0)]),
    ] {
        let go = |prev| run(&ix, p, "eq", true, &vc(&[0, 0, 1]), prev).unwrap();
        let rows = || [0, 1, 2].map(|i| get_t(tid, &pk("eq"), i).unwrap());
        let (o, cold) = (go(None), rows());
        let embedded = if dense { vec![tx(0), tx(1)] } else { vec![] };
        assert_eq!(take_q(), embedded, "{tid}");
        for (row, id) in cold.iter().zip([0, 0, 1]) {
            let (text, v) = (S(tx(id)), dense.then(|| vector(tx(id))));
            let body = if at_body { v.as_ref() } else { Some(&text) };
            let column = v.as_ref().filter(|_| !at_body);
            assert_eq!((row.get("body"), row.get("emb")), (body, column), "{tid}");
        }
        for i in [0, 1] {
            let k = serde_json::json!({"table_id":tid,"key":{"pk":{"String":pk("eq")},"sk":{"String":chunk_sort_key(i)}},"condition":null,"return_values":"None"});
            eng.delete_item_branch(&serde_json::from_value(k).unwrap(), None)
                .unwrap();
        }
        let r = go(Some(&o.record));
        assert_eq!(
            (r.indexed_chunks, &r.record, take_q()),
            (2, &o.record, repaired)
        );
        assert_eq!((go(Some(&r.record)).indexed_chunks, rows()), (0, cold));
    }
    let cu: Vec<_> = (0..256)
        .map(|i| [format!("{i:05} ").as_bytes(), &[b'x'; 57], b"\n"].concat())
        .collect();
    let cr = vec![u[0].clone(); 256];
    for (k, ch, ne, nb) in [("r256", &cr, 1, vec![1]), ("u256", &cu, 256, vec![2; 128])] {
        let _ = (take_q(), bl(), ce.1.swap(0, Ordering::SeqCst));
        let o = run(&ix, &pol, k, true, ch, None).unwrap();
        assert!((o.indexed_chunks, ce.1.swap(0, Ordering::SeqCst), bl()) == (256, ne, nb));
        let rp = run(&no_e, &pol, k, true, ch, Some(&o.record)).unwrap();
        let lr = get(&pk(k), 255).unwrap();
        put(
            7,
            serde_json::to_value(wi(lr.clone(), "body", S("drift".into()))).unwrap(),
        );
        let _ = (take_q(), bl(), ce.1.swap(0, Ordering::SeqCst));
        let lm = run(&ix, &pol, k, true, ch, Some(&o.record)).unwrap();
        let (sk, ec) = if k == "r256" { (256, 0) } else { (255, 1) };
        assert!((rp.indexed_chunks, rp.skipped_unchanged_chunks) == (0, 256));
        assert!(
            (
                lm.indexed_chunks,
                lm.skipped_unchanged_chunks,
                ce.1.swap(0, Ordering::SeqCst)
            ) == (1, sk, ec)
                && get(&pk(k), 255) == Some(lr)
        );
    }
    let base_rec = run(&ix, &pol, "r256", true, &cr, None).unwrap().record;
    let max_rec = DocChunkIndexRecord {
        policy_id: "p".repeat(MAX_AUTO_RAG_ID_BYTES),
        bucket: "b".repeat(256),
        object_key: "k".repeat(4096),
        source_etag: Some("e".repeat(1024)),
        source_chunk_hashes: vec!["h".repeat(512)],
        chunk_item_keys: vec![("p".repeat(4096), "s".repeat(4096))],
        ..base_rec.clone()
    };
    let utf8_rec = DocChunkIndexRecord {
        object_key: "한글🚀".into(),
        source_etag: None,
        source_chunk_hashes: vec!["é".repeat(10)],
        chunk_item_keys: vec![("키🚀".into(), chunk_sort_key(0))],
        ..base_rec.clone()
    };
    let empty_rec = DocChunkIndexRecord {
        source_etag: None,
        source_chunk_hashes: vec![],
        chunk_item_keys: vec![],
        ..base_rec.clone()
    };
    let pfx = b"\x01idx";
    use contracts::auto_rag::codec;
    for rec in [&base_rec, &max_rec, &utf8_rec, &empty_rec] {
        let raw = codec::encode_chunk_index(rec).unwrap();
        let tag = codec::encode_chunk_index_with_prefix(rec, pfx).unwrap();
        assert!(raw.capacity() == raw.len() && tag.capacity() == tag.len());
        assert!(tag.starts_with(pfx) && &tag[pfx.len()..] == raw.as_slice());
        assert_eq!(codec::decode_chunk_index(&raw).unwrap(), *rec);
    }
    type Mut = fn(&mut DocChunkIndexRecord);
    let cases: [(&str, Mut); 7] = [
        ("policy_id", |r| {
            (r.policy_id.push('x'), r.bucket.push('x')).0
        }),
        ("bucket", |r| r.bucket.push('x')),
        ("object_key", |r| r.object_key.push('x')),
        ("source_etag", |r| r.source_etag = Some("e".repeat(1025))),
        ("source_chunk_hash", |r| r.source_chunk_hashes[0].push('x')),
        ("chunk_item_pk", |r| r.chunk_item_keys[0].0.push('x')),
        ("chunk_item_sk", |r| r.chunk_item_keys[0].1.push('x')),
    ];
    for (field, mutate) in cases {
        let mut bad = max_rec.clone();
        mutate(&mut bad);
        let err = codec::encode_chunk_index(&bad).unwrap_err();
        assert!(err.to_string().contains(field), "{field}: {err}");
    }
    // A chunk keeps its interior spaces, so this row exceeds the item limit and is invalid:
    // the record error still wins, and neither failure writes anything.
    let (long_etag, alpha) = ("e".repeat(1025), [b"alpha".to_vec()]);
    let huge = [format!("a{}b", " ".repeat(410_000)).into_bytes()];
    for (etag, chunks, want) in [
        (long_etag.as_str(), &alpha, "source_etag"),
        ("e", &huge, "item"),
        (long_etag.as_str(), &huge, "source_etag"),
    ] {
        let ovf = IndexObjectRequest {
            policy: &pol,
            bucket: "docs",
            object_key: "ovf",
            etag: Some(etag),
            content_type: Some("text/plain"),
            payload: b"",
            exact_source_chunks: Some(chunks),
            prev_record: None,
            now_ms: 9,
        };
        let err = ix.index_object(ovf).unwrap_err().to_string();
        assert!(err.contains(want), "{want}: {err}");
        let record = w.get_index_record_for_generation("p1", 0, "docs", "ovf");
        assert!(record.unwrap().is_none() && get(&pk("ovf"), 0).is_none());
        assert!(!w.has_pending_publications(TableId(7)).unwrap());
    }
    // 256 chunk keys spill the stored record. Recover a worker publication that staged it
    // but never committed metadata, then redeliver the same event.
    assert!(del(&pol, "big-del", "r256").succeeded);
    let ev = serde_json::json!({"event_id":"big","kind":"put","bucket":"docs","object_key":"r256","etag":"e","content_type":"text/plain","timestamp_ms":2,"source_chunks":cr});
    let ev: AutoRagObjectEvent = serde_json::from_value(ev).unwrap();
    let stored = || w.get_index_record_for_generation("p1", 0, "docs", "r256");
    let staged =
        lw.stage_backfill_chunk_for_generation(&pol, vec![ev.clone()], TableId(7), 0, false);
    drop(staged.unwrap());
    assert!(stored().unwrap().is_none() && lw.recover_publications(16).unwrap() == 1);
    let mut rec = stored().unwrap().unwrap();
    rec.updated_at_ms = base_rec.updated_at_ms;
    assert_eq!(rec, base_rec);
    let again = lw.process_event_for_policy(&pol, &ev).unwrap().unwrap();
    assert!(again.succeeded && again.skipped_unchanged_chunks == 256);
    // A far-future event pins the clock: a proven replay changes only the stored timestamp.
    let at = |t| AutoRagObjectEvent {
        timestamp_ms: t,
        ..ev.clone()
    };
    let is_at = |w: &AutoRagWorker, updated_at_ms| {
        let rec = w.get_index_record_for_generation("p1", 0, "docs", "r256");
        let base = base_rec.clone();
        let want = codec::encode_chunk_index(&DocChunkIndexRecord {
            updated_at_ms,
            ..base
        });
        codec::encode_chunk_index(&rec.unwrap().unwrap()).unwrap() == want.unwrap()
    };
    let rows = || (0..256).map(|i| get(&pk("r256"), i)).collect::<Vec<_>>();
    let (before, t) = (rows(), 1 << 50);
    pg.5.store(0, Ordering::SeqCst);
    let o = w.process_event_for_policy(&pol, &at(t)).unwrap().unwrap();
    assert!(o.indexed_chunks == 0 && o.skipped_unchanged_chunks == 256 && is_at(&w, t));
    assert!(pg.5.load(Ordering::SeqCst) == 0 && rows() == before);
    let run_in = |g, t| lw.process_event_for_generation(&pol, &at(t), Some(TableId(7)), g, false);
    assert!(run_in(1, t + 1).is_err() && is_at(&w, t));
    // A staged publication makes the next one fail; recovery then commits the staged record.
    let staged =
        lw.stage_backfill_chunk_for_generation(&pol, vec![at(t + 2)], TableId(7), 0, false);
    drop(staged.unwrap());
    assert!(!run_in(0, t + 3).unwrap().succeeded && is_at(&w, t));
    assert!(lw.recover_publications(16).unwrap() == 1 && is_at(&w, t + 2) && rows() == before);
    drop((w, lw, pg, eng));
    let eng = open(Group::open(&[dir.path().join("t.img")]).unwrap());
    let emb = DeterministicV1::from_spec(emb.spec().clone()).unwrap();
    let w = AutoRagWorker::new(eng.clone(), Arc::new(emb));
    let o = w
        .process_event_for_policy(&pol, &at(t + 4))
        .unwrap()
        .unwrap();
    assert!(o.indexed_chunks == 0 && o.skipped_unchanged_chunks == 256 && is_at(&w, t + 4));
    eng.store().flush_delta_overlay().unwrap();
}

#[test]
fn frozen_deterministic_embeddings_and_batch_scratch() {
    let inputs = [
        "",
        "   ... --- \n\t ",
        "a",
        "ab",
        "abc",
        "alpha beta",
        "alpha beta",
        "",
        "alpha beta",
        "ﬁle ² ½ ﬃ ① ＡＢＣ ｶﾀｶﾅ 𝚺",
        "Σ",
        "ΟΣ",
        "ΣΟΦΟΣ",
        "Ο\u{0301}Σ",
        "Σ\u{0301}Α",
        "Α\u{0301}Σ",
        "Σ. Σ",
        "Α\u{0345}Σ",
        "𝚺𝚶𝚽𝚶𝚺",
        "aΣb",
        "Σa",
        "İ ǅ ß straße K",
        "안녕 세계! 🚀 日本語 😀 Café naïve résumé Москва العربية ελληνικά",
        "Mixed Case ASCII With Numbers 12345 And Symbols! @#$%",
    ];
    let mut h = blake3::Hasher::new();
    for seed in [0u64, 42, u64::MAX] {
        for dims in [1usize, 8, 64, 1536] {
            let e =
                DeterministicV1::from_spec(EmbeddingProviderSpec::deterministic("d", dims, seed))
                    .unwrap();
            let batch = e.embed(&inputs).unwrap();
            assert_eq!(batch.len(), inputs.len());
            for (s, v) in inputs.iter().zip(&batch) {
                let one = e.embed(&[*s]).unwrap();
                assert_eq!(
                    one[0].iter().map(|x| x.to_bits()).collect::<Vec<_>>(),
                    v.iter().map(|x| x.to_bits()).collect::<Vec<_>>()
                );
                h.update(&(v.len() as u64).to_le_bytes());
                for &x in v {
                    h.update(&x.to_bits().to_le_bytes());
                }
            }
        }
    }
    let exp = "c0f0d7e6565d879b5f5d14179c1a41d4d54513593b463c740fcee434e92a4616";
    assert_eq!(h.finalize().to_hex().as_str(), exp);
    let mut spec = EmbeddingProviderSpec::deterministic("d", 128, 42);
    spec.max_input_tokens = 4;
    let e = DeterministicV1::from_spec(spec).unwrap();
    assert!(e.embed(&[]).unwrap().is_empty());
    assert!(e.embed(&["ok", "one two three four five six"]).is_err());
    let e = DeterministicV1::from_spec(EmbeddingProviderSpec::deterministic("d", 128, 42)).unwrap();
    for (s, overhead) in [("alpha beta gamma delta", 2), ("Alpha Beta Gamma Delta", 3)] {
        for n in [1usize, 16, 128] {
            let batch = vec![s; n];
            let m = allocation_counter::measure(|| drop(e.embed(&batch).unwrap())).count_total;
            assert_eq!(m - n as u64, overhead, "n={n} s={s}");
        }
    }
}
