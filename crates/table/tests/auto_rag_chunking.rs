use contracts::{auto_rag::*, embedding::EmbeddingProviderSpec, table::*};
use std::sync::Arc;
use table::auto_rag::{
    AutoRagIndexer, ContentFormat as F, DeterministicV1, Embedder, IndexObjectRequest,
    chunk_sort_key, chunk_text, ensure_rag_table, object_partition_key,
};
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
    let grp = Group::create_image(dir.path().join("t.img"), 64 << 20).unwrap();
    let store = Arc::new(Store::new(grp, Default::default()).unwrap());
    let bc = store.block_container();
    let slab = replication::slab::SlabFabric::open_embedded_container(bc, Some(store.clone()));
    let eng = table::engine::TableEngine::new(store, Arc::new(slab.unwrap()));
    let mut pol: AutoRagPolicy = serde_json::from_str(r#"{"policy_id":"p1","source_bucket":"docs","target_table":"rag.docs","vector_index_name":"vec","chunk_tokens":16,"chunk_overlap":4,"sparse_bm25":false,"provider_dims":8,"provider_id":"det","max_object_bytes":1048576,"enabled":true,"created_at_ms":0,"updated_at_ms":0}"#).unwrap();
    pol.binding = Some(PolicyBinding::new(PolicyOwner::Operator).unwrap());
    ensure_rag_table(&eng, TableId(7), &pol, "root").unwrap();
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
    let pk = object_partition_key("docs", "g.md");
    for c in &exp {
        let sk = chunk_sort_key(c.index);
        let j = format!(
            r#"{{"table_id":7,"key":{{"pk":{{"String":"{pk}"}},"sk":{{"String":"{sk}"}}}},"consistent_read":true,"projection_expr":null,"expr_attr_names":{{}}}}"#
        );
        let get: GetItemReq = serde_json::from_str(&j).unwrap();
        let item = eng.get_item_branch(&get, None).unwrap().item.unwrap();
        assert_eq!(item.get("body"), Some(&AttributeValue::S(c.text.clone())));
    }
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
