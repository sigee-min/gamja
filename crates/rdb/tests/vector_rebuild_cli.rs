#[path = "common/legacy_vector_fixture.rs"]
mod legacy_vector_fixture;

use contracts::{rdb::RdbPort, rdb::RdbSessionContext, table::PlatformTableClient};
use contracts_test_support::MemSlab;
use rdb::{RdbConfig, RdbEngine, SingleStoreRouter, maintenance::vector_key_rebuild::CatalogPin};
use std::{fs, path::Path, process::Command, sync::Arc};
use table::engine::TableEngine;
use volume::{Limits, Store, device::Group};

#[tokio::test]
async fn vector_rebuild_cli_rejects_malformed_args_and_runs_valid_lifecycle() {
    let hash = |p: &Path| blake3::hash(&model::fs::read_bounded(p, 64 << 20).unwrap());
    let dir = |p: &Path| {
        let mut v: Vec<_> = fs::read_dir(p)
            .map(|rd| rd.map(|e| e.unwrap().file_name()).collect())
            .unwrap();
        v.sort();
        v
    };
    let d = tempfile::tempdir().unwrap();
    let out = d.path().join("out");
    fs::create_dir(&out).unwrap();
    let p = ["s", "c", "m", "out/i", "out/d", "out/r", "out/k"].map(|n| d.path().join(n));
    let keys = ["S", "P", "M", "I", "D", "R", "K"];
    let run = |spec: &str, code: i32, needles: &str| {
        let s = spec
            .replace("INV", "inventory --source M --catalog M")
            .replace("C2", "inventory --source D --catalog P")
            .replace(
                "REB",
                "rebuild --source M --catalog M --inventory M --dest D",
            )
            .replace(
                "R2",
                "rebuild --source S --catalog P --inventory I --dest D",
            );
        let args: Vec<String> = s
            .split_whitespace()
            .map(|t| match keys.iter().position(|k| *k == t) {
                Some(i) => p[i].to_str().unwrap().into(),
                None => t.into(),
            })
            .collect();
        let bin = env!("CARGO_BIN_EXE_rdb_vector_key_rebuild");
        let res = Command::new(bin).args(&args).output().unwrap();
        let err = String::from_utf8_lossy(&res.stderr);
        assert_eq!(res.status.code(), Some(code), "{spec} stderr={err}");
        assert!(code == 0 || res.stdout.is_empty(), "{spec}");
        assert!(needles.split(',').all(|n| err.contains(n)), "{spec} {err}");
    };
    for (spec, code, needles) in [
        ("INV --mod certified", 3, "unknown flag: --mod"),
        ("INV --mode", 3, "value for flag --mode"),
        ("INV --mode bogus", 3, "--mode value: bogus"),
        ("INV --report", 3, "value for flag --report"),
        ("inventory --source --catalog M", 3, "(got --catalog)"),
        ("INV --source", 3, "duplicate flag --source"),
        ("INV --dest", 3, "--dest is not valid"),
        ("INV extra --mod", 3, "argument: extra"),
        ("inventory --catalog M", 2, "required flag --source"),
        ("inventory --mode x", 2, "required flag --source"),
        ("REB --dest M", 3, "duplicate flag --dest"),
        ("REB --report", 3, "value for flag --report"),
        ("REB --capacity-bytes", 3, "for flag --capacity"),
        ("REB --capacity-bytes abc", 3, "bytes: abc"),
        (
            "REB --capacity-bytes 18446744073709551616",
            3,
            "bytes: 1844",
        ),
        ("rebuild --capacity-bytes x", 2, "flag --source"),
        ("REB --mode x", 3, "--mode is not valid"),
        ("verify", 2, "required flag --dest"),
        ("verify --dest M --report", 3, "--report is not valid"),
        ("verify --dest M --source M", 3, "--source is not valid"),
        ("help extra", 3, "argument: extra"),
    ] {
        run(spec, code, needles);
    }
    assert!(dir(&out).is_empty());
    run("--help", 0, "");
    let s = RdbSessionContext::default();
    let slab = Arc::new(MemSlab::default());
    let open = |g| {
        let s = Arc::new(Store::new(g, Limits::default()).unwrap());
        let t = Arc::new(TableEngine::new(s.clone(), slab.clone()));
        let l = PlatformTableClient::new(t.clone(), t);
        let r = Arc::new(SingleStoreRouter::new(s.clone()));
        let e = RdbEngine::open(r, slab.clone(), l, None, RdbConfig::default()).unwrap();
        (s, e)
    };
    let (store, eng) = open(Group::create_image(&p[0], 32 << 20).unwrap());
    let ddl = "CREATE TABLE vp (v vector(1) PRIMARY KEY)";
    eng.execute_statement(&s, ddl, &[]).await.unwrap();
    let ins = "INSERT INTO vp VALUES ('[-0.0]')";
    eng.execute_statement(&s, ins, &[]).await.unwrap();
    let pin = CatalogPin::capture(eng.catalog(), &s.cluster).unwrap();
    legacy_vector_fixture::rekey_store_to_legacy(&store, &pin, slab.as_ref());
    pin.write_to_file(&p[1]).unwrap();
    drop((eng, store));
    run("inventory --report I --catalog P --source S", 0, "");
    let pre = (hash(&p[0]), hash(&p[1]), hash(&p[3]), dir(&out));
    for spec in ["R2 --dest M", "R2 --report", "R2 --capacity-bytes"] {
        run(spec, 3, "");
        assert_eq!((hash(&p[0]), hash(&p[1]), hash(&p[3]), dir(&out)), pre);
    }
    let permuted = "rebuild --capacity-bytes 33554432 --dest D --report R --inventory I";
    run(&format!("{permuted} --catalog P --source S"), 0, "");
    run("C2 --mode certified --report K", 0, "");
    run("verify --catalog P --dest D", 0, "");
    let h_cert = hash(&p[6]);
    run("C2 --mod certified --report K", 3, "--mod");
    run("verify --dest D --catalog P --report M", 3, "--report");
    assert!(hash(&p[6]) == h_cert && !p[2].exists() && hash(&p[0]) == pre.0);
    let h_d = hash(&p[4]);
    let (st, e) = open(Group::open(&[p[0].clone()]).unwrap());
    let q = "CREATE INDEX i ON vp USING hnsw(v vector_l2_ops)";
    e.execute_statement(&s, q, &[]).await.unwrap();
    let bad = CatalogPin::capture(e.catalog(), &s.cluster).unwrap();
    bad.write_to_file(&p[2]).unwrap();
    drop((e, st));
    let w = format!("({}, {})", pin.databases[0].db_id, bad.indexes[0].index_oid);
    run("verify --dest D --catalog M", 10, &w);
    assert_eq!(hash(&p[4]), h_d);
}
