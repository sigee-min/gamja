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
        assert!(needles.split(',').all(|n| err.contains(n)), "{spec} {err}");
    };
    for (spec, code, needles) in [
        ("INV --mod certified", 3, "--mod"),
        ("INV --mode", 3, "--mode"),
        ("INV --mode bogus", 3, "--mode"),
        ("INV --report", 3, "--report"),
        ("inventory --source --catalog M", 3, "--source,--catalog"),
        ("INV --source M", 3, "--source"),
        ("INV --dest D", 3, "--dest"),
        ("INV extra", 3, "extra"),
        ("inventory --catalog M", 2, "--source"),
        ("REB --dest M", 3, "--dest"),
        ("REB --report", 3, "--report"),
        ("REB --capacity-bytes", 3, "--capacity-bytes"),
        ("REB --capacity-bytes abc", 3, "--capacity-bytes"),
        ("REB --mode certified", 3, "--mode"),
        ("verify --dest M --catalog M --report R", 3, "--report"),
        ("verify --dest M --source M --catalog M", 3, "--source"),
        ("help extra", 3, "extra"),
    ] {
        run(spec, code, needles);
    }
    assert!(dir(&out).is_empty());
    run("--help", 0, "");
    let s = RdbSessionContext::default();
    let grp = Group::create_image(&p[0], 32 << 20).unwrap();
    let store = Arc::new(Store::new(grp, Limits::default()).unwrap());
    let slab = Arc::new(MemSlab::default());
    let tbl = Arc::new(TableEngine::new(store.clone(), slab.clone()));
    let plat = PlatformTableClient::new(tbl.clone(), tbl);
    let rtr = Arc::new(SingleStoreRouter::new(store.clone()));
    let eng = RdbEngine::open(rtr, slab.clone(), plat, None, RdbConfig::default()).unwrap();
    let ddl = "CREATE TABLE vp (v vector(1) PRIMARY KEY)";
    eng.execute_statement(&s, ddl, &[]).await.unwrap();
    let ins = "INSERT INTO vp VALUES ('[-0.0]')";
    eng.execute_statement(&s, ins, &[]).await.unwrap();
    let pin = CatalogPin::capture(eng.catalog(), &s.cluster).unwrap();
    legacy_vector_fixture::rekey_store_to_legacy(&store, &pin, slab.as_ref());
    pin.write_to_file(&p[1]).unwrap();
    drop((eng, store));
    run("inventory --source S --catalog P --report I", 0, "");
    let pre = (hash(&p[0]), hash(&p[1]), hash(&p[3]), dir(&out));
    for spec in ["R2 --dest M", "R2 --report", "R2 --capacity-bytes"] {
        run(spec, 3, "");
        assert_eq!((hash(&p[0]), hash(&p[1]), hash(&p[3]), dir(&out)), pre);
    }
    run("R2 --report R --capacity-bytes 33554432", 0, "");
    run("C2 --mode certified --report K", 0, "");
    run("verify --dest D --catalog P", 0, "");
    let h_cert = hash(&p[6]);
    run("C2 --mod certified --report K", 3, "--mod");
    run("verify --dest D --catalog P --report M", 3, "--report");
    assert!(hash(&p[6]) == h_cert && !p[2].exists() && hash(&p[0]) == pre.0);
    let bin = env!("CARGO_BIN_EXE_rdb_vector_key_rebuild");
    let mut bad_pin = pin.clone();
    let (db_id, t) = (bad_pin.databases[0].db_id, &bad_pin.tables[0]);
    bad_pin.indexes.push(rdb::catalog::IndexMeta {
        index_oid: 9999,
        db_id,
        schema_name: t.schema_name.clone(),
        table_oid: t.table_oid,
        table_name: t.name.clone(),
        name: "idx_m".into(),
        unique: false,
        method: rdb::catalog::IndexMethod::Hnsw,
        columns: vec!["v".into()],
        vector_op_class: Some(rdb::catalog::VectorOpClass::L2),
        created_at_ms: 0,
    });
    let (bad_cat, d_pre) = (d.path().join("out/c2"), hash(&p[4]));
    bad_pin.write_to_file(&bad_cat).unwrap();
    let args = [
        "verify",
        "--dest",
        p[4].to_str().unwrap(),
        "--catalog",
        bad_cat.to_str().unwrap(),
    ];
    let out = Command::new(bin).args(args).output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.code() == Some(10)
            && out.stdout.is_empty()
            && err.contains(&format!("({db_id}, 9999)"))
            && hash(&p[4]) == d_pre,
        "{err}"
    );
}
