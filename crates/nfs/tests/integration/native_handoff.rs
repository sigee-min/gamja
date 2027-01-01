use crate::support::*;
use contracts::files::FileKind;
use nfs::{Config, filesystem::FileSystem, wire};
use nfs_v4::{ArgOp, ResOpData};
use std::sync::Arc;

fn fs_with_file() -> Arc<RealNfsFs> {
    let fs = Arc::new(RealNfsFs::new());
    fs.create(1, "file", FileKind::File, &Default::default(), None)
        .unwrap();
    fs
}

#[test]
fn crash_restart_invalidates_stateids_and_changes_the_write_verifier() {
    let fs = fs_with_file();
    let cfg = Config::with_tables(mem_tables());
    let old = start_srv(fs.clone(), cfg.clone());
    let mut c = Client::connect(old.local_addr());
    let (root, id) = (c.root(), c.identity(b"crash-client"));
    let (file, st) = open_existing(&mut c, &root, id, "file", b"owner");
    let commit = ArgOp::Commit {
        offset: 0,
        count: 0,
    };
    let ResOpData::CommitVerf(old_v) = c.fh(&file, commit.clone()).results[1].data else {
        panic!()
    };
    drop(c);
    old.shutdown().unwrap();

    let new = start_srv(fs, cfg);
    let mut c = Client::connect(new.local_addr());
    assert_eq!(c.root(), root);
    assert_eq!(c.fh(&file, op_read(st, 0, 1)).status, wire::STALE_STATEID);
    assert!(matches!(c.fh(&file, commit).results[1].data, ResOpData::CommitVerf(v) if v != old_v));
    drop(c);
    new.shutdown().unwrap();
}
