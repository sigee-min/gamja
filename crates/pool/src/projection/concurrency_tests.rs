//! Regression coverage for #993: overlay mutations through independent `ProjectionStore`
//! handles of the same projection serialize on the branch's canonical mutation section.

use super::{ProjectionStore, keys};
use crate::{Pool, branch::BranchOverlayView};
use contracts::{
    branch::BranchId,
    files::FilesError,
    unified_view::{
        CreateProjectionReq, MountProjectionSpec, ProjectionActor, ProjectionId, ProjectionMode,
        ProjectionPort, ProjectionRbacScope, ProjectionSource,
    },
};
use model::{Error, Result};
use std::{
    collections::HashSet,
    sync::{Arc, Barrier, mpsc},
    thread,
};
use volume::Limits;

const THREADS: usize = 4;
const CREATES_PER_THREAD: usize = 16;
const BLOCK: usize = 4096;

fn mount(id: &str, branch: &BranchId) -> CreateProjectionReq {
    CreateProjectionReq::new(MountProjectionSpec {
        projection_id: ProjectionId::parse(id).unwrap(),
        export_path: format!("/{id}"),
        source: ProjectionSource::S3Bucket {
            bucket: "b".into(),
            prefix: String::new(),
        },
        mode: ProjectionMode::CowBranchOverlay {
            branch_id: branch.clone(),
        },
        rbac: ProjectionRbacScope {
            owner_principal: "alice".into(),
            allowed_principals: Vec::new(),
            allow_read_roles: Vec::new(),
            allow_write_roles: Vec::new(),
            read_only_for_non_owners: true,
        },
        entries: Vec::new(),
    })
}

fn alice() -> ProjectionActor<'static> {
    ProjectionActor::new("alice", &[])
}

fn mount_incarnation(pool: &Pool, pid: &ProjectionId) -> Result<u128> {
    let (_, mounted, _) = pool
        .projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02())
        .read_projection(pid)?;
    Ok(mounted.incarnation)
}

fn next_inode_counter(pool: &Pool, branch: &BranchId, pid: &ProjectionId) -> Result<u64> {
    let inc = mount_incarnation(pool, pid)?;
    let view = BranchOverlayView::open(
        pool.raw_store(),
        branch,
        None,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    )?;
    let raw = view
        .get(&keys::proj_next_inode_key(pid, inc))?
        .ok_or(Error::NotFound)?;
    super::overlay::decode_inode_id(&raw)
}

fn block_bytes(index: usize) -> Vec<u8> {
    vec![b'a' + u8::try_from(index % 26).unwrap(); BLOCK]
}

/// Two independent handles race creates and disjoint writes; every create gets a unique inode,
/// the ID counter advances exactly once per create, and every disjoint write survives reopen.
#[test]
fn independent_handles_create_unique_ids_and_keep_disjoint_writes_across_reopen() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("race.img");
    let branch = BranchId::parse("race-cow")?;
    let pid = ProjectionId::parse("race-proj")?;
    let total = THREADS * CREATES_PER_THREAD;
    let (file_inode, created) = {
        let pool = Pool::create_image(&img, 128 << 20, Limits::default())?;
        let handles: [ProjectionStore; 2] = [
            pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02()),
            pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02()),
        ];
        handles[0].create_projection(&mount("race-proj", &branch))?;
        let file = handles[1].create_overlay_file(&pid, 1, "shared.bin", 0o644, "alice", &[])?;
        let counter_before = next_inode_counter(&pool, &branch, &pid)?;

        let barrier = Barrier::new(THREADS);
        let created = thread::scope(|scope| -> Result<Vec<u64>> {
            let workers: Vec<_> = (0..THREADS)
                .map(|t| {
                    let (handle, barrier, pid) = (&handles[t % 2], &barrier, &pid);
                    scope.spawn(move || -> Result<Vec<u64>> {
                        barrier.wait();
                        let mut ids = Vec::with_capacity(CREATES_PER_THREAD);
                        for i in 0..CREATES_PER_THREAD {
                            let name = format!("f-{t}-{i}");
                            ids.push(
                                handle
                                    .create_overlay_file(pid, 1, &name, 0o644, "alice", &[])?
                                    .inode,
                            );
                            let block = t * CREATES_PER_THREAD + i;
                            let offset = u64::try_from(block * BLOCK).unwrap();
                            let written = handle.write_overlay(
                                pid,
                                file.inode,
                                offset,
                                &block_bytes(block),
                                alice(),
                            )?;
                            assert_eq!(written, BLOCK as u64);
                        }
                        Ok(ids)
                    })
                })
                .collect();
            let mut all = Vec::with_capacity(total);
            for worker in workers {
                all.extend(worker.join().expect("worker panicked")?);
            }
            Ok(all)
        })?;
        let unique: HashSet<u64> = created.iter().copied().collect();
        assert_eq!(unique.len(), total, "duplicate inode ids: {created:?}");
        assert_eq!(
            next_inode_counter(&pool, &branch, &pid)?,
            counter_before + total as u64
        );
        (file.inode, created)
    };

    let pool = Pool::open(std::slice::from_ref(&img), Limits::default())?;
    let proj = pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02());
    for t in 0..THREADS {
        for i in 0..CREATES_PER_THREAD {
            let node = proj.lookup(&pid, 1, &format!("f-{t}-{i}"), "alice", &[])?;
            assert_eq!(node.inode, created[t * CREATES_PER_THREAD + i]);
        }
    }
    assert_eq!(proj.readdir(&pid, 1, "alice", &[])?.len(), total + 1);
    let mut out = Vec::new();
    let len = u64::try_from(total * BLOCK).unwrap();
    assert_eq!(
        proj.read_range(&pid, file_inode, 0, len, alice(), &mut out)?,
        len
    );
    for block in 0..total {
        assert_eq!(
            &out[block * BLOCK..(block + 1) * BLOCK],
            block_bytes(block).as_slice(),
            "lost disjoint write for block {block}"
        );
    }
    Ok(())
}

/// Deterministic interleaving: while another writer holds the branch mutation section and
/// publishes an inode reservation, a create through a different handle must wait and then
/// allocate past it instead of reusing the stale counter value.
#[test]
fn create_waits_for_branch_mutation_section_and_never_reuses_reserved_id() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(dir.path().join("order.img"), 64 << 20, Limits::default())?;
    let branch = BranchId::parse("order-cow")?;
    let pid = ProjectionId::parse("order-proj")?;
    pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02())
        .create_projection(&mount("order-proj", &branch))?;
    let contender = pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02());

    let view = BranchOverlayView::open(
        pool.raw_store(),
        &branch,
        None,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    )?;
    let inc = mount_incarnation(&pool, &pid)?;
    let nkey = keys::proj_next_inode_key(&pid, inc);
    let reserved = next_inode_counter(&pool, &branch, &pid)?;
    let (started_tx, started_rx) = mpsc::channel();
    let created = thread::scope(|scope| -> Result<u64> {
        // Acquire inside the scope callback so early `?` returns or unwinds drop the guard
        // before `thread::scope` joins the contending worker.
        let mutation = view.begin_mutation();
        let worker = scope.spawn(|| -> Result<u64> {
            started_tx.send(()).expect("test receiver alive");
            Ok(contender
                .create_overlay_file(&pid, 1, "late.txt", 0o644, "alice", &[])?
                .inode)
        });
        started_rx.recv().expect("worker started");
        let after = (reserved + 1).to_be_bytes();
        mutation.write_batch(&[volume::KvOp::Put(nkey.as_slice(), after.as_slice())])?;
        drop(mutation);
        worker.join().expect("worker panicked")
    })?;
    assert_eq!(created, reserved + 1, "create reused a reserved inode id");
    assert_eq!(next_inode_counter(&pool, &branch, &pid)?, reserved + 2);

    // Failure path: a same-name create through another handle observes the published dentry.
    let duplicate = pool
        .projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02())
        .create_overlay_file(&pid, 1, "late.txt", 0o644, "alice", &[])
        .expect_err("duplicate create must fail");
    assert_eq!(FilesError::from(duplicate), FilesError::Exists);
    assert_eq!(next_inode_counter(&pool, &branch, &pid)?, reserved + 2);
    Ok(())
}

/// Same-name creates racing through independent handles: exactly one wins and the counter
/// advances exactly once.
#[test]
fn racing_same_name_creates_through_independent_handles_admit_exactly_one() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(dir.path().join("dup.img"), 64 << 20, Limits::default())?;
    let branch = BranchId::parse("dup-cow")?;
    let pid = ProjectionId::parse("dup-proj")?;
    pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02())
        .create_projection(&mount("dup-proj", &branch))?;
    let before = next_inode_counter(&pool, &branch, &pid)?;
    let handles: Vec<ProjectionStore> = (0..THREADS)
        .map(|_| pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02()))
        .collect();
    let barrier = Arc::new(Barrier::new(THREADS));
    let outcomes = thread::scope(|scope| {
        let workers: Vec<_> = handles
            .iter()
            .map(|handle| {
                let (barrier, pid) = (Arc::clone(&barrier), &pid);
                scope.spawn(move || {
                    barrier.wait();
                    handle.mkdir_overlay(pid, 1, "same", 0o755, "alice", &[])
                })
            })
            .collect();
        workers
            .into_iter()
            .map(|w| w.join().expect("worker panicked"))
            .collect::<Vec<_>>()
    });
    assert_eq!(outcomes.iter().filter(|r| r.is_ok()).count(), 1);
    for outcome in outcomes {
        if let Err(err) = outcome {
            assert_eq!(FilesError::from(err), FilesError::Exists);
        }
    }
    assert_eq!(next_inode_counter(&pool, &branch, &pid)?, before + 1);
    Ok(())
}
