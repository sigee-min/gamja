use super::*;
use contracts::files::{FileKind, FileSetAttributes};

use volume::Limits;

#[test]
fn cold_files_move_preserves_inode_slots_and_receipts_across_interruption() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let a = dir.path().join("files-a");
    let b = dir.path().join("files-b");
    let source = Pool::create_image(&a, 128 << 20, Limits::default())?;
    let target = Pool::create_image(&b, 128 << 20, Limits::default())?;
    let dataset = DatasetId(7);
    let files = source.filesystem(dataset, true)?;
    let identity = filesystem::read_export_identity(
        &volume::kv::Database::raw(source.raw_store(), &namespace(dataset))?,
        dataset,
    )?;
    let inode = files.create_node(
        1,
        "original",
        FileKind::File,
        &FileSetAttributes {
            uid: Some(101),
            mode: Some(0o640),
            ..Default::default()
        },
        None,
    )?;
    files.link(inode, 1, "alias")?;
    let offset = 2 * filesystem::BLOCK_BYTES as u64;
    files.write(inode, offset, b"durable sparse payload")?;
    drop(files);

    let mut calls = 0;
    let stopped = source.move_files(&target, dataset, || {
        calls += 1;
        if calls == 2 {
            return Err(Error::conflict("stop before publication"));
        }
        Ok(())
    });
    assert!(
        matches!(stopped, Err(Error::Conflict(message)) if message == "stop before publication")
    );
    assert!(source.filesystem(dataset, false).is_err());
    assert!(target.filesystem(dataset, true).is_err());
    drop((source, target));

    let source = Pool::open(&[a], Limits::default())?;
    let target = Pool::open(&[b], Limits::default())?;
    source.move_cow_files_to(&target, dataset)?;
    let actual = filesystem::read_export_identity(
        &volume::kv::Database::raw(target.raw_store(), &namespace(dataset))?,
        dataset,
    )?;
    assert_eq!(actual, identity);
    let files = target.filesystem(dataset, false)?;
    assert_eq!(files.lookup(1, "alias")?, inode);
    assert_eq!(files.lookup(1, "original")?, inode);
    let mut bytes = [0; 22];
    assert_eq!(files.read(inode, offset, &mut bytes)?, bytes.len());
    assert_eq!(&bytes, b"durable sparse payload");
    files.read(inode, 0, &mut bytes)?;
    assert_eq!(bytes, [0; 22]);
    files.write(inode, offset, b"updated after cutover")?;
    source.move_cow_files_to(&target, dataset)?;
    assert!(source.filesystem(dataset, false).is_err());
    Ok(())
}
