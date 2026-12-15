use super::*;
use crate::test_support::{K4TableCluster, assert_zero_residual_storage, get, simple_schema};
use contracts::slab::SlabPort;
use contracts::table::{
    AttributeValue as V, KeyScalar, MAX_ITEM_BYTES, PlatformService, TableOwnership, TablePort,
};
use std::cell::Cell;

thread_local! {
    pub(super) static VISITS: Cell<usize> = const { Cell::new(0) };
}

const USER: TableId = TableId(1);
const PLATFORM: TableId = TableId(2);

fn put(pk: &str, bytes: usize) -> BatchWriteOp {
    BatchWriteOp::Put(Item::from([
        ("pk".into(), V::S(pk.into())),
        ("data".into(), V::L(vec![V::B(vec![1; bytes])])),
    ]))
}

fn request(user: Vec<BatchWriteOp>, platform: Vec<BatchWriteOp>) -> BatchWriteReq {
    BatchWriteReq {
        tables: vec![
            BatchWriteTableOps {
                table_id: USER,
                ops: user,
            },
            BatchWriteTableOps {
                table_id: PLATFORM,
                ops: platform,
            },
        ],
    }
}

fn measured_write(engine: &TableEngine, req: &BatchWriteReq, expected: usize) -> Result<()> {
    VISITS.set(0);
    assert!(engine.batch_write(req)?.unprocessed.is_empty());
    assert_eq!(VISITS.get(), expected);
    Ok(())
}

fn check_rows(engine: &TableEngine, req: &BatchWriteReq) -> Result<()> {
    for entry in &req.tables {
        let schema = engine.get_table_schema(entry.table_id)?;
        for op in &entry.ops {
            let (key, item) = resolve_batch_op(op, &schema.key_schema)?;
            assert_eq!(
                get(engine, entry.table_id, key.into_owned(), true)?.as_ref(),
                item
            );
        }
    }
    Ok(())
}

#[test]
fn validation_visit_benchmark_and_k4_recovery() -> Result<()> {
    let mut cluster = K4TableCluster::new("batch-validation")?;
    assert!(cluster.shard_count() >= 4);
    let user = simple_schema(USER, "batch-user", "pk", false);
    let mut platform = simple_schema(PLATFORM, "_gamja.s3.batch_validation", "pk", false);
    platform.ownership = TableOwnership::PlatformManaged {
        service: PlatformService::S3,
    };
    for engine in &cluster.primary_engines {
        engine.create_table(&user)?;
        engine.create_table(&platform)?;
    }
    let full = request(
        (0..25)
            .map(|i| put(&format!("row-{i}"), MAX_ITEM_BYTES - 64))
            .collect(),
        vec![],
    );
    full.validate()?;
    assert!(request(vec![], vec![]).validate_structure().is_err());
    assert!(
        request(vec![put("tiny", 1); 26], vec![])
            .validate_structure()
            .is_err()
    );
    measured_write(&cluster.primary_engines[0], &full, 25)?;
    let mut mixed = request(vec![put("small", 1)], vec![put("big", MAX_ITEM_BYTES + 1)]);
    assert!(mixed.validate().is_err());
    mixed.validate_with_limit(platform.max_item_bytes())?;
    // A retry must reject a put if the table now has a tighter ceiling.
    assert!(matches!(
        validate_batch_op(
            &mixed.tables[1].ops[0],
            user.max_item_bytes(),
            Some(platform.max_item_bytes())
        ),
        Err(Error::InvalidArgument(_))
    ));
    for round in 0..3 {
        let previous = mixed.clone();
        mixed.tables[0].ops[0] = put("small", round + 2);
        for (shard, engine) in cluster.primary_engines.iter().enumerate() {
            let follower = &cluster.follower_engines[shard];
            if round > 0 {
                check_rows(engine, &previous)?;
                check_rows(follower, &previous)?;
            }
            for bad in [
                put("large", MAX_ITEM_BYTES + 1),
                BatchWriteOp::Put(Item::new()),
                BatchWriteOp::Delete(TableKey {
                    pk: KeyScalar::Number("invalid".into()),
                    sk: None,
                }),
                put("first", 1),
            ] {
                let invalid = request(
                    vec![put("first", 1), bad],
                    vec![put("valid", MAX_ITEM_BYTES + 1)],
                );
                let result = engine.batch_write(&invalid);
                assert!(
                    matches!(result, Err(Error::InvalidArgument(_))),
                    "unexpected result {result:?}"
                );
            }
            for replica in [engine, follower] {
                for pk in ["first", "valid"] {
                    let id = if pk == "first" { USER } else { PLATFORM };
                    assert!(
                        get(
                            replica,
                            id,
                            TableKey {
                                pk: KeyScalar::String(pk.into()),
                                sk: None
                            },
                            true
                        )?
                        .is_none()
                    );
                }
            }
            assert!(matches!(
                follower.batch_write(&mixed),
                Err(Error::Conflict(_))
            ));
            measured_write(engine, &mixed, 2)?;
            check_rows(engine, &mixed)?;
            check_rows(follower, &mixed)?;
        }
        if round == 0 {
            cluster.promote();
        } else {
            cluster.restart();
        }
    }
    check_rows(&cluster.primary_engines[0], &full)?;
    check_rows(&cluster.follower_engines[0], &full)?;
    for engine in &cluster.primary_engines {
        engine.delete_table(USER)?;
        engine.delete_table(PLATFORM)?;
    }
    let _ = cluster.slab.seal_active_slab()?;
    let _ = cluster.slab.compact()?;
    for stores in [&cluster.primary_stores, &cluster.follower_stores] {
        assert_zero_residual_storage(stores, &[USER, PLATFORM], &cluster.slab)?;
    }
    Ok(())
}
