use super::platform_id_tests::{Node, StubController, ensure};
use contracts::table::{
    EmbeddedTableIdCatalog, EnsurePlatformTablesRequest, PlatformTableEnsurePort,
    TableIdAuthorityPort,
    platform_specs::{SQS_QUEUES_TABLE, sqs_queues_spec},
};
use model::{Error, Result};
use std::sync::Arc;
use tempfile::TempDir;

fn stub(ctrl: &Arc<StubController>) -> Arc<dyn TableIdAuthorityPort> {
    Arc::clone(ctrl) as Arc<dyn TableIdAuthorityPort>
}

/// Pre-upgrade local table A (and C) must be bound before an ensure that names only missing
/// table B allocates, so B can never take A's id.
#[test]
fn ensure_of_missing_table_adopts_every_local_platform_table_first() -> Result<()> {
    let dir = TempDir::new()?;
    let held = {
        let node = Node::open(dir.path())?;
        let tables = node.tables(Arc::new(EmbeddedTableIdCatalog));
        ensure(&tables, &["_gamja.sqs.attrs", "_gamja.sqs.inbox"])?
    };
    let ctrl = Arc::new(StubController::default());
    let node = Node::open(dir.path())?;
    let tables = node.tables(stub(&ctrl));
    let (b, created) = ensure(&tables, &["_gamja.sqs.outbox"])?[0];
    assert!(created);
    assert_eq!(ctrl.holder(held[0].0).as_deref(), Some("_gamja.sqs.attrs"));
    assert_eq!(ctrl.holder(held[1].0).as_deref(), Some("_gamja.sqs.inbox"));
    assert!(held.iter().all(|(id, _)| b > *id), "{b} vs {held:?}");
    assert_eq!(tables.list_tables()?.len(), 3);
    Ok(())
}

/// A fenced shard could hide a platform table or its id: ensure fails closed without allocating
/// (no binding, no local create), and recovers with the held id once every shard is back.
#[test]
fn ensure_fails_closed_while_any_shard_is_unhealthy() -> Result<()> {
    let dir = TempDir::new()?;
    let a = {
        let node = Node::open(dir.path())?;
        let tables = node.tables(Arc::new(EmbeddedTableIdCatalog));
        ensure(&tables, &["_gamja.sqs.attrs"])?[0].0
    };
    let ctrl = Arc::new(StubController::default());
    {
        let node = Node::open(dir.path())?;
        let tables = node.tables(stub(&ctrl));
        assert!(tables.shard_for_table(a)?.fence("test: hidden shard"));
        assert!(ensure(&tables, &["_gamja.sqs.attrs"]).is_err());
        assert!(ensure(&tables, &["_gamja.sqs.inbox"]).is_err());
        assert!(
            ctrl.bindings.lock().is_empty(),
            "allocated while a shard was hidden"
        );
    }
    let node = Node::open(dir.path())?;
    let tables = node.tables(stub(&ctrl));
    assert_eq!(ensure(&tables, &["_gamja.sqs.attrs"])?, vec![(a, false)]);
    let (b, _) = ensure(&tables, &["_gamja.sqs.inbox"])?[0];
    assert!(b > a);
    assert_eq!(tables.list_tables()?.len(), 2);
    Ok(())
}

#[test]
fn drift_rejected_before_adoption_leaves_local_binding_intact() -> Result<()> {
    let dir = TempDir::new()?;
    let ctrl = Arc::new(StubController::default());
    let schema = {
        let node = Node::open(dir.path())?;
        let tables = node.tables(Arc::new(EmbeddedTableIdCatalog));
        let id = ensure(&tables, &[SQS_QUEUES_TABLE])?[0].0;
        tables.get_table_schema(id)?
    };
    let node = Node::open(dir.path())?;
    let tables = node.tables(stub(&ctrl));
    let req = EnsurePlatformTablesRequest {
        tables: vec![sqs_queues_spec()],
    };
    assert!(matches!(
        tables.ensure_platform_tables(&req),
        Err(Error::Conflict(_))
    ));
    assert!(ctrl.bindings.lock().is_empty());
    assert_eq!(tables.get_table_schema(schema.id)?, schema);
    ensure(&tables, &["_gamja.sqs.inbox"])?;
    assert_eq!(
        ctrl.bindings.lock()[SQS_QUEUES_TABLE].key_schema(),
        &schema.key_schema
    );
    assert_eq!(
        ensure(&tables, &[SQS_QUEUES_TABLE])?,
        vec![(schema.id, false)]
    );
    Ok(())
}
