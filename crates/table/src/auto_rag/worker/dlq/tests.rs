use super::*;
use crate::{
    auto_rag::ReplayDlqReport,
    test_support::{K4TableCluster, slab_live_extent_count},
};
use contracts::auto_rag::{
    AUTO_RAG_DLQ_PREFIX, AutoRagEventKind, AutoRagObjectEvent, CreateAutoRagPolicyReq,
    DLQ_PAGE_SIZE,
};
use std::sync::Barrier;

fn admit(
    worker: &AutoRagWorker,
    policy: &AutoRagPolicy,
    event: &AutoRagObjectEvent,
) -> Result<String> {
    Ok(worker
        .record_policy_failure(policy, event, &Error::backend_message("offline"))?
        .dlq_entry_id
        .expect("failed delivery"))
}

fn check(worker: &AutoRagWorker, policy_id: &str, pending: u64, failures: u64) -> Result<()> {
    let page = worker.list_dlq(Some(policy_id), DLQ_PAGE_SIZE, None)?;
    let stats = worker.stats(policy_id)?;
    assert_eq!(page.entries.len() as u64, pending);
    assert_eq!((stats.dlq_count, stats.failed_events), (pending, failures));
    Ok(())
}

#[test]
fn pending_identity_survives_concurrent_delivery_restart_and_promotion() -> Result<()> {
    let mut cluster = K4TableCluster::new("dlq-identity")?;
    assert!(cluster.shard_count() >= 4);
    let mut policy = CreateAutoRagPolicyReq {
        policy_id: "lichen-census".into(),
        source_bucket: "herbarium".into(),
        prefix_filter: String::new(),
        target_table: "specimen_archive".into(),
        vector_index_name: None,
        sparse_index_name: None,
        chunk_tokens: 64,
        chunk_overlap: 8,
        sparse_bm25: true,
        provider_id: None,
        max_object_bytes: 4 << 20,
        enabled: true,
    }
    .into_policy(17)?;
    policy.binding = Some(contracts::auto_rag::PolicyBinding::new(
        contracts::auto_rag::PolicyOwner::Operator,
    )?);
    let pid = &policy.policy_id;
    let event = AutoRagObjectEvent {
        event_id: "rural-survey-78".into(),
        kind: AutoRagEventKind::Delete,
        bucket: policy.source_bucket.clone(),
        object_key: "transect/zeta.md".into(),
        etag: None,
        content_type: None,
        timestamp_ms: 19,
        payload: Some(vec![37; 256 * 1024]),
        source_chunks: None,
    };
    let mut ids = Vec::new();
    for engine in &cluster.primary_engines {
        let first = AutoRagWorker::zero_egress(engine.clone());
        let second = AutoRagWorker::zero_egress(engine.clone());
        first.upsert_policy(&policy)?;
        let barrier = Barrier::new(2);
        let deliver = |worker: &AutoRagWorker| {
            barrier.wait();
            admit(worker, &policy, &event)
        };
        let id = std::thread::scope(|scope| -> Result<_> {
            let other = scope.spawn(|| deliver(&second));
            let id = deliver(&first)?;
            assert_eq!(other.join().unwrap()?, id);
            Ok(id)
        })?;
        ids.push(id);
        check(&first, pid, 1, 1)?;
    }

    assert!(slab_live_extent_count(&cluster.slab) > 0);
    cluster.promote();
    for (engine, id) in cluster.primary_engines.iter().zip(ids) {
        let worker = AutoRagWorker::zero_egress(engine.clone());
        check(&worker, pid, 1, 1)?;
        assert_eq!(admit(&worker, &policy, &event)?, id);
        let mut collision = event.clone();
        collision.object_key.push_str(".other");
        assert!(matches!(
            admit(&worker, &policy, &collision),
            Err(Error::Conflict(_))
        ));
        check(&worker, pid, 1, 1)?;

        let mut other = event.clone();
        other.event_id = "rural-survey-79".into();
        other.kind = AutoRagEventKind::Put;
        other.payload = None;
        let other_id = admit(&worker, &policy, &other)?;
        assert_ne!(other_id, id);
        let mut revised = policy.clone();
        revised.chunk_tokens += 1;
        revised.binding = Some(policy.binding.as_ref().unwrap().next_revision()?);
        worker.replace_policy(&revised, Some(&policy))?;
        assert_ne!(admit(&worker, &revised, &event)?, id);
        check(&worker, pid, 3, 3)?;

        let retry_key = dlq_key(pid, &other_id);
        let stale = engine.store().snapshot()?.get(&retry_key)?.unwrap();
        let retry = worker.replay_dlq_filtered(Some(pid), Some(&other_id), 1)?;
        assert_eq!(retry.still_failing, 1);
        assert!(matches!(
            worker.replay_record(&retry_key, &stale, &mut ReplayDlqReport::default(), None),
            Err(Error::Conflict(_))
        ));
        assert_eq!(admit(&worker, &policy, &other)?, other_id);
        let page = worker.list_dlq(Some(pid), DLQ_PAGE_SIZE, None)?;
        assert_eq!(
            page.entries
                .iter()
                .find(|e| e.entry_id == other_id)
                .unwrap()
                .retry_count,
            1
        );
        check(&worker, pid, 3, 3)?;

        let key = dlq_key(pid, &id);
        let raw = engine.store().snapshot()?.get(&key)?.unwrap();
        assert_eq!(
            worker
                .replay_dlq_filtered(Some(pid), Some(&id), 1)?
                .recovered,
            1
        );
        assert!(matches!(
            worker.replay_record(&key, &raw, &mut ReplayDlqReport::default(), None),
            Err(Error::Conflict(_))
        ));
        check(&worker, pid, 2, 3)?;
    }
    cluster.restart();
    for engine in &cluster.follower_engines {
        check(&AutoRagWorker::zero_egress(engine.clone()), pid, 2, 3)?;
    }
    for engine in &cluster.primary_engines {
        let worker = AutoRagWorker::zero_egress(engine.clone());
        check(&worker, pid, 2, 3)?;
        worker.delete_policy(pid)?;
    }
    for store in cluster
        .primary_stores
        .iter()
        .chain(&cluster.follower_stores)
    {
        assert!(
            store
                .snapshot()?
                .scan_prefix(AUTO_RAG_DLQ_PREFIX, None, 1)?
                .entries
                .is_empty()
        );
    }
    assert_eq!(slab_live_extent_count(&cluster.slab), 0);
    assert_eq!(cluster.slab.cas_index().live_bytes(), 0);
    Ok(())
}
