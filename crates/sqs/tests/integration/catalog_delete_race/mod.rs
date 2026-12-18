#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Deterministic barrier-controlled regression tests proving SQS catalog mutations
//! (`SetQueueAttributes`, `PurgeQueue`, `TagQueue`, `UntagQueue`, `AddPermission`) serialize
//! with `DeleteQueue` and condition writes on the active non-deleting queue generation, so
//! stale or concurrent updates can never overwrite the durable `deleting` tombstone or
//! resurrect a deleted queue.

mod support;

use contracts::sqs::{
    AddPermissionReq, CreateQueueReq, DeleteQueueReq, GetQueueAttributesReq, GetQueueUrlReq,
    ListQueuesReq, PurgeQueueReq, SendMessageReq, SetQueueAttributesReq, SqsErrorCode, SqsPort,
    TagQueueReq, UntagQueueReq,
};
use std::{
    collections::BTreeMap,
    sync::{Arc, atomic::Ordering},
};
use support::{Harness, create_q, spawn_rt};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn barrier_stale_catalog_updates_cannot_resurrect_or_overwrite_recreated_queue() {
    let h = Harness::new();
    let updater = h.open_engine(true);
    let deleter = h.open_engine(false);

    // 1. Stale SetQueueAttributes paused after reading active record vs completed DeleteQueue.
    let url = create_q(&deleter, "stale-attr-race", None).await;
    let (entered, release) = h.barrier_table.arm_after_get_pause();
    let (u_eng, u_url) = (Arc::clone(&updater), url.clone());
    let upd_h = spawn_rt(move || async move {
        u_eng
            .set_queue_attributes(&SetQueueAttributesReq {
                queue_url: u_url,
                attributes: BTreeMap::from([("VisibilityTimeout".into(), "45".into())]),
            })
            .await
    });

    entered.wait();
    deleter
        .delete_queue(&DeleteQueueReq { queue_url: url })
        .await
        .unwrap();
    release.wait();

    assert_eq!(
        upd_h.join().unwrap().unwrap_err().code,
        SqsErrorCode::NonExistentQueue
    );
    assert_eq!(
        deleter
            .get_queue_url(&GetQueueUrlReq {
                queue_name: "stale-attr-race".into(),
                ..Default::default()
            })
            .await
            .unwrap_err()
            .code,
        SqsErrorCode::NonExistentQueue
    );
    assert_eq!(h.router.active_pin_count(), 0);
    assert_eq!(h.kv_keys(), 0);

    // 2. Stale gen-1 SetQueueAttributes cannot overwrite a deleted + recreated gen-2 queue.
    let gen1_url = create_q(&deleter, "gen-fence-q", Some("30")).await;
    let (entered2, release2) = h.barrier_table.arm_after_get_pause();
    let (u_eng2, u_url2) = (Arc::clone(&updater), gen1_url.clone());
    let upd_h2 = spawn_rt(move || async move {
        u_eng2
            .set_queue_attributes(&SetQueueAttributesReq {
                queue_url: u_url2,
                attributes: BTreeMap::from([("VisibilityTimeout".into(), "15".into())]),
            })
            .await
    });

    entered2.wait();
    deleter
        .delete_queue(&DeleteQueueReq {
            queue_url: gen1_url,
        })
        .await
        .unwrap();
    let gen2_url = create_q(&deleter, "gen-fence-q", Some("90")).await;
    release2.wait();

    assert_eq!(
        upd_h2.join().unwrap().unwrap_err().code,
        SqsErrorCode::NonExistentQueue
    );
    let attrs = deleter
        .get_queue_attributes(&GetQueueAttributesReq {
            queue_url: gen2_url,
            attribute_names: vec!["VisibilityTimeout".into()],
        })
        .await
        .unwrap();
    assert_eq!(
        attrs
            .attributes
            .get("VisibilityTimeout")
            .map(String::as_str),
        Some("90")
    );

    updater.shutdown().await;
    deleter.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn interrupted_delete_preserves_tombstone_against_updates_and_finishes_on_retry() {
    let h = Harness::new();
    let updater = h.open_engine(true);
    let deleter = h.open_engine(false);

    let url = create_q(&deleter, "interrupted-del-q", None).await;
    deleter
        .send_message(&SendMessageReq {
            queue_url: url.clone(),
            message_body: "y".repeat(8192),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(h.kv_keys() > 0);
    assert_eq!(h.slab.live(), 1);
    assert_eq!(h.router.active_pin_count(), 1);

    // Pause a stale SetQueueAttributes after reading active record, then run an interrupted
    // DeleteQueue (persists `deleting = true`, purges messages, fails at unpin).
    let (entered, release) = h.barrier_table.arm_after_get_pause();
    let (u_eng, u_url) = (Arc::clone(&updater), url.clone());
    let stale_upd = spawn_rt(move || async move {
        u_eng
            .set_queue_attributes(&SetQueueAttributesReq {
                queue_url: u_url,
                attributes: BTreeMap::from([("VisibilityTimeout".into(), "55".into())]),
            })
            .await
    });

    entered.wait();
    h.router.fail_unpin.store(true, Ordering::Release);
    assert_eq!(
        deleter
            .delete_queue(&DeleteQueueReq {
                queue_url: url.clone(),
            })
            .await
            .unwrap_err()
            .code,
        SqsErrorCode::InternalError
    );
    release.wait();

    assert_eq!(
        stale_upd.join().unwrap().unwrap_err().code,
        SqsErrorCode::NonExistentQueue
    );
    updater.shutdown().await;
    deleter.shutdown().await;

    // Reopen a fresh engine (simulating restart) and verify every catalog mutator fails closed
    // while the durable `deleting = true` tombstone remains intact.
    let restarted = h.open_engine(false);
    assert_eq!(
        restarted
            .set_queue_attributes(&SetQueueAttributesReq {
                queue_url: url.clone(),
                attributes: BTreeMap::from([("VisibilityTimeout".into(), "42".into())]),
            })
            .await
            .unwrap_err()
            .code,
        SqsErrorCode::NonExistentQueue
    );
    assert_eq!(
        restarted
            .purge_queue(&PurgeQueueReq {
                queue_url: url.clone(),
            })
            .await
            .unwrap_err()
            .code,
        SqsErrorCode::NonExistentQueue
    );
    assert_eq!(
        restarted
            .tag_queue(&TagQueueReq {
                queue_url: url.clone(),
                tags: BTreeMap::from([("env".into(), "prod".into())]),
            })
            .await
            .unwrap_err()
            .code,
        SqsErrorCode::NonExistentQueue
    );
    assert_eq!(
        restarted
            .untag_queue(&UntagQueueReq {
                queue_url: url.clone(),
                tag_keys: vec!["env".into()],
            })
            .await
            .unwrap_err()
            .code,
        SqsErrorCode::NonExistentQueue
    );
    assert_eq!(
        restarted
            .add_permission(&AddPermissionReq {
                queue_url: url.clone(),
                label: "allow-send".into(),
                aws_account_ids: vec!["111122223333".into()],
                actions: vec!["SendMessage".into()],
            })
            .await
            .unwrap_err()
            .code,
        SqsErrorCode::NonExistentQueue
    );
    assert_eq!(
        restarted
            .create_queue(&CreateQueueReq {
                queue_name: "interrupted-del-q".into(),
                ..Default::default()
            })
            .await
            .unwrap_err()
            .code,
        SqsErrorCode::QueueDeletedRecently
    );

    // Retry DeleteQueue after unpin recovers: cleanly finishes purge + unpin + catalog removal.
    h.router.fail_unpin.store(false, Ordering::Release);
    restarted
        .delete_queue(&DeleteQueueReq {
            queue_url: url.clone(),
        })
        .await
        .unwrap();

    assert_eq!(h.router.active_pin_count(), 0);
    assert_eq!(h.kv_keys(), 0);
    assert_eq!(h.slab.live(), 0);
    assert!(
        restarted
            .list_queues(&ListQueuesReq {
                queue_name_prefix: Some("interrupted-del-q".into()),
                ..Default::default()
            })
            .await
            .unwrap()
            .queue_urls
            .is_empty()
    );
    assert_eq!(create_q(&restarted, "interrupted-del-q", None).await, url);
    restarted.shutdown().await;
}

fn catalog(h: &Harness) -> sqs::catalog::SqsCatalog {
    let config = sqs::SqsConfig::default();
    sqs::catalog::SqsCatalog::new(
        h.table.clone(),
        h.table.clone(),
        config.region,
        config.endpoint_base,
    )
}



#[tokio::test]
async fn admitted_peer_send_cannot_commit_after_generation_cleanup() {
    for (name, size) in [("inline", 8), ("spilled", 8192), ("ordered.fifo", 8192)] {
        let mut h = Harness::new();
        h.mirror_cells();
        let sender = h.open_engine(false);
        let peer = h.open_engine(false);
        let fifo = name.ends_with(".fifo");
        let create = CreateQueueReq {
            queue_name: name.into(),
            attributes: if fifo {
                BTreeMap::from([("FifoQueue".into(), "true".into())])
            } else {
                BTreeMap::new()
            },
            ..Default::default()
        };
        let url = peer.create_queue(&create).await.unwrap().queue_url;
        let request = |id: &str, body: String| SendMessageReq {
            queue_url: url.clone(),
            message_group_id: fifo.then(|| "group".into()),
            message_deduplication_id: fifo.then(|| id.to_owned()),
            message_body: body,
            ..Default::default()
        };
        sender
            .send_message(&request("warm", "warm".into()))
            .await
            .unwrap();
        let pk = sqs::catalog::SqsCatalog::queue_pk("root", name);
        let key = sender.queue_storage_key(&pk).unwrap();
        // Hold A after staging the payload, before the writer evaluates any
        // guards. B has no resident and must revoke A through the shared store.
        let (entered, release) = h.router.pause_commit(&key);
        let pending = request("pending", "p".repeat(size));
        let writer = sender.clone();
        let late = spawn_rt(move || async move { writer.send_message(&pending).await });
        entered.wait();
        let old = catalog(&h)
            .mark_queue_deleting_by_url(&url, "root")
            .unwrap();
        let replay = |engine: &sqs::SqsEngine| {
            engine
                .finish_queue_delete(&old.pk, old.generation, old.revision)
                .unwrap()
        };
        replay(&peer);
        assert_eq!(h.kv_keys(), 0);
        assert_eq!(h.slab.live(), usize::from(size == 8192));
        assert_eq!(peer.create_queue(&create).await.unwrap().queue_url, url);
        release.wait();
        assert_eq!(
            late.join().unwrap().unwrap_err().code,
            SqsErrorCode::NonExistentQueue
        );
        assert_eq!(h.kv_keys(), 0);
        assert_eq!(h.slab.live(), 0);
        assert!(!h.router.pinned(&key));
        sender.shutdown().await;
        peer.shutdown().await;
        h.promote_cells();
        assert_eq!(h.kv_keys(), 0);
        let promoted = h.open_engine(false);
        promoted
            .send_message(&request("replacement", "replacement".repeat(512)))
            .await
            .unwrap();
        replay(&promoted);
        let result = promoted
            .receive_message(&contracts::sqs::ReceiveMessageReq {
                queue_url: url.clone(),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(result.messages[0].body, "replacement".repeat(512));
        promoted
            .delete_queue(&DeleteQueueReq { queue_url: url })
            .await
            .unwrap();
        assert_eq!(h.kv_keys(), 0);
        assert_eq!(h.slab.live(), 0);
        assert_eq!(h.router.active_pin_count(), 0);
        promoted.shutdown().await;
    }
}

