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
    time::Duration,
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
async fn barrier_purge_and_attributes_serialize_with_delete_on_same_and_peer_engine() {
    let h = Harness::new();
    let engine = h.open_engine(true);
    let peer = h.open_engine(false);

    // 1. Same-engine SetQueueAttributes vs DeleteQueue serialized by queue_lifecycle_lock.
    let url1 = create_q(&engine, "same-eng-attr", None).await;
    let (entered, release) = h.barrier_table.arm_after_get_pause();
    let (e_upd, u1) = (Arc::clone(&engine), url1.clone());
    let upd_h = spawn_rt(move || async move {
        e_upd
            .set_queue_attributes(&SetQueueAttributesReq {
                queue_url: u1,
                attributes: BTreeMap::from([("VisibilityTimeout".into(), "77".into())]),
            })
            .await
    });

    entered.wait();
    let (e_del, d1) = (Arc::clone(&engine), url1);
    let del_h =
        spawn_rt(
            move || async move { e_del.delete_queue(&DeleteQueueReq { queue_url: d1 }).await },
        );
    tokio::time::sleep(Duration::from_millis(25)).await;
    release.wait();

    upd_h.join().unwrap().unwrap();
    del_h.join().unwrap().unwrap();
    assert_eq!(
        engine
            .get_queue_url(&GetQueueUrlReq {
                queue_name: "same-eng-attr".into(),
                ..Default::default()
            })
            .await
            .unwrap_err()
            .code,
        SqsErrorCode::NonExistentQueue
    );

    // 2. Peer-engine stale PurgeQueue paused inside record_purge after get_item vs DeleteQueue.
    let url2 = create_q(&engine, "stale-purge-race", None).await;
    engine
        .send_message(&SendMessageReq {
            queue_url: url2.clone(),
            message_body: "p".repeat(8192),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(h.kv_keys() > 0);
    assert_eq!(h.slab.live_blobs(), 1);

    let (entered_p, release_p) = h.barrier_table.arm_after_get_pause();
    let (e_purge, u2) = (Arc::clone(&engine), url2.clone());
    let purge_h =
        spawn_rt(
            move || async move { e_purge.purge_queue(&PurgeQueueReq { queue_url: u2 }).await },
        );

    entered_p.wait();
    peer.delete_queue(&DeleteQueueReq { queue_url: url2 })
        .await
        .unwrap();
    release_p.wait();

    assert_eq!(
        purge_h.join().unwrap().unwrap_err().code,
        SqsErrorCode::NonExistentQueue
    );
    assert_eq!(
        peer.get_queue_url(&GetQueueUrlReq {
            queue_name: "stale-purge-race".into(),
            ..Default::default()
        })
        .await
        .unwrap_err()
        .code,
        SqsErrorCode::NonExistentQueue
    );
    assert_eq!(h.router.active_pin_count(), 0);
    assert_eq!(h.kv_keys(), 0);
    assert_eq!(h.slab.live_blobs(), 0);

    engine.shutdown().await;
    peer.shutdown().await;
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
    assert_eq!(h.slab.live_blobs(), 1);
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
    assert_eq!(h.slab.live_blobs(), 0);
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

async fn send(engine: &sqs::SqsEngine, url: &str) {
    engine
        .send_message(&SendMessageReq {
            queue_url: url.into(),
            message_body: "x".repeat(8192),
            ..Default::default()
        })
        .await
        .unwrap();
}

async fn verify_replacement(h: &Harness, url: &str) {
    // A fresh reader cannot satisfy this check from either runtime's memory.
    let reader = h.open_engine(false);
    assert_eq!(h.router.active_pin_count(), 1);
    assert_eq!(h.kv_keys(), 2); // live generation and replacement message
    assert_eq!(h.slab.live_blobs(), 1);
    let result = reader
        .receive_message(&contracts::sqs::ReceiveMessageReq {
            queue_url: url.into(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(result.messages[0].body, "x".repeat(8192));
    reader
        .delete_queue(&DeleteQueueReq {
            queue_url: url.into(),
        })
        .await
        .unwrap();
    assert_eq!(h.router.active_pin_count(), 0);
    assert_eq!(h.kv_keys(), 0);
    assert_eq!(h.slab.live_blobs(), 0);
    reader.shutdown().await;
}

#[tokio::test]
async fn late_tombstone_cleanup_preserves_replacement_pin_and_payload() {
    let h = Harness::new();
    let peer = h.open_engine(false);
    let local = h.open_engine(true);
    let url = create_q(&peer, "overlap", None).await;
    send(&peer, &url).await;
    let old = catalog(&h)
        .mark_queue_deleting_by_url(&url, "root")
        .unwrap();
    let (entered, release) = h.barrier_table.arm_after_get_pause();
    let pending = old.clone();
    let late = spawn_rt(move || async move {
        local.finish_queue_delete(&pending.pk, pending.generation, pending.revision)
    });
    entered.wait();
    peer.finish_queue_delete(&old.pk, old.generation, old.revision)
        .unwrap();
    assert_eq!(create_q(&peer, "overlap", None).await, url);
    send(&peer, &url).await;
    let key = peer.queue_storage_key(&old.pk).unwrap();
    release.wait();
    late.join().unwrap().unwrap();
    assert!(h.router.pinned(&key));
    assert!(!h.router.pinned(&old.storage_key));
    verify_replacement(&h, &url).await;
    peer.shutdown().await;
}

#[tokio::test]
async fn replay_retires_failed_gate_after_peer_cleanup() {
    for recreate_first in [true, false] {
        let h = Harness::new();
        let peer = h.open_engine(false);
        let local = h.open_engine(false);
        let url = create_q(&peer, "failed", None).await;
        let old = catalog(&h)
            .mark_queue_deleting_by_url(&url, "root")
            .unwrap();
        let finish =
            |e: &sqs::SqsEngine| e.finish_queue_delete(&old.pk, old.generation, old.revision);
        h.router.fail_unpin.store(true, Ordering::Release);
        assert!(finish(&local).is_err());
        h.router.fail_unpin.store(false, Ordering::Release);
        finish(&peer).unwrap();
        if recreate_first {
            create_q(&peer, "failed", None).await;
        }
        finish(&local).unwrap();
        assert_eq!(create_q(&local, "failed", None).await, url);
        send(&local, &url).await;
        verify_replacement(&h, &url).await;
        local.shutdown().await;
        peer.shutdown().await;
    }
}

#[tokio::test]
async fn late_cold_opener_cannot_replace_a_newer_runtime() {
    let h = Harness::new();
    let peer = h.open_engine(false);
    let local = h.open_engine(true);
    let url = create_q(&peer, "open", None).await;
    // Skip URL resolution and suspend the cold opener's catalog probe.
    let (entered, release) = h.barrier_table.pause_after_reads(1);
    let (opener, old_url) = (local.clone(), url.clone());
    let late = spawn_rt(move || async move {
        opener
            .send_message(&SendMessageReq {
                queue_url: old_url,
                message_body: "stale".into(),
                ..Default::default()
            })
            .await
    });
    entered.wait();
    peer.delete_queue(&DeleteQueueReq {
        queue_url: url.clone(),
    })
    .await
    .unwrap();
    assert_eq!(create_q(&peer, "open", None).await, url);
    send(&local, &url).await;
    let opens = h.router.opens.load(Ordering::Acquire);
    release.wait();
    assert_eq!(
        late.join().unwrap().unwrap_err().code,
        SqsErrorCode::NonExistentQueue
    );
    local
        .get_queue_attributes(&GetQueueAttributesReq {
            queue_url: url.clone(),
            attribute_names: vec!["All".into()],
        })
        .await
        .unwrap();
    assert_eq!(h.router.opens.load(Ordering::Acquire), opens);
    verify_replacement(&h, &url).await;
    local.shutdown().await;
    peer.shutdown().await;
}

#[tokio::test]
async fn cold_open_after_unpin_cannot_restore_a_deleting_route() {
    let h = Harness::new();
    let peer = h.open_engine(true);
    let local = h.open_engine(true);
    let url = create_q(&peer, "retiring", None).await;
    send(&peer, &url).await;
    assert_eq!(h.router.active_pin_count(), 1);
    // Skip URL resolution and the optimistic cold probe. The next active
    // snapshot is already under the opener's local installation lock.
    let (read, resume_open) = h.barrier_table.pause_after_reads(2);
    let opener = local.clone();
    let old_url = url.clone();
    let late = spawn_rt(move || async move {
        opener
            .send_message(&SendMessageReq {
                queue_url: old_url,
                message_body: "stale".into(),
                ..Default::default()
            })
            .await
    });
    read.wait();
    let (unpin, resume_delete) = h.barrier_table.pause_before_delete();
    let deleter = peer.clone();
    let delete = spawn_rt(move || async move {
        deleter
            .delete_queue(&DeleteQueueReq { queue_url: url })
            .await
    });
    unpin.wait();
    assert_eq!(h.router.active_pin_count(), 0);
    resume_open.wait();
    let result = late.join().unwrap();
    resume_delete.wait();
    delete.join().unwrap().unwrap();
    assert_eq!(result.unwrap_err().code, SqsErrorCode::NonExistentQueue);
    assert_eq!(h.router.active_pin_count(), 0);
    assert_eq!(h.kv_keys(), 0);
    assert_eq!(h.slab.live_blobs(), 0);
    local.shutdown().await;
    peer.shutdown().await;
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
        assert_eq!(h.slab.live_blobs(), usize::from(size == 8192));
        assert_eq!(peer.create_queue(&create).await.unwrap().queue_url, url);
        release.wait();
        assert_eq!(
            late.join().unwrap().unwrap_err().code,
            SqsErrorCode::NonExistentQueue
        );
        assert_eq!(h.kv_keys(), 0);
        assert_eq!(h.slab.live_blobs(), 0);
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
        assert_eq!(h.slab.live_blobs(), 0);
        assert_eq!(h.router.active_pin_count(), 0);
        promoted.shutdown().await;
    }
}

#[tokio::test]
async fn peer_retirement_invalidates_first_activation_before_commit() {
    let mut h = Harness::new();
    h.mirror_cells();
    // Independent lifecycle registries share the catalog and durable cell writer.
    // No runtime or live key exists when the sender starts its first activation.
    let sender = h.open_engine(false);
    let peer = h.open_engine(false);
    let name = "cold-activation";
    let url = create_q(&peer, name, None).await;
    let pk = sqs::catalog::SqsCatalog::queue_pk("root", name);
    let old_key = sender.queue_storage_key(&pk).unwrap();
    let (entered, release) = h.router.pause_commit(&old_key);
    let opener = sender.clone();
    let old_url = url.clone();
    let late = spawn_rt(move || async move {
        opener
            .send_message(&SendMessageReq {
                queue_url: old_url,
                message_body: "obsolete".into(),
                ..Default::default()
            })
            .await
    });
    entered.wait();
    assert_eq!(h.kv_keys(), 0);
    peer.delete_queue(&DeleteQueueReq {
        queue_url: url.clone(),
    })
    .await
    .unwrap();
    assert_eq!(create_q(&peer, name, None).await, url);
    assert_ne!(peer.queue_storage_key(&pk).unwrap(), old_key);
    send(&peer, &url).await;
    release.wait();
    assert_eq!(
        late.join().unwrap().unwrap_err().code,
        SqsErrorCode::NonExistentQueue
    );
    assert!(!h.router.pinned(&old_key));
    assert_eq!(h.kv_keys(), 2); // Only the replacement live token and message.
    sender.shutdown().await;
    peer.shutdown().await;

    h.promote_cells();
    assert_eq!(h.kv_keys(), 2);
    let promoted = h.open_engine(false);
    promoted
        .get_queue_attributes(&GetQueueAttributesReq {
            queue_url: url.clone(),
            attribute_names: vec!["ApproximateNumberOfMessages".into()],
        })
        .await
        .unwrap();
    verify_replacement(&h, &url).await;
    promoted.shutdown().await;
}
