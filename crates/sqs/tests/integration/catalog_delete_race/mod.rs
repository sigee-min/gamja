#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Barrier-controlled regression tests proving SQS catalog mutations serialize with `DeleteQueue`.

mod support;

use crate::support::{create_q, q_attrs, recv_msgs, send_msg};
use contracts::sqs::{
    AddPermissionReq, CreateQueueReq, DeleteQueueReq, GetQueueUrlReq, ListQueuesReq, PurgeQueueReq,
    SendMessageReq, SetQueueAttributesReq, SqsErrorCode, SqsPort, TagQueueReq, UntagQueueReq,
};
use std::{
    collections::BTreeMap,
    sync::{Arc, atomic::Ordering},
};
use support::{Harness, spawn_rt};

fn vt_attrs(vt: &str) -> BTreeMap<String, String> {
    BTreeMap::from([("VisibilityTimeout".into(), vt.into())])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn barrier_stale_catalog_updates_cannot_resurrect_or_overwrite_recreated_queue() {
    let h = Harness::new();
    let (updater, deleter) = (h.open_engine(true), h.open_engine(false));

    // 1. Stale SetQueueAttributes vs completed DeleteQueue.
    let url = create_q(&deleter, "stale-attr-race", BTreeMap::new())
        .await
        .queue_url;
    let (entered, release) = h.barrier_table.arm_after_get_pause();
    let (u_eng, u_url) = (Arc::clone(&updater), url.clone());
    let upd_h = spawn_rt(move || async move {
        u_eng
            .set_queue_attributes(&SetQueueAttributesReq {
                queue_url: u_url,
                attributes: vt_attrs("45"),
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
    assert_eq!((h.router.active_pin_count(), h.kv_keys()), (0, 0));

    // 2. Stale gen-1 SetQueueAttributes cannot overwrite deleted + recreated gen-2 queue.
    let gen1 = create_q(&deleter, "gen-fence-q", vt_attrs("30"))
        .await
        .queue_url;
    let (entered2, release2) = h.barrier_table.arm_after_get_pause();
    let (u_eng2, u_url2) = (Arc::clone(&updater), gen1.clone());
    let upd_h2 = spawn_rt(move || async move {
        u_eng2
            .set_queue_attributes(&SetQueueAttributesReq {
                queue_url: u_url2,
                attributes: vt_attrs("15"),
            })
            .await
    });
    entered2.wait();
    deleter
        .delete_queue(&DeleteQueueReq { queue_url: gen1 })
        .await
        .unwrap();
    let gen2 = create_q(&deleter, "gen-fence-q", vt_attrs("90"))
        .await
        .queue_url;
    release2.wait();

    assert_eq!(
        upd_h2.join().unwrap().unwrap_err().code,
        SqsErrorCode::NonExistentQueue
    );
    assert_eq!(
        q_attrs(&deleter, &gen2)
            .await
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
    let (updater, deleter) = (h.open_engine(true), h.open_engine(false));

    let url = create_q(&deleter, "interrupted-del-q", BTreeMap::new())
        .await
        .queue_url;
    send_msg(&deleter, &url, "y".repeat(8192)).await;
    assert!(h.kv_keys() > 0 && h.slab.live() == 1 && h.router.active_pin_count() == 1);

    let (entered, release) = h.barrier_table.arm_after_get_pause();
    let (u_eng, u_url) = (Arc::clone(&updater), url.clone());
    let stale_upd = spawn_rt(move || async move {
        u_eng
            .set_queue_attributes(&SetQueueAttributesReq {
                queue_url: u_url,
                attributes: vt_attrs("55"),
            })
            .await
    });
    entered.wait();
    h.router.fail_unpin.store(true, Ordering::Release);
    assert_eq!(
        deleter
            .delete_queue(&DeleteQueueReq {
                queue_url: url.clone()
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

    // After restart, every catalog mutator fails closed while `deleting = true` tombstone remains.
    let r = h.open_engine(false);
    assert_eq!(
        r.set_queue_attributes(&SetQueueAttributesReq {
            queue_url: url.clone(),
            attributes: vt_attrs("42")
        })
        .await
        .unwrap_err()
        .code,
        SqsErrorCode::NonExistentQueue
    );
    assert_eq!(
        r.purge_queue(&PurgeQueueReq {
            queue_url: url.clone()
        })
        .await
        .unwrap_err()
        .code,
        SqsErrorCode::NonExistentQueue
    );
    assert_eq!(
        r.tag_queue(&TagQueueReq {
            queue_url: url.clone(),
            tags: BTreeMap::from([("env".into(), "prod".into())])
        })
        .await
        .unwrap_err()
        .code,
        SqsErrorCode::NonExistentQueue
    );
    assert_eq!(
        r.untag_queue(&UntagQueueReq {
            queue_url: url.clone(),
            tag_keys: vec!["env".into()]
        })
        .await
        .unwrap_err()
        .code,
        SqsErrorCode::NonExistentQueue
    );
    assert_eq!(
        r.add_permission(&AddPermissionReq {
            queue_url: url.clone(),
            label: "allow-send".into(),
            aws_account_ids: vec!["111122223333".into()],
            actions: vec!["SendMessage".into()]
        })
        .await
        .unwrap_err()
        .code,
        SqsErrorCode::NonExistentQueue
    );
    assert_eq!(
        r.create_queue(&CreateQueueReq {
            queue_name: "interrupted-del-q".into(),
            ..Default::default()
        })
        .await
        .unwrap_err()
        .code,
        SqsErrorCode::QueueDeletedRecently
    );

    // Retry DeleteQueue after unpin recovers.
    h.router.fail_unpin.store(false, Ordering::Release);
    r.delete_queue(&DeleteQueueReq {
        queue_url: url.clone(),
    })
    .await
    .unwrap();
    assert_eq!(
        (h.router.active_pin_count(), h.kv_keys(), h.slab.live()),
        (0, 0, 0)
    );
    assert!(
        r.list_queues(&ListQueuesReq {
            queue_name_prefix: Some("interrupted-del-q".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .queue_urls
        .is_empty()
    );
    assert_eq!(
        create_q(&r, "interrupted-del-q", BTreeMap::new())
            .await
            .queue_url,
        url
    );
    r.shutdown().await;
}

#[tokio::test]
async fn admitted_peer_send_cannot_commit_after_generation_cleanup() {
    for (name, size) in [("inline", 8), ("spilled", 8192), ("ordered.fifo", 8192)] {
        let mut h = Harness::new();
        h.mirror_cells();
        let (sender, peer) = (h.open_engine(false), h.open_engine(false));
        let fifo = name.ends_with(".fifo");
        let attrs = if fifo {
            BTreeMap::from([("FifoQueue".into(), "true".into())])
        } else {
            BTreeMap::new()
        };
        let url = create_q(&peer, name, attrs.clone()).await.queue_url;
        let req = |id: &str, body: String| SendMessageReq {
            queue_url: url.clone(),
            message_group_id: fifo.then(|| "group".into()),
            message_deduplication_id: fifo.then(|| id.to_owned()),
            message_body: body,
            ..Default::default()
        };
        sender
            .send_message(&req("warm", "warm".into()))
            .await
            .unwrap();

        let key = sender
            .queue_storage_key(&sqs::catalog::SqsCatalog::queue_pk("root", name))
            .unwrap();
        let (entered, release) = h.router.pause_commit(&key);
        let (pending, writer) = (req("pending", "p".repeat(size)), sender.clone());
        let late = spawn_rt(move || async move { writer.send_message(&pending).await });
        entered.wait();

        let cfg = sqs::SqsConfig::default();
        let old = sqs::catalog::SqsCatalog::new(
            h.table.clone(),
            h.table.clone(),
            cfg.region,
            cfg.endpoint_base,
        )
        .mark_queue_deleting_by_url(&url, "root")
        .unwrap();
        let replay = |eng: &sqs::SqsEngine| {
            eng.finish_queue_delete(&old.pk, old.generation, old.revision)
                .unwrap()
        };
        replay(&peer);
        assert_eq!((h.kv_keys(), h.slab.live()), (0, usize::from(size == 8192)));
        assert_eq!(create_q(&peer, name, attrs).await.queue_url, url);
        release.wait();

        assert_eq!(
            late.join().unwrap().unwrap_err().code,
            SqsErrorCode::NonExistentQueue
        );
        assert_eq!(
            (h.kv_keys(), h.slab.live(), h.router.pinned(&key)),
            (0, 0, false)
        );
        sender.shutdown().await;
        peer.shutdown().await;

        h.promote_cells();
        assert_eq!(h.kv_keys(), 0);
        let promoted = h.open_engine(false);
        promoted
            .send_message(&req("replacement", "replacement".repeat(512)))
            .await
            .unwrap();
        replay(&promoted);
        assert_eq!(
            recv_msgs(&promoted, &url, 1, None, None).await[0].body,
            "replacement".repeat(512)
        );
        promoted
            .delete_queue(&DeleteQueueReq { queue_url: url })
            .await
            .unwrap();
        assert_eq!(
            (h.kv_keys(), h.slab.live(), h.router.active_pin_count()),
            (0, 0, 0)
        );
        promoted.shutdown().await;
    }
}
