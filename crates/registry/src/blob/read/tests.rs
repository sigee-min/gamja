use super::*;
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

struct Allow;
#[async_trait::async_trait]
impl crate::Authorizer for Allow {
    async fn authorize(
        &self,
        _: &crate::ClientPeer,
        _: &http::HeaderMap,
        _: Option<&str>,
        _: crate::Action,
    ) -> model::Result<Option<String>> {
        Ok(Some("test".into()))
    }
    fn challenge(&self, _: Option<&str>, _: crate::Action) -> String {
        "Basic realm=\"test\"".into()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_owned_read_and_canceled_worker_keep_exact_admission_across_quiesce() {
    let dir = tempfile::tempdir().unwrap();
    let p = pool::Pool::create_image(dir.path().join("pool"), 64 << 20, volume::Limits::default())
        .unwrap();
    let objs = p.tenant_protocol_objects("owned-reads").unwrap();
    let ds = model::DatasetId(7);
    let body = vec![9u8; 8192];
    let digest = wire::sha(&body);
    let key = wire::blob_key("repo", &digest);
    objs.put_object(
        ds,
        &key,
        &mut &body[..],
        model::ObjectCondition::Missing,
        digest.as_bytes(),
    )
    .unwrap()
    .into_info();

    let mut cfg = crate::Config::stateless(ds);
    cfg.storage_workers = 1;
    let tables = contracts::table::PlatformTableClient::from_unified(Arc::new(
        contracts::test_support::MemTable::new(),
    ));
    let gw = Gateway::with_persistent_state(
        crate::PersistentState::new(objs, tables),
        cfg,
        Arc::new(Allow),
    )
    .unwrap();
    let store = p.raw_store();

    assert!(gw.open_object("absent".into()).await.is_err());
    assert_eq!(
        (
            store.activity().read_views,
            gw.state.workers.available_permits()
        ),
        (0, 1)
    );
    let first = gw
        .open_object(key.clone())
        .await
        .unwrap_or_else(|e| panic!("{}", e.status));
    assert!(store.activity().read_views == 1 && first.read.body.supports_frames());
    let queued = gw.open_object(key.clone());
    tokio::pin!(queued);
    assert!(futures_util::poll!(&mut queued).is_pending() && store.activity().read_views == 1);
    drop(first);
    let second = queued.await.unwrap_or_else(|e| panic!("{}", e.status));
    assert_eq!(store.activity().read_views, 1);
    drop(second);
    assert_eq!(store.activity().read_views, 0);

    crate::storage::repos::tests::publish_blob(&gw.state, "repo", &body);
    let mut hdrs = http::HeaderMap::new();
    hdrs.insert("range", http::HeaderValue::from_static("bytes=9000-"));
    assert!(
        matches!(gw.blob("repo".into(), digest.clone(), http::Method::GET, hdrs).await, Err(e) if e.status == 416)
    );
    assert_eq!(
        (
            store.activity().read_views,
            gw.state.workers.available_permits()
        ),
        (0, 1)
    );

    let key = crate::storage::blobs::resolve(&gw.state, "repo", &digest)
        .unwrap()
        .object
        .key;
    let opened = gw
        .open_object(key)
        .await
        .unwrap_or_else(|e| panic!("{}", e.status));
    let mut reply = gw
        .owned_object_reply(opened, "application/octet-stream".into(), digest, None)
        .unwrap_or_else(|e| panic!("{}", e.status));
    let retained = reply
        .body_mut()
        .frame()
        .await
        .unwrap()
        .unwrap()
        .into_data()
        .unwrap();
    assert!(
        reply.body_mut().frame().await.is_none()
            && retained[..] == body
            && store.activity().read_views == 1
    );
    assert!(gw.quiesce(Duration::from_millis(20)).await.is_err());
    drop(retained);
    gw.quiesce(Duration::from_secs(2)).await.unwrap();
    assert_eq!(
        (
            store.activity().read_views,
            gw.state.workers.available_permits()
        ),
        (0, 1)
    );

    // Canceled worker future keeps permit until blocking work exits; queued work cannot start after quiesce.
    let mut dcfg = crate::Config::stateless(ds);
    dcfg.storage_workers = 1;
    let drain = Gateway::with_persistent_state(
        crate::PersistentState::new(
            p.tenant_protocol_objects("drain-test").unwrap(),
            contracts::table::PlatformTableClient::from_unified(Arc::new(
                contracts::test_support::MemTable::new(),
            )),
        ),
        dcfg,
        Arc::new(Allow),
    )
    .unwrap();
    let (entered, started) = tokio::sync::oneshot::channel();
    let (release, blocked) = std::sync::mpsc::channel();
    let active = tokio::spawn({
        let w = drain.clone();
        async move {
            w.work(move |_| {
                let _ = entered.send(());
                blocked.recv().unwrap();
                Ok(())
            })
            .await
        }
    });
    started.await.unwrap();
    let ran = Arc::new(AtomicBool::new(false));
    let flag = ran.clone();
    let queued = drain.work(move |_| {
        flag.store(true, Ordering::Release);
        Ok(())
    });
    tokio::pin!(queued);
    assert!(futures_util::poll!(&mut queued).is_pending());
    active.abort();
    assert!(
        drain.quiesce(Duration::from_millis(10)).await.is_err() && !ran.load(Ordering::Acquire)
    );
    release.send(()).unwrap();
    assert!(queued.await.is_err());
    drain.quiesce(Duration::from_secs(1)).await.unwrap();
    assert!(!ran.load(Ordering::Acquire));
}
