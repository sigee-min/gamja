//! Async RESP session command handlers: `AUTH`, `HELLO`, `PUBLISH`, `(P)SUBSCRIBE`,
//! and `(P)UNSUBSCRIBE` with immutable tenant binding and Pub/Sub broker delegation.

use super::session::ConnState;
use bytes::Bytes;
use gateway_kit::plane::PlanePermit;
use kvstore::{RespValue, SessionState, SubscriberHandle, engine::Hello};

pub(super) async fn handle_auth(conn: &mut ConnState, args: &[Bytes]) {
    let (username, password) = match args.len() {
        1 => ("default", args[0].as_ref()),
        2 => {
            let Ok(u) = std::str::from_utf8(&args[0]) else {
                conn.push_frame(&RespValue::error("ERR invalid username"));
                return;
            };
            (u, args[1].as_ref())
        }
        _ => {
            conn.push_frame(&RespValue::error(
                "ERR wrong number of arguments for 'AUTH' command",
            ));
            return;
        }
    };
    let Ok(password_str) = std::str::from_utf8(password) else {
        conn.push_frame(&RespValue::error("ERR invalid password"));
        return;
    };
    if args.len() == 1 && !crate::auth::looks_like_kvstore_sigv4_token(password_str) {
        conn.push_frame(&RespValue::error("WRONGPASS cluster required"));
        return;
    }
    let mut access = None;
    let reply = match conn
        .server
        .auth
        .verify_auth(username, password_str, conn.peer_ip, conn.is_tls)
        .await
        .map_err(RespValue::error)
        .and_then(|identity| {
            access = identity.access;
            bind(
                &mut conn.session,
                (
                    identity.namespace,
                    identity.cluster,
                    access.as_ref().map(|a| a.binding.clone()),
                ),
            )
        }) {
        Ok(()) => {
            conn.finish_binding(access);
            RespValue::ok()
        }
        Err(err) => err,
    };
    conn.push_frame(&reply);
}

pub(super) async fn handle_hello(conn: &mut ConnState, args: &[Bytes]) {
    let mut access = None;
    let auth = &conn.server.auth;
    let reply = negotiate_hello(&mut conn.session, args, async |user, password| {
        auth.verify_auth(user, password, conn.peer_ip, conn.is_tls)
            .await
            .map(|identity| {
                access = identity.access;
                (
                    identity.namespace,
                    identity.cluster,
                    access.as_ref().map(|a| a.binding.clone()),
                )
            })
    })
    .await;
    match reply {
        Ok(reply) => {
            if conn.session.authenticated {
                conn.finish_binding(access);
            }
            conn.push_frame(&reply);
        }
        Err(err) => conn.push_frame(&err),
    }
}

type SessionBinding = (String, String, Option<contracts::table::kv_branch::Binding>);
async fn negotiate_hello(
    session: &mut SessionState,
    args: &[Bytes],
    verify: impl AsyncFnOnce(&str, &str) -> Result<SessionBinding, String>,
) -> Result<RespValue, RespValue> {
    let hello = Hello::parse(args)?;
    if let Some((user, password)) = hello.credentials() {
        bind(
            session,
            verify(user, password).await.map_err(RespValue::error)?,
        )?;
    }
    Ok(hello.commit(session))
}

fn bind(
    session: &mut SessionState,
    (namespace, cluster, branch): SessionBinding,
) -> Result<(), RespValue> {
    if session.authenticated
        && (session.namespace != namespace
            || session.cluster != cluster
            || session.branch != branch)
    {
        return Err(RespValue::error(
            "NOPERM cannot switch authenticated namespace or cluster on an existing connection",
        ));
    }
    session.namespace = namespace;
    session.cluster = cluster;
    session.branch = branch;
    session.authenticated = true;
    Ok(())
}

async fn ensure_subscriber(conn: &mut ConnState) -> Result<u64, RespValue> {
    if let Some(sub) = &conn.sub_handle {
        return Ok(sub.id());
    }
    let scope = conn.session.pubsub_scope();
    let handle = conn.server.pubsub.register_subscriber(scope).await?;
    let id = handle.id();
    conn.sub_handle = Some(handle);
    Ok(id)
}

pub(super) async fn handle_subscribe(conn: &mut ConnState, args: &[Bytes], is_pattern: bool) {
    let sub_id = match ensure_subscriber(conn).await {
        Ok(id) => id,
        Err(err) => {
            conn.push_frame(&err);
            return;
        }
    };
    let res = if is_pattern {
        conn.server.pubsub.psubscribe(sub_id, args).await
    } else {
        conn.server.pubsub.subscribe(sub_id, args).await
    };
    conn.sync_subscriptions(sub_id).await;
    conn.queue_acks(res.unwrap_or_else(|err| vec![err]), false);
}

pub(super) async fn handle_unsubscribe(conn: &mut ConnState, args: &[Bytes], is_pattern: bool) {
    let Some(sub_id) = conn.sub_handle.as_ref().map(SubscriberHandle::id) else {
        let kind = if is_pattern {
            "punsubscribe"
        } else {
            "unsubscribe"
        };
        let frames = (0..args.len().max(1))
            .map(|i| {
                RespValue::Push(vec![
                    RespValue::bulk(kind),
                    args.get(i)
                        .cloned()
                        .map_or(RespValue::Null, RespValue::BulkString),
                    RespValue::integer(0),
                ])
            })
            .collect();
        conn.queue_acks(frames, false);
        return;
    };

    let res = if is_pattern {
        conn.server.pubsub.punsubscribe(sub_id, args).await
    } else {
        conn.server.pubsub.unsubscribe(sub_id, args).await
    };
    conn.sync_subscriptions(sub_id).await;
    // Messages queued before the unsubscribe precede its acknowledgements on the wire; the
    // session drains exactly those under output backpressure, then releases an idle handle.
    conn.queue_acks(res.unwrap_or_else(|err| vec![err]), true);
}

pub(super) async fn handle_publish(conn: &mut ConnState, args: &[Bytes], permit: PlanePermit) {
    if args.len() != 2 {
        conn.push_frame(&RespValue::error(
            "ERR wrong number of arguments for 'PUBLISH' command",
        ));
        return;
    }
    // The broker stamps the row and delivers locally during preparation.
    // Reserve worker capacity first so the write cannot queue behind engine work.
    let Some(worker) = conn.server.executors.try_reserve_data_worker() else {
        conn.push_frame(&RespValue::error("TRYAGAIN pubsub fanout workers are busy"));
        return;
    };
    let scope = conn.session.pubsub_scope();
    let persist = match conn
        .server
        .pubsub
        .prepare_publish(&scope, &args[0], &args[1])
        .await
    {
        Ok(persist) => persist,
        Err(err) => {
            drop(worker);
            conn.push_frame(&err);
            return;
        }
    };
    let reply = match worker
        .run(move || {
            let _permit = permit;
            persist()
        })
        .await
    {
        Ok(result) => result.map_or_else(|err| err, RespValue::integer),
        Err(_) => RespValue::error("ERR pubsub fanout worker failed"),
    };
    conn.push_frame(&reply);
}

#[cfg(test)]
mod tests {
    use super::*;
    use kvstore::{AuthVerifier, RespVersion, StaticPasswordAuth};
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn args(parts: &[&str]) -> Vec<Bytes> {
        parts
            .iter()
            .map(|s| Bytes::copy_from_slice(s.as_bytes()))
            .collect()
    }

    struct Verifier(AtomicUsize);

    impl AuthVerifier for Verifier {
        fn verify(&self, user: &str, password: &str) -> Result<(), String> {
            self.0.fetch_add(1, Ordering::Relaxed);
            StaticPasswordAuth::new("u", "p").verify(user, password)
        }
    }

    #[tokio::test]
    async fn hello_failures_preserve_both_sessions() {
        for authenticated in [false, true] {
            let mut session = SessionState::new(
                7,
                if authenticated { "tenant" } else { "" },
                "cluster",
                !authenticated,
            );
            session.client_name = Some("original".into());
            session.db = 4;
            let before = session.clone();
            for request in [
                args(&["3", "AUTH", "u", "p", "SETNAME", "bad name"]),
                args(&["3", "AUTH", "u", "p", "SETNAME", &"x".repeat(129)]),
                args(&["3", "AUTH", "u", "p", "SETNAME", "bad\n", "SETNAME", "ok"]),
                args(&["3", "AUTH", "u", "p", "SETNAME"]),
                args(&["3", "AUTH", "u", "p", "UNKNOWN"]),
                args(&["3", "AUTH", "u"]),
                args(&["4", "AUTH", "u", "p"]),
                vec![
                    Bytes::from_static(b"3"),
                    Bytes::from_static(b"SETNAME"),
                    Bytes::from_static(b"\xff"),
                ],
                vec![
                    Bytes::from_static(b"3"),
                    Bytes::from_static(b"AUTH"),
                    Bytes::from_static(b"u"),
                    Bytes::from_static(b"\xff"),
                ],
            ] {
                let verifier = Verifier(AtomicUsize::new(0));
                let error = session.hello(&request, Some(&verifier));
                assert!(matches!(error, RespValue::SimpleError(_)));
                assert_eq!(session, before);
                let result = negotiate_hello(&mut session, &request, async |u, p| {
                    verifier.verify(u, p)?;
                    Ok(("tenant".into(), "cluster".into(), None))
                })
                .await;
                assert_eq!(result, Err(error));
                assert_eq!(session, before);
                assert_eq!(verifier.0.load(Ordering::Relaxed), 0);
            }

            let verifier = Verifier(AtomicUsize::new(0));
            let bad = args(&["3", "SETNAME", "new", "AUTH", "u", "wrong"]);
            assert!(matches!(
                session.hello(&bad, Some(&verifier)),
                RespValue::SimpleError(_)
            ));
            assert_eq!(session, before);
            assert!(
                negotiate_hello(&mut session, &bad, async |u, p| {
                    verifier.verify(u, p)?;
                    Ok(("tenant".into(), "cluster".into(), None))
                })
                .await
                .is_err()
            );
            assert_eq!(session, before);
            assert_eq!(verifier.0.load(Ordering::Relaxed), 2);
            let valid = args(&["3", "AUTH", "u", "p", "SETNAME", "new"]);
            assert!(matches!(
                session.hello(&valid, None),
                RespValue::SimpleError(_)
            ));
            assert_eq!(session, before);
            if authenticated {
                let denied = negotiate_hello(&mut session, &valid, async |_, _| {
                    Ok(("other".into(), "cluster".into(), None))
                })
                .await;
                assert!(
                    matches!(denied, Err(RespValue::SimpleError(msg)) if msg.starts_with(b"NOPERM"))
                );
                assert_eq!(session, before);
            }
        }
    }

    #[tokio::test]
    async fn hello_commits_verified_changes_and_preserves_anonymous_policy() {
        let verifier = Verifier(AtomicUsize::new(0));
        let name = "x".repeat(128);
        let request = args(&["3", "auth", "u", "p", "setname", &name]);
        let mut engine = SessionState::new(7, "tenant", "cluster", true);
        let mut gateway = SessionState::new(7, "", "cluster", true);
        let version_only = args(&["3"]);
        let before = engine.clone();
        assert_eq!(
            engine.hello(&version_only, None),
            RespValue::error(kvstore::engine::ERR_NOAUTH)
        );
        assert_eq!(engine, before);
        negotiate_hello(&mut gateway, &version_only, async |_, _| panic!())
            .await
            .unwrap();
        assert!(!gateway.authenticated);
        assert_eq!(gateway.resp_version, RespVersion::Resp3);
        gateway.resp_version = RespVersion::Resp2;
        for _ in 0..2 {
            let reply = engine.hello(&request, Some(&verifier));
            assert!(matches!(reply, RespValue::Map(_)));
            assert_eq!(
                negotiate_hello(&mut gateway, &request, async |u, p| {
                    verifier.verify(u, p)?;
                    Ok(("tenant".into(), "cluster".into(), None))
                })
                .await,
                Ok(reply)
            );
            assert_eq!(gateway, engine);
            assert!(gateway.authenticated);
            assert_eq!(gateway.namespace, "tenant");
            assert_eq!(gateway.client_name.as_deref(), Some(name.as_str()));
            assert_eq!(gateway.resp_version, RespVersion::Resp3);
            let clear = args(&["2", "SETNAME", ""]);
            engine.hello(&clear, None);
            negotiate_hello(&mut gateway, &clear, async |_, _| panic!())
                .await
                .unwrap();
            assert_eq!(gateway, engine);
            assert_eq!(gateway.client_name, None);
            assert_eq!(gateway.resp_version, RespVersion::Resp2);
        }
        assert_eq!(verifier.0.load(Ordering::Relaxed), 4);
    }
}
