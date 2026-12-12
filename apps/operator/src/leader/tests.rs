use super::*;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::BodyExt;
use kube::client::Body;
use std::{future::Future, pin::Pin};
use tokio::time::advance;
use tower_test::mock;

type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

struct FrozenClock;

impl Clock for FrozenClock {
    fn now_ms(&self) -> u64 {
        1_700_000_000_000
    }
}

fn setup() -> (LeaseElector, mock::Handle<Request<Body>, Response<Body>>) {
    let (service, handle) = mock::pair();
    let config = LeaderElectionConfig {
        lease_name: "gamja-operator-leader".to_owned(),
        namespace: "gamja-system".to_owned(),
        holder_identity: "replica-a".to_owned(),
        lease_duration: Duration::from_secs(15),
        renew_period: Duration::from_secs(5),
    };
    let elector = LeaseElector::new(
        Client::new(service, "gamja-system"),
        config,
        Arc::new(FrozenClock),
    );
    (elector, handle)
}

fn response(status: StatusCode, body: &impl serde::Serialize) -> TestResult<Response<Body>> {
    Ok(Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(body)?))?)
}

fn status(code: StatusCode, reason: &str) -> TestResult<Response<Body>> {
    response(
        code,
        &serde_json::json!({
            "kind": "Status",
            "apiVersion": "v1",
            "status": "Failure",
            "reason": reason,
            "message": reason,
            "code": code.as_u16(),
        }),
    )
}

async fn next_request(
    handle: &mut mock::Handle<Request<Body>, Response<Body>>,
    mut election: Pin<&mut impl Future<Output = ()>>,
    method: Method,
) -> TestResult<(Request<Body>, mock::SendResponse<Response<Body>>)> {
    let (request, reply) = timeout_at(Instant::now() + Duration::from_secs(3), async {
        tokio::select! {
            biased;
            () = &mut election => None,
            request = handle.next_request() => request,
        }
    })
    .await?
    .ok_or("election or API stopped")?;
    assert_eq!(request.method(), method);
    Ok((request, reply))
}

async fn written_lease(request: Request<Body>) -> TestResult<Lease> {
    Ok(serde_json::from_slice(
        &request.into_body().collect().await?.to_bytes(),
    )?)
}

async fn next_term(
    leader: &mut watch::Receiver<Option<Leadership>>,
    mut election: Pin<&mut impl Future<Output = ()>>,
) -> TestResult<Leadership> {
    timeout_at(Instant::now() + Duration::from_millis(10), async {
        tokio::select! {
            biased;
            () = &mut election => Err("election stopped".into()),
            changed = leader.changed() => {
                changed?;
                leader.borrow_and_update().clone().ok_or("no leadership term".into())
            }
        }
    })
    .await?
}

#[tokio::test(start_paused = true)]
async fn stalled_holder_stops_before_get_start_follower_can_replace() -> TestResult<()> {
    for (skew_ms, snapshot_ms) in [(1000, 1100), (2498, 2499)] {
        let (elector, mut api) = setup();
        let timing = LeaseTiming::from_config(&elector.config);
        let (_shutdown, stop) = watch::channel(false);
        let (leader, mut terms) = watch::channel(None);
        let mut election = std::pin::pin!(elector.run(leader, stop));

        // A pre-upgrade 15/5 follower starts its GET before the new holder writes.
        let get_started = Instant::now();
        advance(Duration::from_millis(skew_ms)).await;
        let (_, read) = next_request(&mut api, election.as_mut(), Method::GET).await?;
        read.send_response(status(StatusCode::NOT_FOUND, "NotFound")?);
        let (create, reply) = next_request(&mut api, election.as_mut(), Method::POST).await?;
        let mut lease = written_lease(create).await?;
        lease.metadata.resource_version = Some("1".into());
        reply.send_response(response(StatusCode::CREATED, &lease)?);
        let mut term = next_term(&mut terms, election.as_mut()).await?;

        sleep_until(get_started + Duration::from_millis(snapshot_ms)).await;
        assert!(Instant::now() < get_started + Duration::from_millis(2500));
        let snapshot = lease;
        let ttl = snapshot
            .spec
            .and_then(|spec| spec.lease_duration_seconds)
            .ok_or("missing advertised TTL")?;
        let replace_at = get_started + Duration::from_secs(ttl.cast_unsigned().into());

        // Leave the renewal uncommitted, so the follower's conditional PUT can succeed.
        sleep_until(get_started + Duration::from_millis(skew_ms) + timing.renew_period).await;
        let (renew, _stalled) = next_request(&mut api, election.as_mut(), Method::PUT).await?;
        assert_eq!(
            written_lease(renew).await?.metadata.resource_version,
            snapshot.metadata.resource_version
        );
        assert!(Instant::now() < replace_at);
        timeout_at(replace_at, term.lost()).await?;
        assert!(Instant::now() <= replace_at);
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn renewal_ready_at_expiry_starts_a_new_term_after_controller_stops() -> TestResult<()> {
    let (elector, mut api) = setup();
    let timing = LeaseTiming::from_config(&elector.config);
    let (_shutdown, stop) = watch::channel(false);
    let (leader, mut terms) = watch::channel(None);
    let election = elector.run(leader, stop);
    tokio::pin!(election);

    let (_, read) = next_request(&mut api, election.as_mut(), Method::GET).await?;
    read.send_response(status(StatusCode::NOT_FOUND, "NotFound")?);
    let (create, reply) = next_request(&mut api, election.as_mut(), Method::POST).await?;
    let mut lease = written_lease(create).await?;
    lease.metadata.resource_version = Some("1".to_owned());
    reply.send_response(response(StatusCode::CREATED, &lease)?);

    let old_term = next_term(&mut terms, election.as_mut()).await?;
    let deadline = *old_term.0.borrow();
    let mut controller_term = old_term.clone();
    let controller = tokio::spawn(async move { controller_term.lost().await });

    advance(timing.renew_period).await;
    let (renew, reply) = next_request(&mut api, election.as_mut(), Method::PUT).await?;
    assert_eq!(timing.api_budget, Duration::from_millis(2500));
    assert_eq!(deadline - Instant::now(), Duration::from_millis(1500));
    lease = written_lease(renew).await?;
    lease.metadata.resource_version = Some("2".to_owned());

    // Drive the controller to the fence without polling the elector. On the next
    // elector poll, both the renewal response and the old term's timeout are ready.
    sleep_until(deadline).await;
    controller.await?;
    assert_eq!(Instant::now(), deadline);
    reply.send_response(response(StatusCode::OK, &lease)?);

    let fresh_term = next_term(&mut terms, election.as_mut()).await?;
    assert!(!fresh_term.0.same_channel(&old_term.0));
    assert_eq!(*old_term.0.borrow(), deadline);
    assert_eq!(*fresh_term.0.borrow(), deadline + timing.renew_period);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn delayed_commit_with_matching_timestamps_cannot_inherit_retry_deadline() -> TestResult<()> {
    let (elector, mut api) = setup();
    let timing = LeaseTiming::from_config(&elector.config);
    let previous = Lease {
        metadata: ObjectMeta {
            name: Some(elector.config.lease_name.clone()),
            resource_version: Some("1".to_owned()),
            ..ObjectMeta::default()
        },
        ..Lease::default()
    };
    let (_shutdown, stop) = watch::channel(false);
    let (leader, terms) = watch::channel(None);
    let election = elector.run(leader, stop);
    tokio::pin!(election);

    let (_, read) = next_request(&mut api, election.as_mut(), Method::GET).await?;
    read.send_response(response(StatusCode::OK, &previous)?);
    let (first, first_reply) = next_request(&mut api, election.as_mut(), Method::PUT).await?;
    let mut first = written_lease(first).await?;
    let first_started = Instant::now();
    let first_deadline = first_started + timing.authority_window;

    // The first PUT times out, then commits after the next GET has taken its snapshot.
    advance(timing.api_budget).await;
    let (_, stale_read) = next_request(&mut api, election.as_mut(), Method::GET).await?;
    let stale = response(StatusCode::OK, &previous)?;
    first.metadata.resource_version = Some("2".to_owned());
    first_reply.send_response(response(StatusCode::OK, &first)?);
    stale_read.send_response(stale);

    let (retry, conflict) = next_request(&mut api, election.as_mut(), Method::PUT).await?;
    let retry = written_lease(retry).await?;
    let retry_deadline = Instant::now() + timing.authority_window;
    assert!(retry_deadline > first_deadline);
    assert_eq!(
        retry.metadata.resource_version,
        previous.metadata.resource_version
    );
    assert_eq!(
        retry.spec, first.spec,
        "the frozen clock makes both specs identical"
    );

    // The retry cannot commit and its conflict arrives after the API timeout.
    advance(timing.api_budget).await;
    let (_, read) = next_request(&mut api, election.as_mut(), Method::GET).await?;
    conflict.send_response(status(StatusCode::CONFLICT, "Conflict")?);
    assert!(Instant::now() >= first_deadline);
    assert!(Instant::now() < retry_deadline);
    read.send_response(response(StatusCode::OK, &first)?);

    let (_, _read) = next_request(&mut api, election.as_mut(), Method::GET).await?;
    assert!(
        !terms.has_changed()?,
        "the first write must never receive the retry's term"
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn delayed_snapshot_dates_each_resource_version_from_completion() -> TestResult<()> {
    for ttl in [2, 10] {
        let (elector, mut api) = setup();
        let (tx, leader) = watch::channel(None);
        let (_stop, shutdown) = watch::channel(false);
        let mut election = std::pin::pin!(elector.run(tx, shutdown));
        let started = Instant::now();
        let (_, reply) = next_request(&mut api, election.as_mut(), Method::GET).await?;
        advance(Duration::from_millis(1700)).await;
        let lease = Lease {
            metadata: ObjectMeta {
                resource_version: Some("1".into()),
                ..Default::default()
            },
            spec: Some(LeaseSpec {
                holder_identity: Some("replica-b".into()),
                lease_duration_seconds: Some(ttl),
                ..Default::default()
            }),
        };
        advance(Duration::from_millis(100)).await;
        let expires = Instant::now() + Duration::from_secs(ttl.cast_unsigned().into());
        reply.send_response(response(StatusCode::OK, &lease)?);
        loop {
            let (request, reply) = next_request(&mut api, election.as_mut(), Method::GET).await?;
            assert!(leader.borrow().is_none());
            assert!(request.uri().path().ends_with("/gamja-operator-leader"));
            reply.send_response(response(StatusCode::OK, &lease)?);
            if Instant::now() >= expires {
                break;
            }
        }
        let (request, _reply) = next_request(&mut api, election.as_mut(), Method::PUT).await?;
        assert_eq!(Instant::now(), expires);
        assert!(Instant::now() <= started + Duration::from_secs(15));
        assert_eq!(
            written_lease(request)
                .await?
                .metadata
                .resource_version
                .as_deref(),
            Some("1")
        );
    }
    Ok(())
}

#[tokio::test]
async fn lease_budget_covers_a_missed_poll_observation_and_acquisition() {
    let (mut elector, _) = setup();
    for seconds in 2..=60 {
        for period in 1..seconds {
            elector.config.lease_duration = Duration::from_secs(seconds);
            elector.config.renew_period = Duration::from_secs(period);
            let timing = LeaseTiming::from_config(&elector.config);
            assert!(timing.api_budget > Duration::ZERO);
            assert!(timing.renew_period < timing.authority_window);
            assert!(
                timing.authority_window + elector.config.lease_duration / 6 <= timing.lease_ttl
            );
            assert!(
                timing.follower_period + timing.api_budget * 2 + timing.lease_ttl
                    <= elector.config.lease_duration
            );
        }
    }
}
