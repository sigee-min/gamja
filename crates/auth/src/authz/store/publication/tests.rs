//! Two independent gateway authorities over the same transactional table.
#![allow(clippy::unwrap_used, clippy::expect_used)]
use super::*;
use crate::{
    Authority, VerificationFreshness,
    authz::{ActorAuthority, AuthzRequest},
    test_support::{CountingMemTable, loopback_cfg},
};
use contracts::{authz::Principal, iam_actions::s3};
use std::{sync::atomic::Ordering, time::Instant};

const NAME: &str = "ledger";
fn policy(effect: &str) -> String {
    serde_json::json!({"Version":"2012-10-17","Statement":[{"Effect":effect,
        "Principal":{"Gamja":"anonymous"}, "Action":s3::GET_OBJECT,"Resource":"arn:aws:s3:::ledger/*"}]}).to_string()
}

async fn gateway(table: &Arc<CountingMemTable>) -> Result<Arc<Authority>> {
    Authority::new(table.into_client(), loopback_cfg()).await
}

fn write(auth: &Authority, instance: BucketInstance, effect: Option<&str>) -> Result<u64> {
    auth.authz_store().write_bucket_policy(
        &ActorAuthority::root(),
        NAME,
        instance,
        None,
        effect.map(policy),
    )
}

fn read(
    auth: &Authority,
    instance: BucketInstance,
    freshness: VerificationFreshness,
) -> Result<bool> {
    let mut req = AuthzRequest::new(s3::GET_OBJECT, "arn:aws:s3:::ledger/key");
    req.bucket_instance = Some(instance);
    // Evaluate the same Stage 4 path without asynchronous denial telemetry
    // contributing unrelated transactions to the table RPC measurements.
    Ok(auth
        .authorizer()
        .capabilities_with_freshness(&Principal::anonymous(), &[req], freshness)?[0]
        .decision
        .is_allow())
}

fn cached(auth: &Authority, instance: BucketInstance) -> Result<bool> {
    read(auth, instance, VerificationFreshness::CachedDataPlane)
}

fn barrier(auth: &Authority) -> Result<Barrier> {
    Ok(auth
        .authz_store()
        .get_bucket_owner_record(NAME)?
        .unwrap()
        .publication
        .unwrap())
}

async fn fixture() -> Result<(
    Arc<CountingMemTable>,
    Arc<Authority>,
    Arc<Authority>,
    BucketInstance,
)> {
    let table = Arc::new(CountingMemTable::default());
    let a = gateway(&table).await?;
    let b = gateway(&table).await?;
    let instance = a
        .authz_store()
        .record_bucket_owner(NAME, "root", "8:1")?
        .active_instance(NAME)?;
    write(&a, instance, Some("Allow"))?;
    Ok((table, a, b, instance))
}

fn reset(table: &CountingMemTable) {
    table.reset_read_counts();
    table.transact_calls.store(0, Ordering::SeqCst);
}
fn calls(table: &CountingMemTable) -> (usize, usize) {
    (
        table.read_calls(),
        table.transact_calls.load(Ordering::SeqCst),
    )
}

#[tokio::test]
async fn partition_then_writer_failover_fences_cached_allow_before_epoch_sync() -> Result<()> {
    let (table, a, b, i) = fixture().await?;
    let paused = b.authz_store().local_epochs_handle().load_pair();
    let epoch = a.authz_store().epoch_pair()?;
    assert_ne!(epoch, paused);
    reset(&table);
    assert!(cached(&a, i)? && cached(&b, i)?);
    println!("two cold fills {:?}", calls(&table));
    assert_eq!(calls(&table), (6, 2));
    assert_eq!(barrier(&a)?.holders.len(), 2);
    reset(&table);
    assert!(cached(&a, i)? && cached(&b, i)?);
    let mut req = AuthzRequest::new(s3::GET_OBJECT, "arn:aws:s3:::ledger/key");
    req.bucket_instance = Some(i);
    assert!(
        b.authorizer()
            .authorize(&Principal::anonymous(), &req)?
            .is_allow()
    );
    assert_eq!(calls(&table), (0, 0));
    let start = Instant::now();
    assert!(matches!(
        write(&a, i, Some("Deny")),
        Err(Error::ResourceExhausted(_))
    ));
    println!(
        "blocked write {:?}, calls {:?}",
        start.elapsed(),
        calls(&table)
    );
    assert_eq!(calls(&table), (2, 1));
    assert_eq!(barrier(&a)?.holders.len(), 1);
    assert_eq!(barrier(&a)?.closing, Some(epoch.1));
    assert_eq!(a.authz_store().epoch_pair()?, epoch);
    assert!(cached(&b, i)?);
    assert!(read(&b, i, VerificationFreshness::LiveControlPlane)?);
    // The live check observed only the outgoing epoch.
    let paused = b.authz_store().local_epochs_handle().load_pair();
    assert_eq!(paused, epoch);
    drop(a);
    let successor = gateway(&table).await?;
    assert!(matches!(
        cached(&successor, i),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(matches!(
        write(&successor, i, Some("Deny")),
        Err(Error::ResourceExhausted(_))
    ));
    b.authz_store().sync_publications()?;
    assert!(barrier(&b)?.holders.is_empty());
    reset(&table);
    let start = Instant::now();
    write(&successor, i, Some("Deny"))?;
    println!("commit {:?}, calls {:?}", start.elapsed(), calls(&table));
    assert_eq!(calls(&table), (4, 1));
    assert_eq!(b.authz_store().local_epochs_handle().load_pair(), paused);
    assert!(!cached(&b, i)?);
    reset(&table);
    assert!(!cached(&b, i)?);
    assert_eq!(calls(&table), (0, 0));
    assert!(!read(&b, i, VerificationFreshness::LiveControlPlane)?);
    assert!(calls(&table).0 > 0);
    b.sync_authz_epoch()?;
    assert_eq!(
        b.authz_store().local_epochs_handle().load_pair(),
        successor.authz_store().epoch_pair()?
    );
    Ok(())
}

#[tokio::test]
async fn paused_fill_and_lost_ack_prevent_premature_removal() -> Result<()> {
    let (table, a, b, i) = fixture().await?;
    // Pause between registration and inserting the built effective set.
    let fill = b.authz_store().admit_policy(NAME, i)?.unwrap();
    assert!(matches!(
        write(&a, i, None),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(b.authz_store().validate_fill(NAME, &fill.grant).is_err());
    b.sync_authz_epoch()?;
    assert_eq!(barrier(&a)?.holders.len(), 1);
    assert!(matches!(
        write(&a, i, None),
        Err(Error::ResourceExhausted(_))
    ));
    drop(fill);
    table.fail_next_transact.store(true, Ordering::SeqCst);
    assert!(b.sync_authz_epoch().is_err());
    assert!(matches!(
        write(&a, i, None),
        Err(Error::ResourceExhausted(_))
    ));
    table.lose_next_transact_reply.store(true, Ordering::SeqCst);
    assert!(matches!(
        b.sync_authz_epoch(),
        Err(Error::OutcomeUnknown(_))
    ));
    // A durable acknowledgement, even with its reply lost, is authoritative.
    assert!(barrier(&a)?.holders.is_empty());
    write(&a, i, None)?;
    b.sync_authz_epoch()?;
    assert!(!cached(&b, i)?);
    assert!(a.authz_store().get_resource_policy(NAME)?.is_none());
    assert!(matches!(
        write(&a, i, Some("Allow")),
        Err(Error::ResourceExhausted(_))
    ));
    b.sync_authz_epoch()?;
    write(&a, i, Some("Allow"))?;
    assert!(cached(&b, i)?);
    Ok(())
}

#[tokio::test]
async fn stale_session_replay_and_recreation_cannot_transfer_grants() -> Result<()> {
    let (table, a, b, i) = fixture().await?;
    assert!(cached(&b, i)?);
    let key = bucket_owner_s3_key(NAME);
    let (mut old, raw) = b
        .authz_store()
        .load_json_with_raw::<BucketOwnerRecord>(&b.authz_store().resources, &key)?
        .unwrap();
    let old_holder = barrier(&b)?.holders.into_iter().next().unwrap();
    old.publication.as_mut().unwrap().holders.clear();
    let stale_ack = update_owner(&old, &raw)?;
    let restarted = gateway(&table).await?;
    assert!(restarted.authz_store().publication.slots.read().is_empty());
    assert!(cached(&restarted, i)?);
    assert_eq!(barrier(&a)?.holders.len(), 2);
    assert!(matches!(
        write(&a, i, Some("Deny")),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(a.authz_store().resources.apply(&[stale_ack]).is_err());
    restarted.sync_authz_epoch()?;
    assert_eq!(barrier(&a)?.holders, BTreeSet::from([old_holder]));
    assert!(matches!(
        write(&a, i, Some("Deny")),
        Err(Error::ResourceExhausted(_))
    ));
    b.sync_authz_epoch()?;
    write(&a, i, Some("Deny"))?;
    assert!(!cached(&b, i)?);
    let store = a.authz_store();
    let (generation, attempt) = store
        .mark_bucket_owner_deleting(NAME, &i.id(), old.creation_token.as_deref())?
        .unwrap();
    store.finalize_delete_bucket_owner(NAME, &i.id(), generation, attempt)?;
    let new = store
        .record_bucket_owner(NAME, "root", "9:2")?
        .active_instance(NAME)?;
    write(&a, new, Some("Allow"))?;
    assert!(barrier(&a)?.holders.is_empty());
    assert!(cached(&b, new)?);
    assert!(!barrier(&a)?.holders.contains(&old_holder));
    assert!(cached(&b, i).is_err());
    Ok(())
}

#[tokio::test]
async fn delayed_registration_cas_cannot_publish_a_stale_snapshot() -> Result<()> {
    let (table, a, b, i) = fixture().await?;
    // Interleave a commit between reading the owner and admitting B. The
    // stale owner CAS must fail and retry against the new publication.
    *table.after_get.lock() = Some(Box::new(move || {
        write(&a, i, Some("Deny")).unwrap();
    }));
    reset(&table);
    assert!(!cached(&b, i)?);
    assert_eq!(calls(&table).1, 3);
    assert_eq!(barrier(&b)?.holders.len(), 1);
    Ok(())
}

#[tokio::test]
async fn idle_release_fences_a_delayed_registration_from_the_previous_session() -> Result<()> {
    let (table, a, b, instance) = fixture().await?;
    let key = bucket_owner_s3_key(NAME);
    let store = b.authz_store();
    let (_, before) = store
        .load_json_with_raw::<BucketOwnerRecord>(&store.resources, &key)?
        .unwrap();
    assert!(cached(&b, instance)?);
    let registered = store.get_bucket_owner_record(NAME)?.unwrap();
    let delayed = update_owner(&registered, &before)?;
    b.sync_authz_epoch()?;
    b.sync_authz_epoch()?;
    assert!(barrier(&a)?.holders.is_empty());
    drop(b);
    let restarted = gateway(&table).await?;
    assert!(restarted.authz_store().resources.apply(&[delayed]).is_err());
    assert!(barrier(&a)?.holders.is_empty());
    assert!(cached(&restarted, instance)?);
    assert_eq!(barrier(&a)?.holders.len(), 1);
    Ok(())
}
