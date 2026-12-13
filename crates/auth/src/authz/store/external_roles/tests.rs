use super::*;
use crate::{
    Authority,
    authz::{ActorAuthority, UpsertNamespaceInput, UpsertRoleInput},
    identity::IdentityProvider,
    test_support::{CountingMemTable, loopback_cfg},
};
use contracts::iam_actions::sts::ASSUME_ROLE_WITH_WEB_IDENTITY as ACTION;
use serde_json::{Value, json};

const TOKEN: &str = "fixture-token-for-directory-status-1105";

fn config() -> crate::Config {
    let mut cfg = loopback_cfg();
    cfg.providers.oidc = Some(crate::OidcConfig::new("https://cobalt.example", "console"));
    cfg.providers.scim.enabled = true;
    cfg.providers.scim.static_bearer_token = Some(zeroize::Zeroizing::new(TOKEN.into()));
    cfg.authz.quotas.max_namespaces = 0;
    cfg.authz.quotas.max_roles_per_namespace = 0;
    cfg.authz.quotas.max_list_page_size = 2;
    cfg
}

async fn fixture() -> Result<(Arc<Authority>, Arc<CountingMemTable>, Identity)> {
    let table = Arc::new(CountingMemTable::default());
    let auth = Authority::new(table.into_client(), config()).await?;
    let id = Identity {
        provider: IdentityProvider::Oidc,
        issuer: "https://cobalt.example".into(),
        subject: "quartz-97".into(),
        ..Default::default()
    };
    Ok((auth, table, id))
}

fn namespace(store: &AuthzStore, name: &str) -> Result<()> {
    store.upsert_namespace(
        &ActorAuthority::root(),
        UpsertNamespaceInput {
            namespace: name.into(),
            display_name: None,
            description: None,
            boundary_policy_json: None,
        },
    )?;
    Ok(())
}

fn allow(principal: Value) -> Value {
    json!({"Effect":"Allow","Principal":principal,"Action":ACTION})
}

fn role(
    store: &AuthzStore,
    ns: &str,
    name: &str,
    admin: bool,
    enabled: bool,
    statements: Value,
) -> Result<()> {
    store.upsert_role(
        &ActorAuthority::root(),
        UpsertRoleInput {
            namespace: ns.into(),
            name: name.into(),
            description: None,
            trust_policy_json: json!({"Version":"2012-10-17","Statement":statements}).to_string(),
            attached_policies: vec![],
            inline_policy_json: None,
            permission_boundary: None,
            max_session_secs: 3600,
            allow_console_admin: admin,
            enabled,
        },
    )?;
    Ok(())
}

#[tokio::test]
async fn matches_exhaustive_order_across_pages_and_rechecks_time() -> Result<()> {
    let (auth, _, id) = fixture().await?;
    let store = auth.authz_store();
    let any = allow(json!("*"));
    for ns in ["alpine", "delta", "zircon"] {
        namespace(store, ns)?;
    }
    role(store, "alpine", "a-disabled", true, false, json!([any]))?;
    role(store, "alpine", "b-general", false, true, json!([any]))?;
    let mut timed = allow(json!({"Federated":"https://cobalt.example"}));
    timed["Condition"] =
        json!({"NumericLessThan":{"aws:EpochTime":"100"},"StringEquals":{"gamja:sub":id.subject}});
    role(
        store,
        "alpine",
        "c-temporary",
        true,
        true,
        json!([timed, timed]),
    )?;
    let mut dynamic = allow(json!({"Federated":"https://*.example"}));
    dynamic["Condition"] = json!({"StringLike":{"gamja:sub":"quartz-*"}});
    role(store, "delta", "custodian", true, true, json!([dynamic]))?;
    role(store, "zircon", "admin", true, true, json!([any]))?;
    let index = store.build_index(&auth.authorizer, store.epoch()?)?;
    for (now, expected) in [(99, "c-temporary"), (100, "custodian")] {
        let mut oracle = Vec::new();
        for ns in ["alpine", "delta", "zircon"] {
            let mut cursor = None;
            loop {
                let page = store.list_roles(ns, cursor.as_deref(), 2)?;
                for role in page.items {
                    if role.enabled && trusted(&auth.authorizer, &role, &id, ACTION, now)? {
                        oracle.push(role);
                    }
                }
                cursor = page.next_cursor;
                if cursor.is_none() {
                    break;
                }
            }
        }
        oracle.sort_by_key(|r| !r.allow_console_admin);
        let selected = store
            .select_candidates(
                &index,
                |r| trusted(&auth.authorizer, r, &id, ACTION, now),
                &id,
            )?
            .ok_or(Error::Unauthorized)?;
        assert_eq!(selected.arn(), oracle[0].arn());
        assert_eq!(selected.name, expected);
    }
    Ok(())
}

#[tokio::test]
async fn warm_reads_and_evaluations_ignore_unrelated_tenants() -> Result<()> {
    let (auth, table, id) = fixture().await?;
    let store = auth.authz_store();
    namespace(store, "winter")?;
    let mut exact = allow(json!("*"));
    exact["Condition"] = json!({"StringEquals":{"gamja:sub":id.subject}});
    role(
        store,
        "winter",
        "night-watch",
        false,
        true,
        json!([exact, allow(json!("*"))]),
    )?;
    for count in [0, 12] {
        for i in 0..count {
            let ns = format!("tenant-{i}");
            namespace(store, &ns)?;
            let mut other = allow(json!("*"));
            other["Condition"] = json!({"StringEquals":{"gamja:sub":ns}});
            role(store, &ns, "absent", true, true, json!([other]))?;
            role(
                store,
                &ns,
                "foreign",
                true,
                true,
                json!([allow(json!({"Federated":"https://other.example"}))]),
            )?;
        }
        let lookup = || store.select_external_role(&auth.authorizer, &id, ACTION);
        assert!(lookup()?.is_some());
        let before = table.list_calls();
        table.reset_read_counts();
        assert_eq!(lookup()?.ok_or(Error::Unauthorized)?.name, "night-watch");
        assert_eq!(table.list_calls(), before);
        assert_eq!(table.get_calls(), 2);
        assert_eq!(table.batch_get_key_counts(), [1]);
        let mut calls = 0;
        let index = store
            .external_roles
            .current
            .load_full()
            .ok_or(Error::NotFound)?;
        store.select_candidates(
            &index,
            |r| {
                calls += 1;
                trusted(&auth.authorizer, r, &id, ACTION, 1)
            },
            &id,
        )?;
        assert_eq!(calls, 1);
    }
    Ok(())
}

#[tokio::test]
async fn remote_revocation_during_build_and_after_publication() -> Result<()> {
    let (auth, table, id) = fixture().await?;
    let store = auth.authz_store();
    let remote = AuthzStore::new(table.into_client(), store.quotas())?;
    namespace(&remote, "winter")?;
    let grant = allow(json!("*"));
    let mut deny = grant.clone();
    deny["Effect"] = json!("Deny");
    let update = |rules| role(&remote, "winter", "navigator", false, true, rules);
    update(json!([grant]))?;
    let mut builds = 0;
    let selected = store.external_roles.resolve(
        || Ok(store.epoch_pair()?.0),
        |version| {
            let index = store.build_index(&auth.authorizer, version)?;
            builds += 1;
            if builds == 1 {
                update(json!([grant, deny]))?;
            }
            Ok(index)
        },
        |index| {
            assert_eq!(index.epoch, remote.epoch_pair()?.0);
            store.select_candidates(index, |r| trusted(&auth.authorizer, r, &id, ACTION, 1), &id)
        },
    )?;
    assert!(selected.is_none());
    assert_eq!(builds, 2);
    update(json!([grant]))?;
    assert!(
        auth.resolve_role_for_external_identity(&id, ACTION)
            .await?
            .is_some()
    );
    update(json!([grant, deny]))?;
    assert!(
        auth.resolve_role_for_external_identity(&id, ACTION)
            .await?
            .is_none()
    );
    Ok(())
}

#[test]
fn freshness_failure_and_continuous_races_fail_closed() {
    let cache = CandidateCache::default();
    let build = |epoch| {
        Ok(Index {
            epoch,
            ..Default::default()
        })
    };
    let mut reads = 0;
    let result = cache.resolve(
        || {
            reads += 1;
            if reads == 4 {
                Err(Error::backend_message("epoch unavailable"))
            } else {
                Ok(1)
            }
        },
        build,
        |_| Ok(true),
    );
    assert!(result.is_err());
    assert!(
        cache
            .resolve(|| Err(Error::Unauthorized), build, |_| Ok(true))
            .is_err()
    );
    let version = std::cell::Cell::new(1);
    let result = cache.resolve(
        || Ok(version.get()),
        build,
        |_| {
            version.set(version.get() + 1);
            Ok(true)
        },
    );
    assert!(matches!(result, Err(Error::Unauthorized)));
    assert_eq!(version.get(), 1 + DEFAULT_CAS_RETRIES as u64);
}

#[tokio::test]
async fn live_scim_deactivation_denies_a_warm_grant() -> Result<()> {
    let (auth, table, id) = fixture().await?;
    let store = auth.authz_store();
    namespace(store, "winter")?;
    role(
        store,
        "winter",
        "guide",
        false,
        true,
        json!([allow(json!("*"))]),
    )?;
    let remote = Authority::new(table.into_client(), config()).await?;
    let response = remote
        .handle_scim(
            &http::Method::POST,
            "/scim/v2/Users",
            "",
            Some(&format!("Bearer {TOKEN}")),
            br#"{"userName":"quartz-97","active":true}"#,
        )
        .await?;
    assert_eq!(response.status(), 201);
    let epoch = store.epoch()?;
    assert!(
        auth.resolve_role_for_external_identity(&id, ACTION)
            .await?
            .is_some()
    );
    let mut user = remote.load_all_scim_users().await?.remove(0);
    let (_, raw) = remote
        .idp_directory
        .get_user(&user.id)?
        .ok_or(Error::NotFound)?;
    user.active = false;
    remote.idp_directory.update_user(&user, &raw)?;
    assert_eq!(store.epoch()?, epoch);
    assert!(matches!(
        auth.resolve_role_for_external_identity(&id, ACTION).await,
        Err(Error::Unauthorized)
    ));
    Ok(())
}

#[test]
fn finite_limits_stop_without_reading_past_the_boundary() -> Result<()> {
    for (limit, expected, pages) in [(1, 1, 1), (2, 2, 1), (3, 3, 2), (0, 4, 2), (u64::MAX, 4, 2)] {
        let mut reads = 0;
        let mut visited = Vec::new();
        visit_pages(
            limit,
            |cursor| {
                reads += 1;
                Ok(match cursor {
                    None => PageResult {
                        items: vec![1, 2],
                        next_cursor: Some("second".into()),
                    },
                    Some("second") => PageResult {
                        items: vec![3, 4],
                        next_cursor: None,
                    },
                    _ => return Err(Error::NotFound),
                })
            },
            |item| {
                visited.push(item);
                Ok(())
            },
        )?;
        assert_eq!(visited, (1..=expected).collect::<Vec<_>>());
        assert_eq!(reads, pages);
    }
    Ok(())
}

#[tokio::test]
async fn concurrent_cold_requests_share_one_build() -> Result<()> {
    use std::sync::{
        Barrier,
        atomic::{AtomicUsize, Ordering},
    };
    let cache = Arc::new(CandidateCache::default());
    let builds = Arc::new(AtomicUsize::new(0));
    let start = Arc::new(Barrier::new(4));
    let mut tasks = Vec::new();
    for _ in 0..4 {
        let (cache, builds, start) = (cache.clone(), builds.clone(), start.clone());
        tasks.push(tokio::task::spawn_blocking(move || {
            let mut first = true;
            cache.resolve(
                || {
                    if first {
                        first = false;
                        start.wait();
                    }
                    Ok(12)
                },
                |epoch| {
                    builds.fetch_add(1, Ordering::Relaxed);
                    Ok(Index {
                        epoch,
                        ..Default::default()
                    })
                },
                |index| Ok(index.epoch),
            )
        }));
    }
    for task in tasks {
        assert_eq!(task.await.map_err(|_| Error::Unauthorized)??, 12);
    }
    assert_eq!(builds.load(Ordering::Relaxed), 1);
    Ok(())
}
