use super::*;
use crate::{crypto::StaticAutoUnseal, tests::open_test_vault};
use std::sync::Arc;

mod routed;

fn assert_keys(
    store: &VaultStore,
    keys: &KeyHierarchy,
    winner: &Signer,
    count: usize,
) -> Result<()> {
    assert!(ensure_signing_key(store, keys)? == *winner);
    let ptr = pointer(store)?.unwrap().0;
    assert_eq!(ptr.kid, winner.0);
    assert_eq!(ptr.generation, count as u64);
    let mut seen = 0;
    visit_keys(store, |_, key| {
        seen += 1;
        assert_eq!(key.retired_at_ms.is_none(), key.kid == ptr.kid);
        Ok(())
    })?;
    assert_eq!(seen, count);
    // The routed restart and promotion fixture also checks the durable cutoff.
    let doc = verification_keys(store, &winner.0, u64::MAX)?;
    let public = doc["keys"].as_array().unwrap();
    assert_eq!(public.len(), 1);
    assert_eq!(public[0]["kid"], winner.0);
    Ok(())
}

#[tokio::test]
async fn signer_follows_rotation_between_pointer_and_key_reads() -> Result<()> {
    let h = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([1; 32]))).await?;
    h.svc.keys.try_bootstrap_auto_unseal()?;
    let store = &h.svc.store;
    let keys = &h.svc.keys;
    let first = ensure_signing_key(store, keys)?;
    let mut current = pointer(store)?.unwrap();
    assert_eq!(current.0.kid, first.0);

    let winner = rotate_signing_key(store, keys)?;
    let (key, _) = pointed_key(store, &mut current)?;
    assert!(unseal(keys, key)? == winner);
    assert_eq!(current.0.kid, winner.0);
    assert_eq!(current.0.generation, 2);
    assert_eq!(current.1, pointer(store)?.unwrap().1);

    // A stable pointer naming a retired key is still corruption.
    current.0.kid = first.0;
    store.put_json(
        store.ids.idp_tokens,
        PK_JWKS_PREFIX,
        ACTIVE,
        &current.0,
        |_| {},
    )?;
    assert!(matches!(
        ensure_signing_key(store, keys),
        Err(Error::Corruption(_))
    ));
    Ok(())
}

#[tokio::test]
async fn adopting_a_legacy_signer_cannot_satisfy_a_concurrent_rotation() -> Result<()> {
    let h = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([1; 32]))).await?;
    h.svc.keys.try_bootstrap_auto_unseal()?;
    let store = &h.svc.store;
    let keys = &h.svc.keys;
    let (key, der) = generate(keys)?;
    let mut legacy = serde_json::to_value(&key).unwrap();
    legacy["active"] = true.into();
    store.put_json(
        store.ids.idp_tokens,
        PK_JWKS_PREFIX,
        &key.kid,
        &legacy,
        |_| {},
    )?;
    let ensure = snapshot(store)?;
    let rotation = snapshot(store)?;
    assert!(ensure.pointer.is_none() && rotation.pointer.is_none());
    let adopted = publish(store, keys, ensure, false)?;
    assert!(adopted == (key.kid, der));
    assert!(matches!(
        publish(store, keys, rotation, true),
        Err(Error::Conflict(_))
    ));
    assert_keys(store, keys, &adopted, 1)?;
    let next = rotate_signing_key(store, keys)?;
    assert_ne!(next.0, adopted.0);
    assert_keys(store, keys, &next, 2)
}

#[tokio::test]
async fn bootstrap_rejects_ambiguity_and_preserves_verification_keys_across_pages() -> Result<()> {
    let h = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([1; 32]))).await?;
    h.svc.keys.try_bootstrap_auto_unseal()?;
    let store = h.svc.store.clone();
    let keys = h.svc.keys.clone();
    let (key, der) = generate(&keys)?;
    let legacy = |kid: &str, active: bool| -> Result<()> {
        let mut value = serde_json::to_value(&key).unwrap();
        value["kid"] = kid.into();
        value["active"] = active.into();
        value.as_object_mut().unwrap().remove("retired_at_ms");
        store.put_json(store.ids.idp_tokens, PK_JWKS_PREFIX, kid, &value, |_| {})
    };
    let prior = contracts::table::MAX_QUERY_LIMIT;
    for i in 0..prior {
        legacy(&format!("before-{i}"), i == 0)?;
    }
    legacy(&key.kid, true)?;
    assert!(matches!(
        ensure_signing_key(&store, &keys),
        Err(Error::Corruption(_))
    ));
    assert!(rotate_signing_key(&store, &keys).is_err());
    assert!(pointer(&store)?.is_none());
    legacy("before-0", false)?;
    assert_eq!(ensure_signing_key(&store, &keys)?, (key.kid.clone(), der));
    let next = rotate_signing_key(&store, &keys)?;
    assert_ne!(next.0, key.kid);
    let doc = jwks_document(&store, &keys)?;
    let public = doc["keys"].as_array().unwrap();
    assert_eq!(public.len(), prior + 2);
    for kid in [&key.kid, &next.0] {
        assert!(public.iter().any(|jwk| jwk["kid"] == *kid));
    }
    // A corrupt verification row beyond the first page fails the whole document.
    store.put_json(
        store.ids.idp_tokens,
        PK_JWKS_PREFIX,
        "z-last",
        &false,
        |_| {},
    )?;
    assert!(matches!(
        jwks_document(&store, &keys),
        Err(Error::Corruption(_))
    ));
    assert!(ensure_signing_key(&store, &keys)? == next);
    store.delete_item(store.ids.idp_tokens, PK_JWKS_PREFIX, &next.0)?;
    assert!(matches!(
        ensure_signing_key(&store, &keys),
        Err(Error::Corruption(_))
    ));
    Ok(())
}

#[tokio::test]
async fn discovery_bounds_retention_without_losing_the_signer() -> Result<()> {
    let h = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([1; 32]))).await?;
    h.svc.keys.try_bootstrap_auto_unseal()?;
    let store = &h.svc.store;
    let keys = &h.svc.keys;
    let first = ensure_signing_key(store, keys)?.0;
    for _ in 0..18 {
        rotate_signing_key(store, keys)?;
    }
    let winner = ensure_signing_key(store, keys)?;
    assert_keys(store, keys, &winner, 19)?;
    let (mut old, _) = store
        .get_json_with_raw::<StoredJwkKey>(store.ids.idp_tokens, PK_JWKS_PREFIX, &first)?
        .unwrap();
    let last = old.retirement_confirmed_at_ms.unwrap() / 1000
        + DEFAULT_TOKEN_TTL_SECS
        + Validation::new(Algorithm::ES256).leeway;
    let contains = |now| -> Result<bool> {
        let doc = verification_keys(store, &winner.0, now)?;
        Ok(doc["keys"]
            .as_array()
            .unwrap()
            .iter()
            .any(|k| k["kid"] == first))
    };
    assert!(contains(last - 1)?);
    assert!(contains(last)?);
    assert!(!contains(last + 1)?);
    // Pre-upgrade rotations recorded only the pre-transaction timestamp.
    let mut legacy = serde_json::to_value(&old).unwrap();
    legacy
        .as_object_mut()
        .unwrap()
        .remove("retirement_confirmed_at_ms");
    assert!(legacy.get("retirement_pending").is_none());
    let provisional = old.retired_at_ms.unwrap() / 1000
        + DEFAULT_TOKEN_TTL_SECS
        + Validation::new(Algorithm::ES256).leeway;
    store.put_json(
        store.ids.idp_tokens,
        PK_JWKS_PREFIX,
        &first,
        &legacy,
        |_| {},
    )?;
    assert!(contains(provisional + 1)?);
    store.put_json(store.ids.idp_tokens, PK_JWKS_PREFIX, &first, &old, |_| {})?;

    // Force the winner below the old descending query limit, regardless of RNG.
    for i in 0..17 {
        old.kid = format!("z-{i}");
        store.put_json(store.ids.idp_tokens, PK_JWKS_PREFIX, &old.kid, &old, |_| {})?;
    }
    for _ in 0..2 {
        let doc = jwks_document(store, keys)?;
        assert_eq!(doc["keys"].as_array().unwrap().len(), 36);
        assert!(ensure_signing_key(store, keys)? == winner);
    }
    old.retirement_confirmed_at_ms = None;
    store.put_json(store.ids.idp_tokens, PK_JWKS_PREFIX, &old.kid, &old, |_| {})?;
    let doc = verification_keys(store, &winner.0, u64::MAX)?;
    let remaining = doc["keys"].as_array().unwrap();
    assert_eq!(remaining.len(), 2);
    assert!(remaining.iter().any(|k| k["kid"] == winner.0));
    assert!(remaining.iter().any(|k| k["kid"] == old.kid));

    store.delete_item(store.ids.idp_tokens, PK_JWKS_PREFIX, &winner.0)?;
    assert!(matches!(
        jwks_document(store, keys),
        Err(Error::Corruption(_))
    ));
    assert_eq!(pointer(store)?.unwrap().0.kid, winner.0);
    Ok(())
}
