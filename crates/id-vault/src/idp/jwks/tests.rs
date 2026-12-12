use super::*;
use crate::{
    crypto::StaticAutoUnseal,
    tests::{TestVaultHandle, open_test_vault},
};
use std::{path::Path, sync::Arc};
use table::engine::TableEngine;
use volume::{Limits, Store, device::Group};

fn open_shard(h: &TestVaultHandle, path: &Path) -> Result<(VaultStore, KeyHierarchy)> {
    let fresh = !path.exists();
    let group = if fresh {
        Group::create_image(path, 32 << 20)?
    } else {
        Group::open(&[path.to_owned()])?
    };
    let engine = Arc::new(TableEngine::new(
        Arc::new(Store::new(group, Limits::default())?),
        h.engine.slab_port().clone(),
    ));
    let ids = h.svc.store.ids;
    if fresh {
        for id in [ids.idp_tokens, ids.vault_kms_audit] {
            engine.create_table(h.engine.get_table_schema(id)?.as_ref())?;
        }
    }
    let store = VaultStore::new(engine, ids);
    let keys = KeyHierarchy::new(
        store.clone(),
        Arc::new(StaticAutoUnseal::from_bytes([7; 32])),
    );
    keys.try_bootstrap_auto_unseal()?;
    Ok((store, keys))
}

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
    Ok(())
}

fn race(store: &VaultStore, keys: &KeyHierarchy, rotate: bool) -> Result<Signer> {
    // Both callers finish their reads before either can commit.
    let first = snapshot(store)?;
    let second = snapshot(store)?;
    std::thread::scope(|scope| {
        let other = scope.spawn(move || publish(store, keys, first, rotate));
        let winner = publish(store, keys, second, rotate)?;
        assert!(other.join().unwrap()? == winner);
        Ok(winner)
    })
}

fn abort_rotation(store: &VaultStore, keys: &KeyHierarchy) -> Result<()> {
    // The pointer condition passes but retirement fails inside the transaction.
    let mut broken = snapshot(store)?;
    broken.key.as_mut().unwrap().1.clear();
    assert!(matches!(
        publish(store, keys, broken, true),
        Err(Error::Conflict(_))
    ));
    Ok(())
}

#[tokio::test]
async fn stale_publishers_and_aborted_rotations_survive_four_shard_restart() -> Result<()> {
    let h = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([1; 32]))).await?;
    let dir = tempfile::tempdir()?;
    let paths = (0..4)
        .map(|i| dir.path().join(format!("shard-{i}.img")))
        .collect::<Vec<_>>();
    let mut winners = Vec::new();
    for path in &paths {
        let (store, keys) = open_shard(&h, path)?;
        let original = race(&store, &keys, false)?;
        assert_keys(&store, &keys, &original, 1)?;
        let winner = race(&store, &keys, true)?;
        assert_ne!(winner.0, original.0);
        abort_rotation(&store, &keys)?;
        assert_keys(&store, &keys, &winner, 2)?;
        winners.push(winner);
    }
    for (path, winner) in paths.iter().zip(winners) {
        let (store, keys) = open_shard(&h, path)?;
        assert_keys(&store, &keys, &winner, 2)?;
        let next = race(&store, &keys, true)?;
        abort_rotation(&store, &keys)?;
        assert_keys(&store, &keys, &next, 3)?;
    }
    Ok(())
}

#[tokio::test]
async fn bootstrap_rejects_ambiguity_and_preserves_verification_keys_across_pages() -> Result<()> {
    let h = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([1; 32]))).await?;
    let dir = tempfile::tempdir()?;
    let (store, keys) = open_shard(&h, &dir.path().join("legacy.img"))?;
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
    store.delete_item(store.ids.idp_tokens, PK_JWKS_PREFIX, &next.0)?;
    assert!(matches!(
        ensure_signing_key(&store, &keys),
        Err(Error::Corruption(_))
    ));
    Ok(())
}
