//! A producer may be suspended across expiry, even inside a remote PUT.
//! Check the reservation before dispatch. Only its revision can publish a
//! root or register a segment. Recover late writes even if the producer dies
//! before receiving a reply, using a bounded page of the private namespace.
use super::*;

impl Stage {
    pub(super) fn require_pending(&self, state: &State) -> Result<()> {
        let expected = ChunkId::from_bytes(&encoded(&Obligation::Pending(self.clone()))?);
        match load_upload_kv::<Obligation>(state, &self.entry())? {
            Some((Obligation::Pending(_), rev)) if rev == expected => Ok(()),
            _ => Err(Error::unknown()),
        }
    }
}

pub(super) fn sweep(state: &State, limit: usize) -> Result<()> {
    let cursor = &state.tables.blob_after;
    let after = cursor.lock().clone();
    let page = state.objects.list_objects(
        state.config.dataset,
        "private/blobs/",
        after.as_deref(),
        limit.min(32),
    )?;
    *cursor.lock() = page.next_cursor;
    for object in page.objects {
        let _ = retire_unowned(state, object);
    }
    Ok(())
}

fn retire_unowned(state: &State, object: ObjectInfo) -> Result<()> {
    let mut path = object
        .key
        .strip_prefix("private/blobs/")
        .ok_or_else(Error::unknown)?
        .split('/');
    let (Some(repo), Some(hex), Some(nonce)) = (path.next(), path.next(), path.next()) else {
        return Err(Error::unknown());
    };
    if !wire::valid_id(nonce) || object.dataset_id != state.config.dataset {
        return Err(Error::unknown());
    }
    if let Some(part) = path.next()
        && (part.len() != 17
            || !part.starts_with('s')
            || !part[1..].bytes().all(|b| b.is_ascii_digit())
            || path.next().is_some())
    {
        return Err(Error::unknown());
    }
    let name = String::from_utf8(model::hex::decode_vec(repo)?).map_err(|_| Error::unknown())?;
    wire::repository(&name)?;
    let digest = wire::digest(&format!("sha256:{hex}"))?;
    let entry = format!("blob-gc/{nonce}");
    // A nonce has a one-way lifetime: pending -> bound -> retired.
    // Check both sides of the binding read so neither publication nor
    // detachment with an active reader can look like an unowned object.
    let queued = || load_upload_kv::<Obligation>(state, &entry);
    if queued()?.is_some() {
        return Ok(());
    }
    if let Some(repo) = repos::binding_owner(state, &name)?
        && let Some((binding, _)) = lookup(state, &repo, &digest)?
        && binding.stage.nonce == nonce
    {
        return Ok(());
    }
    if queued()?.is_none() {
        state.objects.delete_object(
            state.config.dataset,
            &object.key,
            ObjectCondition::Version(object.version),
        )?;
    }
    Ok(())
}
