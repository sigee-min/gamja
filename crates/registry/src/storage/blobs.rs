//! Only a committed row in the current incarnation confers visibility.
//! Every object has exactly one owner: an outstanding stage, a binding, or
//! a claimed retirement. Mounts own independent references to shared chunks.
use super::{
    uploads::{absent_cond, upload_item, upload_key},
    *,
};
use crate::upload::{self, Upload};
use contracts::table::{KeyCondition, QueryReq, TransactWriteAction as Action};
use model::{ObjectCondition, ObjectInfo, ObjectVersion};
use serde::Deserialize;
mod migration;
mod producers;
mod readers;
mod segments;
pub(super) use migration::migrate;
pub(crate) use migration::mount;

#[derive(Serialize, Deserialize, Clone)]
pub(crate) struct Stage {
    dataset: u64,
    repo: String,
    incarnation: String,
    digest: String,
    nonce: String,
    size: u64,
    segment_bytes: u64,
    expires: u64,
}

#[derive(Serialize, Deserialize, Clone)]
struct Binding {
    stage: Stage,
    version: [u8; 32],
}

#[derive(Serialize, Deserialize)]
enum Obligation {
    Pending(Stage),
    Abandoned(Stage),
    Retired(Binding),
    // Only the guarded publication transaction can produce this receipt.
    Duplicate(Binding),
}

fn put(
    state: &State,
    key: &str,
    value: &impl Serialize,
    previous: Option<ChunkId>,
) -> Result<Action> {
    Ok(Action::Put {
        table_id: state.tables.uploads()?,
        item: upload_item(key, &encoded(value)?)?,
        condition: Some(previous.map_or_else(absent_cond, rev_cond)),
    })
}
fn remove(state: &State, key: &str, rev: ChunkId) -> Result<Action> {
    Ok(Action::Delete {
        table_id: state.tables.uploads()?,
        key: upload_key(key),
        condition: Some(rev_cond(rev)),
    })
}
fn partition(incarnation: &str) -> String {
    format!("blob-{incarnation}")
}
fn address(incarnation: &str, digest: &str) -> String {
    format!("{}/{}", partition(incarnation), wire::digest_hex(digest))
}

impl Stage {
    fn new(repo: &RepoRecord, digest: &str, size: u64, expires: u64) -> Result<Self> {
        Ok(Self {
            dataset: repo.dataset,
            repo: repo.name.clone(),
            incarnation: repo.incarnation.clone(),
            digest: wire::digest(digest)?,
            nonce: wire::id()?,
            size,
            segment_bytes: size.clamp(1, contracts::MAX_BUFFERED_PUT_BYTES as u64),
            expires,
        })
    }
    pub(crate) fn key(&self) -> String {
        format!(
            "private/blobs/{}/{}/{}",
            model::hex::encode(self.repo.as_bytes()),
            wire::digest_hex(&self.digest),
            self.nonce
        )
    }
    fn entry(&self) -> String {
        format!("blob-gc/{}", self.nonce)
    }
    fn address(&self) -> String {
        address(&self.incarnation, &self.digest)
    }
    fn validate(&self, state: &State) -> Result<()> {
        wire::repository(&self.repo)?;
        wire::digest(&self.digest)?;
        if self.segment_bytes == 0
            || self.dataset != state.config.dataset.0
            || !wire::valid_id(&self.incarnation)
            || !wire::valid_id(&self.nonce)
        {
            return Err(Error::unknown());
        }
        Ok(())
    }
    fn reserve(&self, state: &State, mut checks: Vec<Action>) -> Result<()> {
        checks.push(put(
            state,
            &self.entry(),
            &Obligation::Pending(self.clone()),
            None,
        )?);
        state.tables.transact_upload(checks)?;
        Ok(())
    }
    fn bind(self, object: &ObjectInfo) -> Result<Binding> {
        if object.key != self.key()
            || object.dataset_id.0 != self.dataset
            || object.size != self.root_size()
        {
            return Err(Error::new(
                500,
                "UNKNOWN",
                "staged object identity or size mismatch",
            ));
        }
        Ok(Binding {
            stage: self,
            version: object.version.0,
        })
    }
}

pub(crate) fn begin(state: &State, upload: &Upload, rev: ChunkId, digest: &str) -> Result<Stage> {
    let owner = &upload.binding;
    let (repo, marker) = load_repo(state, &owner.repo)?.ok_or_else(Error::unknown)?;
    if repo.incarnation != owner.incarnation || upload.phase != "finalizing" {
        return Err(Error::unknown());
    }
    let mut stage = Stage::new(&repo, digest, upload.bytes, upload.expires)?;
    if state
        .objects
        .durable_cloning()
        .is_some_and(|cap| cap.max_bytes() >= upload.bytes)
    {
        stage.segment_bytes = upload.bytes.max(1);
    }
    stage.reserve(
        state,
        vec![
            repos::marker_check(state, &repo.name, marker)?,
            Action::ConditionCheck {
                table_id: state.tables.uploads()?,
                key: upload_key(&upload::key(&owner.id)),
                condition: rev_cond(rev),
            },
        ],
    )?;
    Ok(stage)
}

fn lookup(state: &State, repo: &RepoRecord, digest: &str) -> Result<Option<(Binding, ChunkId)>> {
    let key = address(&repo.incarnation, digest);
    let Some((binding, rev)) = load_upload_kv::<Binding>(state, &key)? else {
        return Ok(None);
    };
    let stage = &binding.stage;
    stage.validate(state)?;
    if stage.repo != repo.name
        || stage.incarnation != repo.incarnation
        || stage.digest != digest
        || ChunkId::from_bytes(&encoded(&binding)?) != rev
    {
        return Err(Error::unknown());
    }
    Ok(Some((binding, rev)))
}

pub(crate) struct Resolved {
    binding: Binding,
    rev: ChunkId,
    pub object: ObjectInfo,
    pub size: u64,
}
pub(crate) fn resolve(state: &State, name: &str, digest: &str) -> Result<Resolved> {
    let (repo, _) = load_repo(state, name)?.ok_or_else(Error::missing_blob)?;
    let (binding, rev) = lookup(state, &repo, digest)?.ok_or_else(Error::missing_blob)?;
    resolved(state, binding, rev)
}

fn resolved(state: &State, binding: Binding, rev: ChunkId) -> Result<Resolved> {
    let stage = &binding.stage;
    let object = state
        .objects
        .head_object(state.config.dataset, &stage.key())?;
    if object.version.0 != binding.version
        || object.size != stage.root_size()
        || object.key != stage.key()
        || object.dataset_id != state.config.dataset
    {
        return Err(Error::missing_blob());
    }
    Ok(Resolved {
        size: stage.size,
        binding,
        rev,
        object,
    })
}

fn retirement(state: &State, binding: Binding) -> Result<Action> {
    put(
        state,
        &binding.stage.entry(),
        &Obligation::Retired(binding),
        None,
    )
}

fn publication(
    state: &State,
    binding: &Binding,
    old: Option<(Binding, ChunkId)>,
) -> Result<(String, Vec<Action>)> {
    let s = &binding.stage;
    let pending = ChunkId::from_bytes(&encoded(&Obligation::Pending(s.clone()))?);
    if let Some((previous, rev)) = old {
        // A duplicate joins the live generation. Pin that decision by revision
        // and transfer the unused stage directly to the retirement queue.
        let live = resolved(state, previous, rev)?;
        if live.size != s.size {
            return Err(Error::unknown());
        }
        return Ok((
            live.binding.stage.nonce,
            vec![
                Action::ConditionCheck {
                    table_id: state.tables.uploads()?,
                    key: upload_key(&s.address()),
                    condition: rev_cond(rev),
                },
                put(
                    state,
                    &s.entry(),
                    &Obligation::Duplicate(binding.clone()),
                    Some(pending),
                )?,
            ],
        ));
    }
    Ok((
        s.nonce.clone(),
        vec![
            remove(state, &s.entry(), pending)?,
            put(state, &s.address(), binding, None)?,
        ],
    ))
}

pub(crate) fn decision(state: &State, value: Upload, digest: &str) -> Result<Upload> {
    if value.phase != "complete" || value.digest.as_deref() != Some(digest) {
        return Err(Error::unknown());
    }
    let live = resolve(state, &value.binding.repo, digest)?;
    if live.binding.stage.incarnation != value.binding.incarnation
        || value
            .generation
            .as_ref()
            .is_some_and(|id| *id != live.binding.stage.nonce)
    {
        return Err(Error::unknown());
    }
    Ok(value)
}

pub(crate) fn publish(
    state: &State,
    mut value: Upload,
    rev: ChunkId,
    stage: Stage,
    object: &ObjectInfo,
) -> Result<Upload> {
    let binding = stage.bind(object)?;
    let s = &binding.stage;
    let k = upload::key(&value.binding.id);
    if value.binding.repo != s.repo
        || value.binding.incarnation != s.incarnation
        || value.bytes != s.size
        || value.phase != "finalizing"
        || ChunkId::from_bytes(&encoded(&value)?) != rev
    {
        return Err(Error::unknown());
    }
    value.phase = "complete".into();
    value.digest = Some(s.digest.clone());
    for _ in 0..8 {
        let (repo, _) = load_repo(state, &s.repo)?.ok_or_else(Error::unknown)?;
        if repo.incarnation != s.incarnation {
            return Err(Error::unknown());
        }
        let (winner, actions) = publication(state, &binding, lookup(state, &repo, &s.digest)?)?;
        value.generation = Some(winner);
        #[cfg(test)]
        if let Some(hook) = state.tables.before_blob_commit.lock().take() {
            hook();
        }
        let result = uploads::decide_upload(state, &k, rev, &value, actions);
        #[cfg(test)]
        let result = result.and_then(|()| {
            if let Some(hook) = state.tables.after_blob_commit.lock().take() {
                hook();
                return Err(model::Error::OutcomeUnknown("lost commit".into()).into());
            }
            Ok(())
        });
        let Err(error) = result else { return Ok(value) };
        // Never adopt a newer nonterminal revision or clean a speculative winner.
        let Some((stored, current)) = load_upload_kv::<Upload>(state, &k)? else {
            return Err(error);
        };
        if stored.binding != value.binding || stored.owner != value.owner {
            return Err(error);
        }
        if stored.phase == "complete" {
            return decision(state, stored, &s.digest);
        }
        if current != rev || error.status != 409 {
            return Err(error);
        }
    }
    Err(Error::busy())
}

fn detach(state: &State, binding: Binding, rev: ChunkId, guard: Action) -> Result<()> {
    let entry = binding.stage.entry();
    let actions = vec![
        guard,
        remove(state, &binding.stage.address(), rev)?,
        retirement(state, binding)?,
    ];
    state.tables.transact_upload(actions)?;
    let _ = reclaim(state, &entry);
    Ok(())
}
pub(crate) fn delete(state: &State, live: Resolved) -> Result<()> {
    let s = &live.binding.stage;
    let guard = repos::guard(state, &s.repo, &s.incarnation)?;
    detach(state, live.binding, live.rev, guard)
}

pub(super) fn retire_repo(state: &State, repo: &RepoRecord, marker: ChunkId) -> Result<()> {
    let Some(table_id) = state.tables.uploads_opt()? else {
        return Ok(());
    };
    loop {
        let page = state.tables.client.tables().query(&QueryReq {
            table_id,
            index_name: None,
            key_condition: KeyCondition {
                expression: "record_kind = :k".into(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(
                    ":k".into(),
                    AttributeValue::S(partition(&repo.incarnation)),
                )]),
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: true,
            scan_index_forward: true,
            limit: 32,
            exclusive_start_key: None,
        })?;
        if page.items.is_empty() {
            return Ok(());
        }
        for item in page.items {
            let Some(AttributeValue::S(hex)) = item.get("item_key") else {
                return Err(Error::unknown());
            };
            let (binding, rev) =
                lookup(state, repo, &format!("sha256:{hex}"))?.ok_or_else(Error::unknown)?;
            detach(
                state,
                binding,
                rev,
                repos::marker_check(state, &repo.name, marker)?,
            )?;
        }
    }
}

fn reclaim(state: &State, entry: &str) -> Result<()> {
    let Some((task, mut rev)) = load_upload_kv::<Obligation>(state, entry)? else {
        return Ok(());
    };
    let stage = match &task {
        Obligation::Pending(s) | Obligation::Abandoned(s) => s,
        Obligation::Retired(b) | Obligation::Duplicate(b) => &b.stage,
    };
    stage.validate(state)?;
    if entry != stage.entry() || rev != ChunkId::from_bytes(&encoded(&task)?) {
        return Err(Error::unknown());
    }
    let key = stage.key();
    let stage_for_cleanup = stage.clone();
    let version = match task {
        Obligation::Pending(stage) => {
            if stage.expires > now() {
                return Ok(());
            }
            // Revoke the publication CAS before touching even a partial prefix.
            let abandoned = Obligation::Abandoned(stage);
            state
                .tables
                .transact_upload(vec![put(state, entry, &abandoned, Some(rev))?])?;
            return reclaim(state, entry);
        }
        Obligation::Abandoned(stage) => {
            let object = match state.objects.head_object(state.config.dataset, &key) {
                Ok(o) => o,
                Err(model::Error::NotFound) => {
                    segments::retire(state, stage)?;
                    return uploads::delete_intent(state, entry, rev);
                }
                Err(e) => return Err(e.into()),
            };
            let claimed = Obligation::Retired(Binding {
                stage,
                version: object.version.0,
            });
            state
                .tables
                .transact_upload(vec![put(state, entry, &claimed, Some(rev))?])?;
            #[cfg(test)]
            if let Some(hook) = state.tables.after_blob_commit.lock().take() {
                hook();
                return Err(model::Error::OutcomeUnknown("lost cleanup claim".into()).into());
            }
            rev = ChunkId::from_bytes(&encoded(&claimed)?);
            object.version
        }
        Obligation::Retired(binding) | Obligation::Duplicate(binding) => {
            if readers::active(state, &binding.stage)? {
                return Ok(());
            }
            ObjectVersion(binding.version)
        }
    };
    segments::retire(state, stage_for_cleanup)?;
    // A previous worker may have lost the acknowledgement after deletion.
    // Some services report a failed Version condition for a missing key.
    match state.objects.head_object(state.config.dataset, &key) {
        Err(model::Error::NotFound) => return uploads::delete_intent(state, entry, rev),
        Err(error) => return Err(error.into()),
        Ok(current) if current.version != version => return Err(Error::unknown()),
        Ok(_) => {}
    }
    match state.objects.delete_object(
        state.config.dataset,
        &key,
        ObjectCondition::Version(version),
    ) {
        Ok(()) | Err(model::Error::NotFound) => uploads::delete_intent(state, entry, rev),
        Err(e) => Err(e.into()),
    }
}

pub(crate) fn cleanup(state: &State, limit: usize) -> Result<()> {
    for entry in cleanup_page(state, CleanupQueue::Blob, limit)? {
        let _ = reclaim(state, &entry);
    }
    if limit > 0 {
        // A failed object listing must not starve the other upload queues.
        let _ = producers::sweep(state, limit);
    }
    Ok(())
}
