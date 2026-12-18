//! Pre-copy a checkpointed source and publish only after reconciling its durable fence.

mod copy;
mod cutover;

use super::*;
use contracts::block::{BlockImport, MAX_RELOCATION_SECTORS, RelocationImport, RelocationTicket};
use std::ops::Deref;
use volume::Snapshot;

pub struct CowRelocation<'a> {
    source: Owner<'a, NativeBlockShard>,
    target: Owner<'a, dyn BlockImport + 'a>,
    runtime: Option<Arc<crate::approval::Runtime>>,
    access: Access,
    scope: Scope,
    import: RelocationImport,
    ticket: RelocationTicket,
    sequence: u64,
    baseline: Snapshot,
}

enum Owner<'a, T: ?Sized> {
    Borrowed(&'a T),
    Shared(Arc<T>),
}

impl<T: ?Sized> Deref for Owner<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        match self {
            Self::Borrowed(owner) => owner,
            Self::Shared(owner) => owner,
        }
    }
}

impl NativeBlockShard {
    /// Prepare a COW destination while the old writer can still serve I/O.
    /// Retrying against the same Pools supersedes the previous copy and reconciles its data.
    pub fn prepare_cow_relocation<'a>(
        &'a self,
        target: &'a dyn BlockImport,
        access: Access,
    ) -> Result<CowRelocation<'a>> {
        self.prepare_cow_at(target, access, || Ok(()))
    }

    pub fn prepare_owned_cow_relocation(
        self: &Arc<Self>,
        target: Arc<dyn BlockImport>,
        access: Access,
    ) -> Result<CowRelocation<'static>> {
        CowRelocation::prepare(
            Owner::Shared(self.clone()),
            Owner::Shared(target),
            None,
            access,
            || Ok(()),
        )
    }

    /// Resolve a lost cutover reply against the retired source and the exact destination.
    pub fn completed_cow_relocation(
        &self,
        target: &dyn BlockImport,
        access: Access,
    ) -> Result<Option<OwnerEpoch>> {
        let epoch = self.relocation_epoch(target, access.owner_epoch)?;
        let scope = self.access_scope(access)?;
        let view = self.store.snapshot()?;
        let state = self.load_state(view.get(scope.key())?)?;
        let outgoing = view.get(&scope.sector(OUTGOING))?;
        check_source(state, access, outgoing.as_deref(), &target.pool_id())?;
        if state.status != Status::Retired {
            return Ok(None);
        }
        match target.verify_relocation(
            access.volume,
            epoch,
            contracts::block::Relocation {
                source_pool: self.store.id(),
                bytes: state.bytes,
                writer_generation: access.attachment.generation,
            },
        ) {
            Ok(()) => Ok(Some(epoch)),
            Err(Error::Conflict(_) | Error::NotFound) => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub(super) fn prepare_cow_at<'a>(
        &'a self,
        target: &'a dyn BlockImport,
        access: Access,
        boundary: impl FnOnce() -> Result<()>,
    ) -> Result<CowRelocation<'a>> {
        CowRelocation::prepare(
            Owner::Borrowed(self),
            Owner::Borrowed(target),
            None,
            access,
            boundary,
        )
    }
}

impl<'a> CowRelocation<'a> {
    pub(crate) fn prepare_shared(
        source: Arc<NativeBlockShard>,
        runtime: Arc<crate::approval::Runtime>,
        target: Arc<dyn BlockImport>,
        access: Access,
    ) -> Result<CowRelocation<'static>> {
        CowRelocation::prepare(
            Owner::Shared(source),
            Owner::Shared(target),
            Some(runtime),
            access,
            || Ok(()),
        )
    }

    fn prepare(
        owner: Owner<'a, NativeBlockShard>,
        target: Owner<'a, dyn BlockImport + 'a>,
        runtime: Option<Arc<crate::approval::Runtime>>,
        access: Access,
        boundary: impl FnOnce() -> Result<()>,
    ) -> Result<Self> {
        let successor = owner.relocation_epoch(&*target, access.owner_epoch)?;
        let scope = owner.access_scope(access)?;
        if let Some(runtime) = &runtime {
            runtime.require_healthy()?;
            let shard = owner.shard();
            runtime.settle_pending_bounded(
                || {
                    crate::block::approval::has_pending_volume(
                        &runtime.bound.shared.projection,
                        shard,
                        access.volume,
                    )
                },
                2 * volume::journal::SLOTS as usize,
            )?;
        }
        let baseline = owner.store.snapshot()?;
        let source = owner.load_state(baseline.get(scope.key())?)?;
        let outgoing = baseline.get(&scope.sector(OUTGOING))?;
        check_source(source, access, outgoing.as_deref(), &target.pool_id())?;
        let import = RelocationImport {
            volume: access.volume,
            epoch: successor,
            source_pool: owner.store.id(),
            bytes: source.bytes,
            attachment: access.attachment,
        };
        let ticket = target.begin_import(import, outgoing.is_some())?;
        if ticket.revision == 0 || !(1..=MAX_RELOCATION_SECTORS).contains(&ticket.batch_sectors) {
            return Err(Error::Corruption("invalid Block import ticket".into()));
        }
        let mut relocation = CowRelocation {
            source: owner,
            target,
            runtime,
            access,
            scope,
            import,
            ticket,
            sequence: 0,
            baseline,
        };
        boundary()?;
        relocation.copy_baseline()?;
        Ok(relocation)
    }
}

impl CowRelocation<'_> {
    fn check_import(&self) -> Result<()> {
        self.target
            .check_import(self.import, self.ticket.revision, self.sequence)
    }
}

fn check_source(
    source: State,
    access: Access,
    outgoing: Option<&[u8]>,
    target: &[u8; 16],
) -> Result<()> {
    let live = matches!(source.status, Status::Attached | Status::Detached);
    if source.owner_epoch != access.owner_epoch
        || source.attachment != access.attachment
        || (live && outgoing.is_some())
        || (!live
            && (!matches!(source.status, Status::MovingOut | Status::Retired)
                || outgoing != Some(target)))
    {
        return Err(Error::conflict(
            "Block pre-copy does not match the source writer or destination",
        ));
    }
    Ok(())
}
