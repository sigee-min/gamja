#![forbid(unsafe_code)]
//! Point-in-time create saga, immutable shard snapshot anchoring, incarnation fencing,
//! durable retryable compensation, crash resume, and idempotent delete saga.

use super::{Recovery, StackBranchService, cut::PlanIndex, lease_expired, registry::StackRow};
use contracts::{
    branch::{AsOfPoint, BranchOwner, BranchPort, BranchScope, CreateBranchReq, DeleteBranchReq},
    branch_stack::{
        CreateStackReq, DeleteStackReq, MemberService, MemberSpec, StackAuthContext,
        StackBranchError, StackBranchResult, StackMember, StackRef, StackState,
        generate_stack_ulid, stack_arn, stack_member_branch_id,
    },
    containers::Directory,
};
use model::Error;
use pool::{MicroStoreShard, branch::AnchorPhase};
use std::{collections::BTreeSet, sync::Arc};

impl StackBranchService {
    pub(super) fn execute_create(
        &self,
        ctx: &StackAuthContext,
        req: CreateStackReq,
        pin_expiry_ms: Option<u64>,
    ) -> StackBranchResult<StackRef> {
        req.validate()?;
        ctx.validate()?;

        // Canonicalize member ordering so steps and branch IDs are deterministic.
        let mut sorted_specs = req.members;
        sorted_specs.sort();

        if let Some(token) = req.creation_token.as_deref()
            && let Some(existing) = self.registry.get(ctx, &req.name)?
        {
            if matches_create_replay(&existing, ctx, &req.name, &sorted_specs, req.as_of, token) {
                return self.replay_existing_create(existing);
            }
            return Err(StackBranchError::StackExists(req.name));
        }

        // Pre-flight existence & stable-identity resolution before touching the registry.
        let mut resolved = Vec::with_capacity(sorted_specs.len());
        let mut unique_shard_ids = BTreeSet::new();
        for spec in &sorted_specs {
            let member = self.resolve_existing_member(&ctx.account, spec)?;
            unique_shard_ids.insert(member.shard_id);
            resolved.push(member);
        }

        let (initial_as_of_ms, shard_cuts) =
            self.initial_shard_cuts(req.as_of, unique_shard_ids)?;
        let now_ms = self.now_ms();

        let stack_id = generate_stack_ulid(now_ms)?;
        let index = PlanIndex::placements(resolved.iter().copied().map(Ok), &shard_cuts)?;
        let mut members = Vec::with_capacity(sorted_specs.len());
        for (idx, (spec, res)) in sorted_specs.iter().zip(resolved).enumerate() {
            let branch_id = stack_member_branch_id(&stack_id, spec.service, idx)?;
            members.push(StackMember {
                service: spec.service,
                resource: spec.resource.clone(),
                shard_id: res.shard_id,
                resource_id: res.resource_id.to_string(),
                branch_id,
                base_timestamp_ms: initial_as_of_ms,
                base_generation: 0,
            });
        }

        let stack = StackRef {
            stack_id,
            name: req.name.clone(),
            account: ctx.account.clone(),
            region: ctx.region.clone(),
            arn: stack_arn(&ctx.region, &ctx.account, &req.name),
            as_of_ms: initial_as_of_ms,
            state: StackState::Creating,
            step: 0,
            members,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
            owner_principal: ctx.principal.clone(),
            owner: Some(ctx.owner.clone()),
            error: None,
        };

        let mut row = StackRow {
            creation_token: req.creation_token,
            reader: None,
            source: None,
            operation: None,
            index,
            anchored_count: 0,
            cuts_published: req.as_of != AsOfPoint::Latest,
            stack,
            row_etag: 1,
            lease_epoch: 1,
            shard_cuts,
        };

        // Atomically claim the stack name; concurrent duplicates lose here with `StackExists`
        // before publishing any per-stack anchors or member branches.
        match self.registry.insert_creating(&row, pin_expiry_ms) {
            Ok(etag) => row.row_etag = etag,
            Err(StackBranchError::StackExists(name)) => {
                if let Some(token) = row.creation_token.as_deref()
                    && let Some(existing) = self.registry.get(ctx, &name)?
                    && matches_create_replay(&existing, ctx, &name, &sorted_specs, req.as_of, token)
                {
                    return self.replay_existing_create(existing);
                }
                return Err(StackBranchError::StackExists(name));
            }
            Err(err) => return Err(err),
        }
        #[cfg(test)]
        self.crash_at(super::SagaFaultPoint::Claimed)?;
        self.drive_create_saga(row)
    }

    fn replay_existing_create(&self, existing: StackRow) -> StackBranchResult<StackRef> {
        if existing.stack.state == StackState::Deleting {
            return Err(StackBranchError::StackBusy {
                state: StackState::Deleting,
            });
        }
        self.read_stack(existing)
    }

    /// Discovery never grants ownership. Read the clock again and condition
    /// the claim on the exact incarnation, version and epoch just observed.
    pub(super) fn recover(&self, mut row: StackRow) -> StackBranchResult<Recovery> {
        let now = self.now_ms();
        if !lease_expired(row.stack.updated_at_ms, now) {
            return Ok(Recovery::Observed(row.stack));
        }
        match row.stack.state {
            StackState::Ready | StackState::Failed => Ok(Recovery::Observed(row.stack)),
            StackState::Merging | StackState::RollingBack => {
                self.registry.takeover(&mut row, now)?;
                self.drive_operation(row)
            }
            StackState::Creating => {
                self.registry.takeover(&mut row, now)?;
                self.drive_create_saga(row).map(Recovery::Resumed)
            }
            StackState::Compensating => {
                self.registry.takeover(&mut row, now)?;
                self.drive_compensate_saga(row).map(Recovery::Resumed)
            }
            StackState::Deleting => {
                self.registry.takeover(&mut row, now)?;
                self.drive_delete_saga(row).map(|()| Recovery::Deleted)
            }
        }
    }

    pub(super) fn ensure_lease_active(&self, row: &StackRow) -> StackBranchResult<u64> {
        let now = self.now_ms();
        if lease_expired(row.stack.updated_at_ms, now) {
            return Err(StackBranchError::StackBusy {
                state: row.stack.state,
            });
        }
        Ok(now)
    }

    // Bound checkpoint writes during replay, where no member progress is
    // persisted. The same epoch, etag and stack ID must still own the row.
    pub(super) fn heartbeat(&self, row: &mut StackRow) -> StackBranchResult<()> {
        let now = self.ensure_lease_active(row)?;
        if now.saturating_sub(row.stack.updated_at_ms) >= super::STACK_SAGA_LEASE_MS / 2 {
            row.stack.updated_at_ms = now;
            row.row_etag = self.registry.cas_update(row, row.row_etag)?;
        }
        Ok(())
    }

    pub(super) fn advance(&self, row: &mut StackRow, idx: usize) -> StackBranchResult<()> {
        row.stack.updated_at_ms = self.ensure_lease_active(row)?;
        row.stack.step = (idx + 1) as u32;
        row.row_etag = self.registry.cas_update(row, row.row_etag)?;
        Ok(())
    }

    pub(super) fn drive_create_saga(&self, mut row: StackRow) -> StackBranchResult<StackRef> {
        if !row.cuts_published {
            self.ensure_lease_active(&row)?;
            if let Err(err) = self.capture_latest_cut(&mut row) {
                return self.enter_compensation(row, "cut", err.to_string());
            }
            Self::validate_cut_vector(&row)?;
            self.ensure_lease_active(&row)?;
            row.stack.updated_at_ms = self.now_ms();
            row.cuts_published = true;
            row.row_etag = self.registry.publish_cuts(&row)?;
        } else {
            Self::validate_cut_vector(&row)?;
        }
        let owner = row.stack.qualified_owner()?.clone();
        let total = row.stack.members.len();
        let start = (row.stack.step as usize).min(total);

        // Phase 1: Establish (or idempotently re-fence under the new lease_epoch) immutable
        // shard snapshot cuts for every owning shard BEFORE creating any member branches.
        if start < total {
            for cut_idx in 0..row.shard_cuts.len() {
                self.heartbeat(&mut row)?;
                let shard_id = row.shard_cuts[cut_idx].shard_id;

                #[cfg(test)]
                if let Some(hook) = &self.fault_hook {
                    match hook(super::SagaFaultPoint::AnchorShard(shard_id)) {
                        super::SagaFaultAction::Continue => {}
                        super::SagaFaultAction::Fail(msg) => {
                            return self.enter_compensation(row, "anchor", msg);
                        }
                        super::SagaFaultAction::SimulateCrash => {
                            return Err(StackBranchError::Internal(
                                "simulated process crash during stack anchor phase".into(),
                            ));
                        }
                    }
                }

                let shard = match self.healthy_shard_by_id(shard_id) {
                    Ok(s) => s,
                    Err(msg) => return self.enter_compensation(row, "anchor", msg),
                };
                let cut = &row.shard_cuts[cut_idx];
                let targets = &row.index.targets[cut_idx];
                let datasets = &targets.datasets;
                let _admissions = match datasets
                    .iter()
                    .map(|dataset| self.catalog.enter(*dataset))
                    .collect::<model::Result<Vec<_>>>()
                {
                    Ok(admissions) => admissions,
                    Err(err) => return self.enter_compensation(row, "anchor", err.to_string()),
                };
                // A point already owns these exact generations. Its sampling proof
                // belongs to the source stack, never to the destination.
                let anchor = if row.source.is_some() {
                    shard.branch_store().anchor_snapshot_cut_for_datasets(
                        &row.stack.stack_id,
                        AsOfPoint::Generation(cut.base_generation),
                        Some(cut.base_timestamp_ms),
                        row.lease_epoch,
                        datasets,
                        targets.non_dataset,
                    )
                } else {
                    shard.branch_store().activate_stack_cut(
                        &row.stack.stack_id,
                        cut,
                        row.lease_epoch,
                        datasets,
                        targets.non_dataset,
                    )
                };
                match anchor {
                    Ok(anchor) => {
                        let was_anchored = row.shard_cuts[cut_idx].anchored;
                        let expected_gen = row.shard_cuts[cut_idx].base_generation;
                        if anchor.base_generation != expected_gen
                            || anchor.base_timestamp_ms != cut.base_timestamp_ms
                        {
                            return self.enter_compensation(
                                row,
                                "anchor",
                                format!(
                                    "shard {shard_id} anchored cut mismatch ({} != {expected_gen})",
                                    anchor.base_generation,
                                ),
                            );
                        }
                        row.shard_cuts[cut_idx].anchored = true;
                        // Each activation is durable and replay re-fences every shard.
                        // Checkpoint the completed phase once before creating members.
                        if !was_anchored && cut_idx + 1 == row.shard_cuts.len() {
                            self.ensure_lease_active(&row)?;
                            row.anchored_count = cut_idx + 1;
                            row.stack.updated_at_ms = self.now_ms();
                            row.row_etag = self.registry.cas_update(&row, row.row_etag)?;
                        }
                    }
                    Err(Error::Conflict(_)) => {
                        return Err(StackBranchError::StackBusy {
                            state: row.stack.state,
                        });
                    }
                    Err(err) => {
                        return self.enter_compensation(
                            row,
                            "anchor",
                            format!("anchor shard {shard_id}: {err}"),
                        );
                    }
                }
            }
        }

        // Phase 2: Create each member branch fenced by `(stack_id, lease_epoch)` at its shard's
        // immutable anchored generation, verifying stable `(resource_id, shard_id)` identity.
        for idx in start..total {
            self.heartbeat(&mut row)?;

            #[cfg(test)]
            if let Some(hook) = &self.fault_hook {
                match hook(super::SagaFaultPoint::CreateMember(
                    idx,
                    &row.stack.members[idx],
                )) {
                    super::SagaFaultAction::Continue => {}
                    super::SagaFaultAction::Fail(msg) => {
                        let label = member_label(&row.stack.members[idx]);
                        return self.enter_compensation(row, &label, msg);
                    }
                    super::SagaFaultAction::SimulateCrash => {
                        return Err(StackBranchError::Internal(
                            "simulated process crash during stack create saga".into(),
                        ));
                    }
                }
            }

            let member = row.stack.members[idx].clone();
            let label = member_label(&member);
            if let Err(msg) = self.verify_member_identity(&row.stack.account, &member) {
                return self.enter_compensation(row, &label, msg);
            }
            let cut = &row.shard_cuts[row.index.member_cuts[idx]];
            if !cut.anchored {
                return self.enter_compensation(
                    row,
                    &label,
                    format!("missing anchored cut for shard {}", member.shard_id),
                );
            };
            let point = match (member.service, cut.latest) {
                (MemberService::Rdb, true) => AsOfPoint::Generation(member.base_generation),
                (MemberService::Rdb, false) => AsOfPoint::TimestampMs(member.base_timestamp_ms),
                _ => AsOfPoint::Generation(cut.base_generation),
            };

            match self.create_member_branch_fenced(
                &member,
                row.index.identities[idx].dataset(),
                &row.stack.stack_id,
                row.lease_epoch,
                point,
                &owner,
            ) {
                Ok((base_generation, base_timestamp_ms)) => {
                    #[cfg(test)]
                    self.crash_at(super::SagaFaultPoint::MemberCreated)?;
                    row.stack.members[idx].base_generation = base_generation;
                    row.stack.members[idx].base_timestamp_ms = base_timestamp_ms;
                    self.advance(&mut row, idx)?;
                }
                Err(MemberMutationErr::Fenced) => {
                    return Err(StackBranchError::StackBusy {
                        state: row.stack.state,
                    });
                }
                Err(MemberMutationErr::Failed(msg)) => {
                    return self.enter_compensation(row, &label, msg);
                }
            }
        }

        // Phase 3: All member branches now hold their own `\x82branch_pin/` entries.
        // Release shard anchors idempotently, then transition `Creating -> Ready`.
        self.transition_anchors(&mut row, AnchorPhase::Released)?;
        #[cfg(test)]
        self.crash_at(super::SagaFaultPoint::Released)?;
        row.stack.state = StackState::Ready;
        row.stack.updated_at_ms = self.now_ms();
        row.stack.error = None;
        self.registry.finish_create(&row)?;
        Ok(row.stack)
    }

    fn enter_compensation(
        &self,
        mut row: StackRow,
        member: &str,
        message: String,
    ) -> StackBranchResult<StackRef> {
        row.stack.state = StackState::Compensating;
        row.stack.error = Some(format!("{member}: {message}"));
        let now = self.ensure_lease_active(&row)?;
        self.registry.takeover(&mut row, now)?;

        self.drive_compensate_saga(row)?;
        Err(StackBranchError::MemberCreateFailed {
            member: member.to_owned(),
            message,
        })
    }

    fn drive_compensate_saga(&self, mut row: StackRow) -> StackBranchResult<StackRef> {
        self.cleanup_members(&mut row, AnchorPhase::Compensating)?;
        // Transition `Compensating -> Failed` only after all cleanup succeeded.
        row.stack.state = StackState::Failed;
        row.stack.updated_at_ms = self.now_ms();
        self.registry.finish_create(&row)?;
        Ok(row.stack)
    }

    pub(super) fn execute_delete(
        &self,
        ctx: &StackAuthContext,
        req: DeleteStackReq,
    ) -> StackBranchResult<()> {
        let Some(row) = self.registry.get(ctx, &req.name)? else {
            return Err(StackBranchError::StackNotFound(req.name));
        };
        if let Some(expected) = req.expected_stack_id.as_deref()
            && row.stack.stack_id != expected
        {
            return Err(StackBranchError::StackIdMismatch {
                name: req.name,
                expected: expected.to_owned(),
                actual: row.stack.stack_id,
            });
        }
        #[cfg(test)]
        if let Some(action) = super::tests::BEFORE_DELETE_CLAIM.take() {
            action();
        }
        match self.resume_deleting_row_checked(row, req.expected_stack_id.as_deref()) {
            Ok(()) => Ok(()),
            Err(StackBranchError::StackBusy { state }) => {
                if let Some(expected) = req.expected_stack_id.as_deref() {
                    return match self.registry.get(ctx, &req.name)? {
                        None => Err(StackBranchError::StackNotFound(req.name)),
                        Some(current) if current.stack.stack_id != expected => {
                            Err(StackBranchError::StackIdMismatch {
                                name: req.name,
                                expected: expected.to_owned(),
                                actual: current.stack.stack_id,
                            })
                        }
                        Some(current) => Err(StackBranchError::StackBusy {
                            state: current.stack.state,
                        }),
                    };
                }
                Err(StackBranchError::StackBusy { state })
            }
            Err(err) => Err(err),
        }
    }

    pub(super) fn resume_deleting_row(&self, row: StackRow) -> StackBranchResult<()> {
        let stack_id = row.stack.stack_id.clone();
        self.resume_deleting_row_checked(row, Some(&stack_id))
    }

    fn resume_deleting_row_checked(
        &self,
        mut row: StackRow,
        expected_stack_id: Option<&str>,
    ) -> StackBranchResult<()> {
        if let Some(expected) = expected_stack_id
            && row.stack.stack_id != expected
        {
            return Err(StackBranchError::StackIdMismatch {
                name: row.stack.name,
                expected: expected.to_owned(),
                actual: row.stack.stack_id,
            });
        }
        let now = self.now_ms();
        if row.reader.is_some()
            || (row.source.is_some()
                && matches!(
                    row.stack.state,
                    StackState::Creating | StackState::Compensating
                ))
            || matches!(
                row.stack.state,
                StackState::Merging | StackState::RollingBack
            )
            || !matches!(row.stack.state, StackState::Ready | StackState::Failed)
                && !lease_expired(row.stack.updated_at_ms, now)
        {
            return Err(StackBranchError::StackBusy {
                state: row.stack.state,
            });
        }
        row.stack.state = StackState::Deleting;
        self.registry
            .takeover_expected(&mut row, now, expected_stack_id)?;
        self.drive_delete_saga(row)
    }

    pub(super) fn drive_delete_saga(&self, mut row: StackRow) -> StackBranchResult<()> {
        self.cleanup_members(&mut row, AnchorPhase::Deleting)?;
        self.registry.cas_delete(&row)
    }

    fn cleanup_members(&self, row: &mut StackRow, phase: AnchorPhase) -> StackBranchResult<()> {
        // Fence every creating worker before retiring any member. Keep the
        // anchors until every reverse-order removal has succeeded.
        self.transition_anchors(row, phase)?;
        if phase == AnchorPhase::Deleting {
            self.delete_restore_pins(row)?;
        }
        for idx in (0..row.stack.members.len()).rev() {
            self.heartbeat(row)?;
            let member = &row.stack.members[idx];
            #[cfg(test)]
            if let Some(hook) = &self.fault_hook {
                let point = if phase == AnchorPhase::Deleting {
                    super::SagaFaultPoint::DeleteMember(idx, member)
                } else {
                    super::SagaFaultPoint::CompensateDelete(idx, member)
                };
                match hook(point) {
                    super::SagaFaultAction::Continue => {}
                    super::SagaFaultAction::Fail(msg) => {
                        return Err(StackBranchError::Internal(format!(
                            "delete member '{}': {msg}",
                            member.branch_id
                        )));
                    }
                    super::SagaFaultAction::SimulateCrash => {
                        return Err(StackBranchError::Internal(
                            "simulated process crash during member cleanup".into(),
                        ));
                    }
                }
            }
            self.delete_member_branch_fenced(member, &row.stack.stack_id, row.lease_epoch, phase)?;
        }
        self.transition_anchors(row, AnchorPhase::Released)
    }

    fn transition_anchors(&self, row: &mut StackRow, phase: AnchorPhase) -> StackBranchResult<()> {
        for idx in 0..row.shard_cuts.len() {
            self.heartbeat(row)?;
            let shard_id = row.shard_cuts[idx].shard_id;
            let store = self
                .healthy_shard_by_id(shard_id)
                .map_err(StackBranchError::Internal)?
                .branch_store();
            let stack = &row.stack.stack_id;
            if phase == AnchorPhase::Released {
                store.release_snapshot_anchor(stack, row.lease_epoch)
            } else {
                store
                    .fence_snapshot_anchor(stack, row.lease_epoch, phase)
                    .map(|_| ())
            }
            .map_err(|err| match err {
                Error::Conflict(_) => StackBranchError::StackBusy {
                    state: row.stack.state,
                },
                other => StackBranchError::Internal(format!(
                    "{phase:?} anchor shard {shard_id}: {other}"
                )),
            })?;
            #[cfg(test)]
            self.crash_at(super::SagaFaultPoint::AnchorCommitted)?;
        }
        self.ensure_lease_active(row).map(|_| ())
    }

    fn create_member_branch_fenced(
        &self,
        member: &StackMember,
        dataset: Option<model::DatasetId>,
        stack_id: &str,
        lease_epoch: u64,
        point: AsOfPoint,
        owner: &BranchOwner,
    ) -> Result<(u64, u64), MemberMutationErr> {
        let shard = self
            .healthy_shard_by_id(member.shard_id)
            .map_err(MemberMutationErr::Failed)?;
        let req = CreateBranchReq {
            branch_id: member.branch_id.clone(),
            parent_branch: None,
            scope: member_scope(member.service, &member.resource),
            as_of: Some(point),
            owner: Some(owner.clone()),
        };
        if member.service == MemberService::Rdb {
            let session = Default::default();
            let db = self
                .branch_router
                .database_port(&session)
                .map_err(|e| MemberMutationErr::Failed(e.to_string()))?
                .for_stack(stack_id);
            let created = match db.get_branch(&member.branch_id) {
                Err(Error::NotFound) => db.create_branch(&req),
                Ok(existing)
                    if existing.scope != req.scope
                        || existing.owner != req.owner
                        || match point {
                            AsOfPoint::Generation(seq) => existing.base_generation != seq,
                            AsOfPoint::TimestampMs(ms) => existing.base_timestamp_ms != ms,
                            AsOfPoint::Latest => true,
                        } =>
                {
                    return Err(MemberMutationErr::Fenced);
                }
                result => result,
            }
            .map_err(|e| MemberMutationErr::Failed(e.to_string()))?;
            return Ok((created.base_generation, created.base_timestamp_ms));
        }
        match self
            .branch_router
            .install_local(&req, &shard, Some(stack_id), |store, hold| {
                let _admission = dataset.map(|id| self.catalog.enter(id)).transpose()?;
                store.install_member(&req, stack_id, lease_epoch, dataset, hold, || {
                    crate::runtime::rdb::branch_inventory(
                        self.branch_router.router(),
                        store.store(),
                        &req.branch_id,
                    )
                })
            }) {
            Ok(created) => Ok((created.base_generation, created.base_timestamp_ms)),
            Err(Error::Conflict(_) | Error::FeatureNotActive) => Err(MemberMutationErr::Fenced),
            Err(err) => Err(MemberMutationErr::Failed(format!(
                "create member branch: {err}"
            ))),
        }
    }

    pub(super) fn delete_member_branch_fenced(
        &self,
        member: &StackMember,
        stack_id: &str,
        lease_epoch: u64,
        phase: AnchorPhase,
    ) -> StackBranchResult<()> {
        let shard = self
            .healthy_shard_by_id(member.shard_id)
            .map_err(StackBranchError::Internal)?;
        if member.service == MemberService::Rdb {
            return match self
                .branch_router
                .database_port(&Default::default())
                .and_then(|db| {
                    db.for_stack(stack_id).delete_branch(&DeleteBranchReq {
                        branch_id: member.branch_id.clone(),
                    })
                }) {
                Ok(()) | Err(Error::NotFound) => Ok(()),
                Err(e) => Err(StackBranchError::Internal(e.to_string())),
            };
        }
        let req = DeleteBranchReq {
            branch_id: member.branch_id.clone(),
        };
        match self
            .branch_router
            .release_local(&req, &shard, Some(stack_id), |store, hold| {
                store.release_member(&req, stack_id, lease_epoch, phase, hold)
            }) {
            Ok(()) => Ok(()),
            Err(Error::Conflict(_)) => Err(StackBranchError::StackBusy {
                state: match phase {
                    AnchorPhase::Compensating => StackState::Compensating,
                    AnchorPhase::Deleting => StackState::Deleting,
                    _ => StackState::Creating,
                },
            }),
            Err(err) => Err(StackBranchError::Internal(format!(
                "delete member branch '{}': {err}",
                member.branch_id
            ))),
        }
    }

    pub(super) fn healthy_shard_by_id(
        &self,
        shard_id: u32,
    ) -> Result<Arc<MicroStoreShard>, String> {
        let shard = self
            .branch_router
            .router()
            .shard_by_id(shard_id)
            .ok_or_else(|| format!("persisted shard {shard_id} is missing from router"))?;
        if shard.is_fenced() {
            return Err(format!("persisted shard {shard_id} is fenced"));
        }
        Ok(shard)
    }

    pub(super) fn verify_member_identity(
        &self,
        account: &str,
        member: &StackMember,
    ) -> Result<(), String> {
        let spec = MemberSpec::new(member.service, &member.resource);
        let current = self
            .resolve_existing_member(account, &spec)
            .map_err(|e| format!("verify member '{}': {e}", member.resource))?;
        if current.resource_id.to_string() != member.resource_id {
            return Err(format!(
                "member '{}' identity changed (planned '{}', current '{}')",
                member.resource, member.resource_id, current.resource_id
            ));
        }
        if current.shard_id != member.shard_id {
            return Err(format!(
                "member '{}' shard routing changed (planned shard {}, current shard {})",
                member.resource, member.shard_id, current.shard_id
            ));
        }
        Ok(())
    }
}

enum MemberMutationErr {
    Fenced,
    Failed(String),
}

pub(super) fn member_scope(service: MemberService, resource: &str) -> BranchScope {
    match service {
        MemberService::S3 => BranchScope::Bucket(resource.to_owned()),
        MemberService::Table | MemberService::Vector => BranchScope::Table(resource.to_owned()),
        MemberService::Rdb => BranchScope::Database(resource.to_owned()),
        MemberService::Kv => {
            BranchScope::Table(contracts::table::platform_specs::KVSTORE_DATA_TABLE.into())
        }
    }
}

fn member_label(member: &StackMember) -> String {
    format!("{}:{}", member.service, member.resource)
}

fn matches_create_replay(
    existing: &StackRow,
    ctx: &StackAuthContext,
    name: &str,
    sorted_specs: &[MemberSpec],
    as_of: AsOfPoint,
    creation_token: &str,
) -> bool {
    if existing.source.is_some()
        || existing.stack.name != name
        || existing.stack.account != ctx.account
        || existing.stack.region != ctx.region
        || !existing
            .stack
            .owner
            .as_ref()
            .is_some_and(|owner| owner.owns(&ctx.owner))
        || existing.creation_token.as_deref() != Some(creation_token)
        || existing.requested_as_of() != Some(as_of)
        || existing.stack.members.len() != sorted_specs.len()
    {
        return false;
    }
    existing
        .stack
        .members
        .iter()
        .zip(sorted_specs)
        .all(|(m, spec)| m.service == spec.service && m.resource == spec.resource)
}
