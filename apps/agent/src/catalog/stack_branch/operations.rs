//! Stack operations share A1's lease and cursor. Each member's applier owns
//! the finer-grained cursor, committed in the transaction with its effects.
mod member;
mod restore;

use super::{Recovery, StackBranchService, registry::StackRow};
use contracts::{
    branch::{AsOfPoint, MergePass, MergeStrategy},
    branch_stack::*,
};
use member::internal;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
struct Operation {
    request: MergeReq,
    safety: String,
    delete_after: bool,
    restore: bool,
}

impl Operation {
    fn decode(raw: &str) -> StackBranchResult<Self> {
        serde_json::from_str(raw).map_err(internal)
    }
}

fn busy(row: &StackRow) -> StackBranchError {
    StackBranchError::StackBusy {
        state: row.stack.state,
    }
}

fn internal_req(name: String, members: Vec<MemberSpec>, as_of: AsOfPoint) -> CreateStackReq {
    CreateStackReq {
        name,
        members,
        as_of,
        creation_token: None,
    }
}

fn admit_restore<T>(req: Admitted<T>) -> StackBranchResult<(StackAuthContext, StackScope, T)> {
    let (ctx, scope, body) = req.into_parts();
    ctx.validate()?;
    scope.validate_restore()?;
    Ok((ctx, scope, body))
}

impl StackBranchPort for StackBranchService {
    fn create(&self, ctx: &StackAuthContext, req: CreateStackReq) -> StackBranchResult<StackRef> {
        ctx.validate()?;
        self.execute_create(ctx, req, None)
    }

    fn get(&self, ctx: &StackAuthContext, name: &str) -> StackBranchResult<StackRef> {
        self.get_row(ctx, name).and_then(|row| self.read_stack(row))
    }

    fn list(&self, ctx: &StackAuthContext, req: ListStackReq) -> StackBranchResult<Page<StackRef>> {
        ctx.validate()?;
        self.registry
            .list_scoped(ctx, req.prefix.as_deref(), &req.page)
    }

    fn delete(&self, ctx: &StackAuthContext, req: DeleteStackReq) -> StackBranchResult<()> {
        ctx.validate()?;
        req.validate()?;
        self.execute_delete(ctx, req)
    }

    fn preview(&self, req: Admitted<PreviewReq>) -> StackBranchResult<MergePreview> {
        let (ctx, scope, operation) = req.into_parts();
        let request = match operation {
            PreviewReq::Merge(req) => req,
            PreviewReq::Promote => Promote::request(),
        };
        request.validate()?;
        let row = self.checked_row(&ctx, &scope, &scope.name)?;
        if row.operation.is_some() {
            return Err(busy(&row));
        }
        Self::ready(&row)?;
        self.preflight(&ctx, &row, &request)
    }

    fn diff(&self, req: Admitted<StackDiffReq>) -> StackBranchResult<StackDiffPage> {
        let (ctx, scope, req) = req.into_parts();
        let row = self.checked_row(&ctx, &scope, &scope.name)?;
        let member =
            row.stack.members.get(req.member as usize).ok_or_else(|| {
                StackBranchError::InvalidArgument("member index out of range".into())
            })?;
        Self::ready(&row)?;
        self.collect_diff(&ctx, &row, member, req)
    }

    fn merge(&self, req: Admitted<MergeReq>) -> StackBranchResult<StackRef> {
        let (ctx, scope, request) = req.into_parts();
        match self.start_merge(ctx, scope, request, false)? {
            Recovery::Resumed(stack) => Ok(stack),
            _ => Err(internal("unexpected merge result")),
        }
    }

    fn promote(&self, req: Admitted<Promote>) -> StackBranchResult<()> {
        let (ctx, scope, _) = req.into_parts();
        self.start_merge(ctx, scope, Promote::request(), true)
            .map(drop)
    }

    fn create_restore_point(
        &self,
        req: Admitted<CreateRestorePoint>,
    ) -> StackBranchResult<RestorePoint> {
        let (ctx, scope, request) = admit_restore(req)?;
        validate_stack_name(&request.name)?;
        let ttl = request.ttl_secs.unwrap_or(DEFAULT_RESTORE_TTL_SECS);
        let now = self.now_ms();
        let expires_at = (now / 1000)
            .checked_add(ttl)
            .filter(|expires| ttl > 0 && expires.checked_mul(1000).is_some())
            .ok_or_else(|| StackBranchError::InvalidArgument("invalid restore point TTL".into()))?;
        let req = internal_req(
            format!("restore-{}", generate_stack_ulid(now)?),
            scope.members,
            AsOfPoint::Latest,
        );
        let stack = self.execute_create(&ctx, req, Some(expires_at * 1000))?;
        let point = RestorePoint {
            name: request.name,
            as_of_ms: stack.as_of_ms,
            expires_at,
            stack: stack.name,
            stack_id: stack.stack_id,
        };
        if let Err(e) = self.registry.save_point(&ctx, &scope.name, &point) {
            if matches!(e, StackBranchError::StackExists(_))
                && let Some(row) = self.registry.get(&ctx, &point.stack)?
                && row.stack.stack_id == point.stack_id
            {
                self.resume_deleting_row(row)?;
            }
            return Err(e);
        }
        Ok(point)
    }

    fn list_restore_points(
        &self,
        req: Admitted<ListRestorePoints>,
    ) -> StackBranchResult<Page<RestorePoint>> {
        let (ctx, scope, req) = admit_restore(req)?;
        let mut page = self
            .registry
            .points(&ctx, &scope.name, req.page, self.now_ms() / 1000)?;
        let mut items = Vec::new();
        for p in page.items {
            if let Some(row) = self.registry.get(&ctx, &p.stack)?
                && row.stack.stack_id == p.stack_id
                && row.stack.as_of_ms == p.as_of_ms
                && StackScope::from_stack(&row.stack).members == scope.members
            {
                items.push(p);
            }
        }
        page.items = items;
        Ok(page)
    }

    fn delete_restore_point(&self, req: Admitted<DeleteRestorePoint>) -> StackBranchResult<()> {
        let (ctx, scope, req) = admit_restore(req)?;
        let point = self.load_point(&ctx, &scope.name, &req.name, Some(&req.stack_id))?;
        let row = self.checked_row(&ctx, &scope, &point.stack)?;
        let deleting = self
            .registry
            .retire_point(&ctx, &scope.name, &point, row, self.now_ms())?;
        self.drive_delete_saga(deleting)
    }

    fn fork_restore_point(&self, req: Admitted<ForkRestorePoint>) -> StackBranchResult<StackRef> {
        let (ctx, scope, request) = admit_restore(req)?;
        validate_stack_name(&request.point)?;
        validate_stack_name(&request.destination)?;
        let point = self.load_point(&ctx, &scope.name, &request.point, Some(&request.stack_id))?;
        let source = self.checked_row(&ctx, &scope, &point.stack)?;
        if source.stack.stack_id != point.stack_id || source.stack.as_of_ms != point.as_of_ms {
            return Err(StackBranchError::StackNotFound(request.point));
        }
        let binding = Some((point.stack.clone(), point.stack_id.clone()));
        if let Some(existing) = self.registry.get(&ctx, &request.destination)? {
            if existing.source != binding
                || StackScope::from_stack(&existing.stack).members != scope.members
            {
                return Err(StackBranchError::StackExists(request.destination));
            }
            return self.read_stack(existing);
        }
        Self::ready(&source)?;
        Self::validate_cut_vector(&source)?;
        let now = self.now_ms();
        if point.expires_at <= now / 1000 {
            return Err(StackBranchError::StackNotFound(request.point));
        }
        let mut child = source.clone();
        child.creation_token = None;
        child.source = binding;
        child.operation = None;
        child.lease_epoch = 1;
        child.row_etag = 1;
        child.anchored_count = 0;
        for cut in &mut child.shard_cuts {
            cut.anchored = false;
        }
        let stack = &mut child.stack;
        stack.name = request.destination;
        stack.arn = stack_arn(&ctx.region, &ctx.account, &stack.name);
        stack.stack_id = generate_stack_ulid(now)?;
        stack.owner_principal = ctx.principal.clone();
        stack.state = StackState::Creating;
        stack.step = 0;
        stack.created_at_ms = now;
        stack.updated_at_ms = now;
        for (idx, m) in stack.members.iter_mut().enumerate() {
            m.branch_id = stack_member_branch_id(&stack.stack_id, m.service, idx)?;
        }
        self.registry
            .fork_point(&ctx, &scope.name, &point, source, &child)?;
        self.drive_create_saga(child)
    }

    fn rollback(&self, req: Admitted<RollbackReq>) -> StackBranchResult<RollbackReport> {
        let (ctx, scope, to) = admit_restore(req)?;
        let now = self.now_ms();
        // Restoring the whole shared platform table could roll back unrelated clusters.
        if scope.members.iter().any(|m| m.service == MemberService::Kv) {
            return Err(StackBranchError::UnsupportedService(MemberService::Kv));
        }
        let temporary = matches!(to, RollbackReq::AsOfMs(_));
        let (name, id) = match to {
            RollbackReq::RestorePoint(name) => {
                let point = self.load_point(&ctx, &scope.name, &name, None)?;
                (point.stack, Some(point.stack_id))
            }
            RollbackReq::SafetyStack(name) => {
                if !name.starts_with("pre-rollback-") && !name.starts_with("pre-merge-") {
                    return Err(StackBranchError::InvalidArgument(
                        "expected safety stack".into(),
                    ));
                }
                (name, None)
            }
            RollbackReq::AsOfMs(ms) => {
                let req = internal_req(
                    format!("as-of-{}", generate_stack_ulid(now)?),
                    scope.members.clone(),
                    AsOfPoint::TimestampMs(ms),
                );
                let stack =
                    self.execute_create(&ctx, req, Some(now.saturating_add(STACK_SAGA_LEASE_MS)))?;
                (stack.name, Some(stack.stack_id))
            }
        };
        let mut row = self.checked_row(&ctx, &scope, &name)?;
        if id.is_some_and(|id| id != row.stack.stack_id) {
            return Err(StackBranchError::StackNotFound(name));
        }
        if row.stack.state == StackState::Failed
            && let Some(op) = row.operation.as_deref()
        {
            let op = Operation::decode(op)?;
            if op.restore {
                self.claim_operation(&mut row, &op)?;
                self.drive_operation(row)?;
                return Ok(RollbackReport {
                    safety_stack: op.safety,
                });
            }
        }
        Self::ready(&row)?;
        let (_, safety_stack) =
            self.launch_operation(&ctx, row, format!("pre-rollback-{now}"), None, temporary)?;
        Ok(RollbackReport { safety_stack })
    }
}

impl StackBranchService {
    pub(super) fn read_stack(&self, row: StackRow) -> StackBranchResult<StackRef> {
        let name = row.stack.name.clone();
        match self.recover(row)? {
            Recovery::Observed(stack) | Recovery::Resumed(stack) => Ok(stack),
            Recovery::Deleted => Err(StackBranchError::StackNotFound(name)),
        }
    }

    pub(super) fn ready(row: &StackRow) -> StackBranchResult<()> {
        if row.reader.is_some() || row.stack.state != StackState::Ready {
            return Err(busy(row));
        }
        Ok(())
    }

    fn get_row(&self, ctx: &StackAuthContext, name: &str) -> StackBranchResult<StackRow> {
        ctx.validate()?;
        validate_stack_name(name)?;
        self.registry
            .get(ctx, name)?
            .ok_or_else(|| StackBranchError::StackNotFound(name.to_owned()))
    }

    fn load_point(
        &self,
        ctx: &StackAuthContext,
        scope: &str,
        name: &str,
        stack_id: Option<&str>,
    ) -> StackBranchResult<RestorePoint> {
        validate_stack_name(name)?;
        let point = self
            .registry
            .load_point(ctx, scope, name, self.now_ms() / 1000)?;
        if stack_id.is_some_and(|id| id != point.stack_id) {
            return Err(StackBranchError::StackNotFound(name.to_owned()));
        }
        Ok(point)
    }

    fn checked_row(
        &self,
        ctx: &StackAuthContext,
        scope: &StackScope,
        name: &str,
    ) -> StackBranchResult<StackRow> {
        scope.validate_restore()?;
        let row = self.get_row(ctx, name)?;
        if StackScope::from_stack(&row.stack).members != scope.members {
            return Err(StackBranchError::Unauthorized(
                "admitted members differ from stack".into(),
            ));
        }
        for m in &row.stack.members {
            self.check_member(&row.stack.account, m)?;
        }
        Ok(row)
    }

    fn launch_operation(
        &self,
        ctx: &StackAuthContext,
        mut row: StackRow,
        safety_name: String,
        request: Option<MergeReq>,
        delete_after: bool,
    ) -> StackBranchResult<(Recovery, String)> {
        let members = StackScope::from_stack(&row.stack).members;
        let req = internal_req(safety_name, members, AsOfPoint::Latest);
        let safety = self.execute_create(ctx, req, None)?;
        let restore = request.is_none();
        let op = Operation {
            request: request.unwrap_or(MergeReq {
                merge_id: safety.stack_id,
                strategy: MergeStrategy::FailOnConflict,
            }),
            safety: safety.name.clone(),
            delete_after,
            restore,
        };
        row.stack.step = 0;
        self.claim_operation(&mut row, &op)?;
        Ok((self.drive_operation(row)?, safety.name))
    }

    fn start_merge(
        &self,
        ctx: StackAuthContext,
        scope: StackScope,
        request: MergeReq,
        promote: bool,
    ) -> StackBranchResult<Recovery> {
        request.validate()?;
        let mut row = self.checked_row(&ctx, &scope, &scope.name)?;
        if let Some(saved) = &row.operation {
            let op = Operation::decode(saved)?;
            if op.request == request && op.delete_after == promote && !op.restore {
                if row.stack.state == StackState::Ready {
                    return Ok(Recovery::Resumed(row.stack));
                }
                if row.stack.state == StackState::Failed {
                    self.claim_operation(&mut row, &op)?;
                    return self.drive_operation(row);
                }
            }
            return Err(busy(&row));
        }
        Self::ready(&row)?;
        self.require_eligible(&ctx, &row, &request)?;
        let safety_name = format!("pre-merge-{}", generate_stack_ulid(self.now_ms())?);
        self.launch_operation(&ctx, row, safety_name, Some(request), promote)
            .map(|(recovery, _)| recovery)
    }

    fn claim_operation(&self, row: &mut StackRow, op: &Operation) -> StackBranchResult<()> {
        row.operation = Some(serde_json::to_string(op).map_err(internal)?);
        row.stack.state = if op.restore {
            StackState::RollingBack
        } else {
            StackState::Merging
        };
        row.stack.error = None;
        self.registry.takeover(row, self.now_ms())
    }

    pub(super) fn delete_restore_pins(&self, row: &mut StackRow) -> StackBranchResult<()> {
        let Some(raw) = row.operation.as_deref() else {
            return Ok(());
        };
        let op = Operation::decode(raw)?;
        if op.restore {
            self.release_restore_pins(row, &op.request.merge_id)?;
        }
        Ok(())
    }

    pub(super) fn drive_operation(&self, mut row: StackRow) -> StackBranchResult<Recovery> {
        let raw = row
            .operation
            .as_deref()
            .ok_or_else(|| internal("missing stack operation"))?;
        let op = Operation::decode(raw)?;
        if op.restore != (row.stack.state == StackState::RollingBack) {
            return Err(internal("operation state mismatch"));
        }
        let ctx = StackAuthContext::new(
            &row.stack.owner_principal,
            row.stack.qualified_owner()?.clone(),
            &row.stack.region,
        );
        let safety = if op.restore {
            let safety = self.checked_row(&ctx, &StackScope::from_stack(&row.stack), &op.safety)?;
            if safety.stack.stack_id != op.request.merge_id
                || safety.stack.state != StackState::Ready
            {
                return Err(internal("safety stack changed"));
            }
            Some(safety.stack)
        } else {
            None
        };
        for i in row.stack.step as usize..row.stack.members.len() {
            self.ensure_lease_active(&row)?;
            let result = (|| {
                if let Some(safety) = &safety {
                    let m = self.restore_source(&row, &op.request.merge_id, i)?;
                    let safety_generation = safety.members[i].base_generation;
                    return self.run_member(
                        &row,
                        &m,
                        &op.request,
                        MergePass::Restore { safety_generation },
                    );
                }
                // A safety capture or takeover can outlive the original preflight.
                if i == 0 && op.request.strategy == MergeStrategy::FailOnConflict {
                    self.require_eligible(&ctx, &row, &op.request)?;
                }
                self.run_member(&row, &row.stack.members[i], &op.request, MergePass::Apply)
            })();
            if let Err(e) = result {
                self.ensure_lease_active(&row)?;
                let m = &row.stack.members[i];
                row.stack.error = Some(format!("{}:{} step {i}: {e}", m.service, m.resource));
                row.stack.state = StackState::Failed;
                row.stack.updated_at_ms = self.now_ms();
                self.registry.cas_update(&row, row.row_etag)?;
                return Err(e);
            }
            self.advance(&mut row, i)?;
        }
        if op.restore {
            self.release_restore_pins(&mut row, &op.request.merge_id)?;
            row.operation = None;
        }
        self.ensure_lease_active(&row)?;
        if op.delete_after {
            row.stack.state = StackState::Deleting;
            self.registry.takeover(&mut row, self.now_ms())?;
            return self.drive_delete_saga(row).map(|()| Recovery::Deleted);
        }
        row.stack.state = StackState::Ready;
        row.stack.updated_at_ms = self.now_ms();
        self.registry.cas_update(&row, row.row_etag)?;
        Ok(Recovery::Resumed(row.stack))
    }
}
