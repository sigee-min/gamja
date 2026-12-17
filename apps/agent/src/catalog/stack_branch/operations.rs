//! Stack operations share A1's lease and cursor. Each member's applier owns
//! the finer-grained cursor, committed in the transaction with its effects.
use super::{Recovery, StackBranchService, registry::StackRow, saga::member_scope};
use contracts::{
    branch::{
        AsOfPoint, BranchId, CreateBranchReq, DeleteBranchReq, DiffBranchReq, MergeBranchReq,
        MergePass, MergeStrategy,
    },
    branch_stack::*,
    containers::Directory,
};
use serde::{Deserialize, Serialize};

fn internal(e: impl std::fmt::Display) -> StackBranchError {
    StackBranchError::Internal(e.to_string())
}

#[derive(Serialize, Deserialize)]
struct Operation {
    request: MergeReq,
    safety: String,
    delete_after: bool,
    restore: bool,
}

impl Operation {
    fn restore_pin(&self, i: usize) -> StackBranchResult<BranchId> {
        BranchId::parse(format!("rollback/{}/{i}", self.request.merge_id)).map_err(internal)
    }
}

impl StackBranchPort for StackBranchService {
    fn create(&self, ctx: &StackAuthContext, req: CreateStackReq) -> StackBranchResult<StackRef> {
        ctx.validate()?;
        self.execute_create(ctx, req, None)
    }

    fn get(&self, ctx: &StackAuthContext, name: &str) -> StackBranchResult<StackRef> {
        ctx.validate()?;
        validate_stack_name(name)?;

        let Some(row) = self.registry.get(ctx, name)? else {
            return Err(contracts::branch_stack::StackBranchError::StackNotFound(
                name.to_owned(),
            ));
        };
        self.read_stack(row)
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
            return Err(StackBranchError::StackBusy {
                state: row.stack.state,
            });
        }
        Self::ready(&row)?;
        self.preflight(&ctx, &row, &request)
    }

    fn diff(&self, req: Admitted<StackDiffReq>) -> StackBranchResult<StackDiffPage> {
        use contracts::branch::{MAX_BRANCH_DIFF_LIMIT, MAX_DETAIL_ENTRIES, MAX_STACK_DIFF_BYTES};
        let (ctx, scope, req) = req.into_parts();
        let row = self.checked_row(&ctx, &scope, &scope.name)?;
        let member = row
            .stack
            .members
            .get(req.member as usize)
            .ok_or_else(|| StackBranchError::InvalidArgument("member index out of range".into()))?
            .clone();
        Self::ready(&row)?;
        if req.detail && member.service == MemberService::Vector {
            return Err(StackBranchError::UnsupportedService(member.service));
        }
        let before = self.begin_sample(&ctx, &row)?;
        // Bind even transitions to another member to the original stack-wide cut.
        let bind = |index: u32, raw: &str| {
            let mut hash = blake3::Hasher::new();
            hash.update(before.as_bytes());
            hash.update(&index.to_le_bytes());
            hash.update(&[u8::from(req.detail)]);
            hash.update(raw.as_bytes());
            format!("{}:{raw}", hash.finalize().to_hex())
        };
        let cursor = if let Some(token) = &req.cursor {
            let (_, raw) = token.split_once(':').ok_or(StackBranchError::StaleCut)?;
            if bind(req.member, raw) != *token {
                return Err(StackBranchError::StaleCut);
            }
            (!raw.is_empty()).then(|| raw.to_owned())
        } else {
            None
        };
        let mut query = DiffBranchReq {
            source_branch: member.branch_id.clone(),
            target_branch: BranchId::main(),
            cursor,
            limit: req.limit,
        };
        query
            .validate()
            .map_err(|e| StackBranchError::InvalidArgument(e.to_string()))?;
        let mut limit = req.limit.unwrap_or(MAX_BRANCH_DIFF_LIMIT);
        if req.detail {
            limit = limit.min(MAX_DETAIL_ENTRIES);
        }
        let result = loop {
            query.limit = Some(limit);
            let mut details = req.detail.then(Vec::new);
            let mut page = self
                .branch_router
                .diff_page(&query, details.as_mut())
                .map_err(|_| internal("owner diff unavailable"))?;
            if member.service == MemberService::Kv {
                let mut entries = Vec::new();
                for (index, mut entry) in page.entries.into_iter().enumerate() {
                    if let Some(key) = self
                        .kv_diff_key(&ctx.account, &member, &entry.key, true)
                        .map_err(internal)?
                    {
                        entry.service = MemberService::Kv;
                        entry.key = key;
                        if let Some(images) = &mut details {
                            images.swap(entries.len(), index);
                        }
                        entries.push(entry);
                    }
                }
                if let Some(images) = &mut details {
                    images.truncate(entries.len());
                }
                page.entries = entries;
            }
            if page
                .next_cursor
                .as_ref()
                .is_some_and(|c| c.len() > contracts::branch::MAX_DIFF_CURSOR_BYTES)
            {
                return Err(internal("diff key exceeds cursor capacity"));
            }
            let next_member = req.member + u32::from(page.next_cursor.is_none());
            page.next_cursor = page.next_cursor.map(|raw| bind(req.member, &raw));
            let next = ((next_member as usize) < row.stack.members.len()).then(|| StackDiffReq {
                detail: req.detail,
                member: next_member,
                cursor: Some(
                    page.next_cursor
                        .clone()
                        .unwrap_or_else(|| bind(next_member, "")),
                ),
                limit: req.limit,
            });
            let result = StackDiffPage {
                member: member.clone(),
                page,
                next,
                details,
            };
            if serde_json::to_vec(&result).map_err(internal)?.len() <= MAX_STACK_DIFF_BYTES {
                break result;
            }
            if limit == 1 {
                return Err(internal("diff key exceeds page size"));
            }
            limit /= 2;
        };
        if self.sample(&ctx, &row)? != before {
            return Err(StackBranchError::StaleCut);
        }
        Ok(result)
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
            .map(|_| ())
    }

    fn create_restore_point(
        &self,
        req: Admitted<CreateRestorePoint>,
    ) -> StackBranchResult<RestorePoint> {
        let (ctx, scope, request) = req.into_parts();
        ctx.validate()?;
        scope.validate_restore()?;
        validate_stack_name(&request.name)?;
        let ttl = request.ttl_secs.unwrap_or(DEFAULT_RESTORE_TTL_SECS);
        let now = self.now_ms();
        let expires_at = (now / 1000)
            .checked_add(ttl)
            .filter(|expires| ttl > 0 && expires.checked_mul(1000).is_some())
            .ok_or_else(|| StackBranchError::InvalidArgument("invalid restore point TTL".into()))?;
        let stack = self.execute_create(
            &ctx,
            CreateStackReq {
                name: format!("restore-{}", generate_stack_ulid(now)?),
                members: scope.members,
                as_of: AsOfPoint::Latest,
                creation_token: None,
            },
            Some(expires_at * 1000),
        )?;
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
        let (ctx, scope, req) = req.into_parts();
        ctx.validate()?;
        scope.validate_restore()?;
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
        let (ctx, scope, req) = req.into_parts();
        ctx.validate()?;
        scope.validate_restore()?;
        validate_stack_name(&req.name)?;
        let point = self
            .registry
            .load_point(&ctx, &scope.name, &req.name, self.now_ms() / 1000)?;
        if req.stack_id != point.stack_id {
            return Err(StackBranchError::StackNotFound(req.name));
        }
        let row = self.checked_row(&ctx, &scope, &point.stack)?;
        let deleting = self
            .registry
            .retire_point(&ctx, &scope.name, &point, row, self.now_ms())?;
        self.drive_delete_saga(deleting)
    }

    fn fork_restore_point(&self, req: Admitted<ForkRestorePoint>) -> StackBranchResult<StackRef> {
        let (ctx, scope, request) = req.into_parts();
        ctx.validate()?;
        scope.validate_restore()?;
        validate_stack_name(&request.point)?;
        validate_stack_name(&request.destination)?;
        let point =
            self.registry
                .load_point(&ctx, &scope.name, &request.point, self.now_ms() / 1000)?;
        if point.stack_id != request.stack_id {
            return Err(StackBranchError::StackNotFound(request.point));
        }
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
        #[cfg(test)]
        self.crash_at(super::SagaFaultPoint::Claimed)?;
        self.drive_create_saga(child)
    }

    fn rollback(&self, req: Admitted<RollbackReq>) -> StackBranchResult<RollbackReport> {
        let (ctx, scope, to) = req.into_parts();
        ctx.validate()?;
        scope.validate_restore()?;
        let now = self.now_ms();
        // Restoring the whole shared platform table could roll back unrelated clusters.
        if scope.members.iter().any(|m| m.service == MemberService::Kv) {
            return Err(StackBranchError::UnsupportedService(MemberService::Kv));
        }
        let temporary = matches!(to, RollbackReq::AsOfMs(_));
        let (name, id) = match to {
            RollbackReq::RestorePoint(name) => {
                validate_stack_name(&name)?;
                let point = self
                    .registry
                    .load_point(&ctx, &scope.name, &name, now / 1000)?;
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
                let stack = self.execute_create(
                    &ctx,
                    CreateStackReq {
                        name: format!("as-of-{}", generate_stack_ulid(now)?),
                        members: scope.members.clone(),
                        as_of: AsOfPoint::TimestampMs(ms),
                        creation_token: None,
                    },
                    Some(now.saturating_add(STACK_SAGA_LEASE_MS)),
                )?;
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
            let op: Operation = serde_json::from_str(op).map_err(internal)?;
            if op.restore {
                self.claim_operation(&mut row, &op)?;
                self.drive_operation(row)?;
                return Ok(RollbackReport {
                    safety_stack: op.safety,
                });
            }
        }
        Self::ready(&row)?;
        let safety = self.execute_create(
            &ctx,
            CreateStackReq {
                name: format!("pre-rollback-{now}"),
                members: scope.members,
                as_of: AsOfPoint::Latest,
                creation_token: None,
            },
            None,
        )?;
        let op = Operation {
            request: MergeReq {
                merge_id: safety.stack_id,
                strategy: MergeStrategy::FailOnConflict,
            },
            safety: safety.name.clone(),
            delete_after: temporary,
            restore: true,
        };
        row.stack.step = 0;
        self.claim_operation(&mut row, &op)?;
        self.drive_operation(row)?;
        Ok(RollbackReport {
            safety_stack: safety.name,
        })
    }
}

impl StackBranchService {
    pub(super) fn read_stack(&self, row: StackRow) -> StackBranchResult<StackRef> {
        let name = row.stack.name.clone();
        match self.recover(row)? {
            Recovery::Observed(stack) | Recovery::Resumed(stack) => Ok(stack),
            Recovery::Deleted => Err(contracts::branch_stack::StackBranchError::StackNotFound(
                name,
            )),
        }
    }
    pub(super) fn ready(row: &StackRow) -> StackBranchResult<()> {
        if row.reader.is_some() || row.stack.state != StackState::Ready {
            return Err(StackBranchError::StackBusy {
                state: row.stack.state,
            });
        }
        Ok(())
    }
    fn checked_row(
        &self,
        ctx: &StackAuthContext,
        scope: &StackScope,
        name: &str,
    ) -> StackBranchResult<StackRow> {
        ctx.validate()?;
        scope.validate_restore()?;
        validate_stack_name(name)?;
        let row = self
            .registry
            .get(ctx, name)?
            .ok_or_else(|| StackBranchError::StackNotFound(name.to_owned()))?;
        if StackScope::from_stack(&row.stack).members != scope.members {
            return Err(StackBranchError::Unauthorized(
                "admitted members differ from stack".into(),
            ));
        }
        for m in &row.stack.members {
            self.verify_member_identity(&row.stack.account, m)
                .map_err(internal)?
        }
        Ok(row)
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
            let op: Operation = serde_json::from_str(saved).map_err(internal)?;
            if op.request == request && op.delete_after == promote && !op.restore {
                if row.stack.state == StackState::Ready {
                    return Ok(Recovery::Resumed(row.stack));
                }
                if row.stack.state == StackState::Failed {
                    self.claim_operation(&mut row, &op)?;
                    return self.drive_operation(row);
                }
            }
            return Err(StackBranchError::StackBusy {
                state: row.stack.state,
            });
        }
        Self::ready(&row)?;
        self.require_eligible(&ctx, &row, &request)?;
        let safety = self.execute_create(
            &ctx,
            CreateStackReq {
                name: format!("pre-merge-{}", generate_stack_ulid(self.now_ms())?),
                members: scope.members,
                as_of: AsOfPoint::Latest,
                creation_token: None,
            },
            None,
        )?;
        row.stack.step = 0;
        self.claim_operation(
            &mut row,
            &Operation {
                request,
                delete_after: promote,
                safety: safety.name,
                restore: false,
            },
        )?;
        self.drive_operation(row)
    }

    fn require_eligible(
        &self,
        ctx: &StackAuthContext,
        row: &StackRow,
        request: &MergeReq,
    ) -> StackBranchResult<()> {
        let check = self.preflight(ctx, row, request)?;
        if !check.eligible {
            let first = check
                .conflicts
                .into_iter()
                .next()
                .ok_or_else(|| internal("missing conflict"))?;
            return Err(StackBranchError::MergeConflict {
                service: first.service,
                resource: first.resource,
                keys: first.keys,
            });
        }
        Ok(())
    }

    /// Settle relevant pool shards before starting a double-collect, never
    /// between its two observations.
    fn begin_sample(
        &self,
        ctx: &StackAuthContext,
        row: &StackRow,
    ) -> StackBranchResult<blake3::Hash> {
        for cut in row.shard_cuts.iter().rev() {
            if row
                .stack
                .members
                .iter()
                .any(|m| m.shard_id == cut.shard_id && m.service != MemberService::Rdb)
            {
                self.healthy_shard_by_id(cut.shard_id)
                    .map_err(internal)?
                    .branch_store()
                    .settle_stack_cut()
                    .map_err(internal)?;
            }
        }
        self.sample(ctx, row)
    }

    fn sample(&self, ctx: &StackAuthContext, row: &StackRow) -> StackBranchResult<blake3::Hash> {
        let current = self
            .registry
            .get(ctx, &row.stack.name)?
            .ok_or(StackBranchError::StaleCut)?;
        if current.stack.stack_id != row.stack.stack_id
            || current.row_etag != row.row_etag
            || current.lease_epoch != row.lease_epoch
            || current.stack.members != row.stack.members
        {
            return Err(StackBranchError::StaleCut);
        }
        for m in &row.stack.members {
            self.verify_member_identity(&row.stack.account, m)
                .map_err(internal)?;
            if !row.shard_cuts.iter().any(|cut| cut.shard_id == m.shard_id) {
                return Err(internal("missing member cut"));
            }
        }
        let mut revisions = Vec::new();
        for cut in &row.shard_cuts {
            let shard = self.healthy_shard_by_id(cut.shard_id).map_err(internal)?;
            let rt = shard.runtime();
            rt.read_fence().map_err(internal)?;
            // SQL main and overlay commits both advance the persisted
            // sequence. Physical checkpoints do not change that cut.
            let mut pool = false;
            for m in row
                .stack
                .members
                .iter()
                .filter(|m| m.shard_id == cut.shard_id)
            {
                if m.service == MemberService::Rdb {
                    let seq = self
                        .branch_router
                        .database_port(&Default::default())
                        .and_then(|db| db.stack_sequence(&m.resource, shard.store_id()))
                        .map_err(internal)?;
                    revisions.push((shard.store_id(), seq, None));
                } else {
                    pool = true;
                }
            }
            if pool {
                revisions.push((
                    shard.store_id(),
                    shard.snapshot().map_err(internal)?.generation(),
                    Some((rt.last_order(), rt.visible_sequences())),
                ));
            }
        }
        Ok(blake3::hash(
            &serde_json::to_vec(&(ctx, &row.stack, row.row_etag, row.lease_epoch, revisions))
                .map_err(internal)?,
        ))
    }

    // All owners must finish before the second sample, even on a conflict.
    fn preflight(
        &self,
        ctx: &StackAuthContext,
        row: &StackRow,
        req: &MergeReq,
    ) -> StackBranchResult<MergePreview> {
        let before = self.begin_sample(ctx, row)?;
        let mut conflicts = Vec::new();
        let mut conflict_count = 0;
        let mut bytes = 32 * 1024usize;
        let mut remaining = 64;
        for member in &row.stack.members {
            let mut group = MemberConflicts {
                service: member.service,
                resource: member.resource.clone(),
                count: 0,
                keys: Vec::new(),
                truncated: false,
            };
            self.run_member(
                row,
                member,
                req,
                MergePass::Check(&mut |key| {
                    let decoded;
                    let key = if member.service == MemberService::Kv {
                        decoded = self
                            .kv_diff_key(&ctx.account, member, key, false)?
                            .ok_or(model::Error::Unauthorized)?;
                        &decoded
                    } else {
                        key
                    };
                    group.count += 1;
                    if remaining > 0 && bytes > 0 {
                        let size = serde_json::to_vec(key)
                            .map_err(model::Error::backend)?
                            .len()
                            + 1;
                        if size <= bytes {
                            bytes -= size;
                            remaining -= 1;
                            group.keys.push(key.clone());
                            return Ok(());
                        }
                    }
                    group.truncated = true;
                    Ok(())
                }),
            )?;
            if group.count > 0 {
                conflict_count += group.count;
                conflicts.push(group);
            }
        }
        #[cfg(test)]
        self.crash_at(super::SagaFaultPoint::Checked)?;
        if self.sample(ctx, row)? != before {
            return Err(StackBranchError::StaleCut);
        }
        Ok(MergePreview {
            stack_id: row.stack.stack_id.clone(),
            strategy: req.strategy,
            eligible: conflict_count == 0 || req.strategy != MergeStrategy::FailOnConflict,
            conflict_count,
            conflicts,
        })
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

    fn run_member(
        &self,
        row: &StackRow,
        m: &StackMember,
        req: &MergeReq,
        pass: MergePass,
    ) -> StackBranchResult<()> {
        self.verify_member_identity(&row.stack.account, m)
            .map_err(internal)?;
        let mut hash = blake3::Hasher::new();
        hash.update(m.branch_id.as_bytes());
        hash.update(&[0]);
        hash.update(req.merge_id.as_bytes());
        let checking = pass.checking();
        let report = self
            .branch_router
            .merge_pass(
                &MergeBranchReq {
                    source_branch: m.branch_id.clone(),
                    target_branch: BranchId::main(),
                    merge_id: Some(hash.finalize().to_hex().to_string()),
                    strategy: req.strategy,
                },
                pass,
                || {
                    #[cfg(test)]
                    if m.service == MemberService::Rdb {
                        self.crash_at(super::SagaFaultPoint::SqlPage)
                            .map_err(model::Error::from)?;
                    }
                    self.ensure_lease_active(row)
                        .map(|_| ())
                        .map_err(model::Error::from)
                },
            )
            .map_err(|error| match error {
                model::Error::InvalidArgument(_) if checking => {
                    StackBranchError::UnsupportedService(m.service)
                }
                model::Error::Conflict(reason) if checking && reason == "RdbSchemaDrift" => {
                    StackBranchError::UnsupportedService(m.service)
                }
                _ => internal(error),
            })?;
        if !report.conflicts.is_empty() {
            return Err(StackBranchError::MergeConflict {
                service: m.service,
                resource: m.resource.clone(),
                keys: report
                    .conflicts
                    .into_iter()
                    .map(|entry| {
                        if m.service == MemberService::Kv {
                            self.kv_diff_key(&row.stack.account, m, &entry.key, false)
                                .map_err(internal)?
                                .ok_or_else(|| internal("invalid KV conflict"))
                        } else {
                            Ok(entry.key)
                        }
                    })
                    .collect::<StackBranchResult<_>>()?,
            });
        }
        Ok(())
    }

    // Pool merges consume a branch. Use a per-operation pin so a restore
    // point stays reusable, and never include edits to the point's overlay.
    fn restore_source(
        &self,
        row: &StackRow,
        op: &Operation,
        i: usize,
    ) -> StackBranchResult<StackMember> {
        let mut member = row.stack.members[i].clone();
        if member.service != MemberService::Rdb {
            self.verify_member_identity(&row.stack.account, &member)
                .map_err(internal)?;
            member.branch_id = op.restore_pin(i)?;
            let (req, present) = self.restore_pin_request(row, &member)?;
            let dataset = row.index.identities[i].dataset();
            let shard = self
                .healthy_shard_by_id(member.shard_id)
                .map_err(internal)?;
            self.branch_router
                .install_local(&req, &shard, Some(&row.stack.stack_id), |store, hold| {
                    if present {
                        return store.get_branch(&req.branch_id);
                    }
                    let _admission = dataset.map(|id| self.catalog.enter(id)).transpose()?;
                    store.create_restore_pin(&req, dataset, &row.stack.stack_id, hold, || {
                        crate::runtime::rdb::branch_inventory(
                            self.branch_router.router(),
                            store.store(),
                            &req.branch_id,
                        )
                    })
                })
                .map_err(internal)?;
        }
        Ok(member)
    }

    fn restore_pin_request(
        &self,
        row: &StackRow,
        member: &StackMember,
    ) -> StackBranchResult<(CreateBranchReq, bool)> {
        let req = CreateBranchReq {
            branch_id: member.branch_id.clone(),
            scope: member_scope(member.service, &member.resource),
            as_of: Some(AsOfPoint::Generation(member.base_generation)),
            parent_branch: None,
            owner: Some(row.stack.qualified_owner()?.clone()),
        };
        let pin = self
            .branch_router
            .get_branch(&member.branch_id)
            .map_err(internal)?;
        if let Some(b) = &pin
            && (b.scope != req.scope
                || b.base_generation != member.base_generation
                || b.owner != req.owner
                || b.parent_branch.is_some())
        {
            return Err(internal("restore pin changed"));
        }
        if let Some(meta) = &pin {
            self.healthy_shard_by_id(member.shard_id)
                .map_err(internal)?
                .branch_store()
                .verify_restore_pin(&row.stack.stack_id, meta)
                .map_err(internal)?;
        }
        Ok((req, pin.is_some()))
    }

    pub(super) fn delete_restore_pins(&self, row: &mut StackRow) -> StackBranchResult<()> {
        let Some(raw) = &row.operation else {
            return Ok(());
        };
        let op: Operation = serde_json::from_str(raw).map_err(internal)?;
        if !op.restore {
            return Ok(());
        }
        for i in 0..row.stack.members.len().min(row.stack.step as usize + 1) {
            if row.stack.members[i].service == MemberService::Rdb {
                continue;
            }
            self.heartbeat(row)?;
            let mut pin = row.stack.members[i].clone();
            pin.branch_id = op.restore_pin(i)?;
            if !self.restore_pin_request(row, &pin)?.1 {
                continue;
            }
            if row.stack.state == StackState::Deleting {
                self.delete_member_branch_fenced(
                    &pin,
                    &row.stack.stack_id,
                    row.lease_epoch,
                    pool::branch::AnchorPhase::Deleting,
                )?;
            } else {
                let req = DeleteBranchReq {
                    branch_id: pin.branch_id,
                };
                let shard = self.healthy_shard_by_id(pin.shard_id).map_err(internal)?;
                match self.branch_router.release_local(
                    &req,
                    &shard,
                    Some(&row.stack.stack_id),
                    |store, hold| store.release_restore_pin(&req, &row.stack.stack_id, hold),
                ) {
                    Ok(()) | Err(model::Error::NotFound) => {}
                    Err(e) => return Err(internal(e)),
                }
            }
            #[cfg(test)]
            self.crash_at(super::SagaFaultPoint::RestoreCleanup)?;
        }
        Ok(())
    }

    pub(super) fn drive_operation(&self, mut row: StackRow) -> StackBranchResult<Recovery> {
        let op: Operation = serde_json::from_str(
            row.operation
                .as_deref()
                .ok_or_else(|| internal("missing stack operation"))?,
        )
        .map_err(internal)?;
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
            let result = if let Some(safety) = &safety {
                let safety_generation = safety.members[i].base_generation;
                self.restore_source(&row, &op, i).and_then(|m| {
                    self.run_member(
                        &row,
                        &m,
                        &op.request,
                        MergePass::Restore { safety_generation },
                    )
                })
            } else {
                // A safety capture or takeover can outlive the original preflight.
                let check = if i == 0 && op.request.strategy == MergeStrategy::FailOnConflict {
                    self.require_eligible(&ctx, &row, &op.request)
                } else {
                    Ok(())
                };
                check.and_then(|()| {
                    self.run_member(&row, &row.stack.members[i], &op.request, MergePass::Apply)
                })
            };
            if let Err(e) = result {
                self.ensure_lease_active(&row)?;
                let m = &row.stack.members[i];
                row.stack.error = Some(format!("{}:{} step {i}: {e}", m.service, m.resource));
                row.stack.state = StackState::Failed;
                row.stack.updated_at_ms = self.now_ms();
                self.registry.cas_update(&row, row.row_etag)?;
                return Err(e);
            }
            #[cfg(test)]
            self.crash_at(super::SagaFaultPoint::MemberApplied)?;
            self.advance(&mut row, i)?;
        }
        if op.restore {
            self.delete_restore_pins(&mut row)?;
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
