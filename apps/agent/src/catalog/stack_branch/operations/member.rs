use super::super::{StackBranchService, registry::StackRow};
use contracts::{branch::*, branch_stack::*};
use std::sync::Arc;

pub(super) fn internal(e: impl std::fmt::Display) -> StackBranchError {
    StackBranchError::Internal(e.to_string())
}

impl StackBranchService {
    pub(super) fn healthy_shard(&self, id: u32) -> StackBranchResult<Arc<pool::MicroStoreShard>> {
        self.healthy_shard_by_id(id).map_err(internal)
    }

    pub(super) fn check_member(&self, account: &str, m: &StackMember) -> StackBranchResult<()> {
        self.verify_member_identity(account, m).map_err(internal)
    }

    pub(super) fn run_member(
        &self,
        row: &StackRow,
        m: &StackMember,
        req: &MergeReq,
        pass: MergePass,
    ) -> StackBranchResult<()> {
        self.check_member(&row.stack.account, m)?;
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
                || self.ensure_lease_active(row).map(drop).map_err(Into::into),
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
        if report.conflicts.is_empty() {
            return Ok(());
        }
        let mut keys = Vec::with_capacity(report.conflicts.len());
        for entry in report.conflicts {
            keys.push(if m.service == MemberService::Kv {
                self.kv_diff_key(&row.stack.account, m, &entry.key, false)
                    .map_err(internal)?
                    .ok_or_else(|| internal("invalid KV conflict"))?
            } else {
                entry.key
            });
        }
        Err(StackBranchError::MergeConflict {
            service: m.service,
            resource: m.resource.clone(),
            keys,
        })
    }

    pub(super) fn collect_diff(
        &self,
        ctx: &StackAuthContext,
        row: &StackRow,
        member: &StackMember,
        req: StackDiffReq,
    ) -> StackBranchResult<StackDiffPage> {
        if req.detail && member.service == MemberService::Vector {
            return Err(StackBranchError::UnsupportedService(member.service));
        }
        let before = self.sample(ctx, row, true)?;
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
                    let Some(key) = self
                        .kv_diff_key(&ctx.account, member, &entry.key, true)
                        .map_err(internal)?
                    else {
                        continue;
                    };
                    entry.service = MemberService::Kv;
                    entry.key = key;
                    if let Some(images) = &mut details {
                        images.swap(entries.len(), index);
                    }
                    entries.push(entry);
                }
                if let Some(images) = &mut details {
                    images.truncate(entries.len());
                }
                page.entries = entries;
            }
            let next_cursor = page.next_cursor.as_deref();
            if next_cursor.is_some_and(|c| c.len() > MAX_DIFF_CURSOR_BYTES) {
                return Err(internal("diff key exceeds cursor capacity"));
            }
            let next_member = req.member + u32::from(next_cursor.is_none());
            page.next_cursor = next_cursor.map(|raw| bind(req.member, raw));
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
        if self.sample(ctx, row, false)? != before {
            return Err(StackBranchError::StaleCut);
        }
        Ok(result)
    }

    pub(super) fn require_eligible(
        &self,
        ctx: &StackAuthContext,
        row: &StackRow,
        request: &MergeReq,
    ) -> StackBranchResult<()> {
        // An unrelated shard write can invalidate the sample. Repeat only the
        // read-only scan, with the same stack identity, etag and lease epoch.
        let check = match self.preflight(ctx, row, request) {
            Err(StackBranchError::StaleCut) => self.preflight(ctx, row, request)?,
            result => result?,
        };
        if !check.eligible {
            let Some(first) = check.conflicts.into_iter().next() else {
                return Err(internal("missing conflict"));
            };
            return Err(StackBranchError::MergeConflict {
                service: first.service,
                resource: first.resource,
                keys: first.keys,
            });
        }
        Ok(())
    }

    fn sample(
        &self,
        ctx: &StackAuthContext,
        row: &StackRow,
        settle: bool,
    ) -> StackBranchResult<blake3::Hash> {
        let members = &row.stack.members;
        if settle {
            // Settle relevant pool shards before starting a double-collect, never
            // between its two observations.
            for cut in row.shard_cuts.iter().rev().filter(|cut| {
                members
                    .iter()
                    .any(|m| m.shard_id == cut.shard_id && m.service != MemberService::Rdb)
            }) {
                self.healthy_shard(cut.shard_id)?
                    .branch_store()
                    .settle_stack_cut()
                    .map_err(internal)?;
            }
        }
        let current = self
            .registry
            .get(ctx, &row.stack.name)?
            .ok_or(StackBranchError::StaleCut)?;
        if current.stack.stack_id != row.stack.stack_id
            || current.row_etag != row.row_etag
            || current.lease_epoch != row.lease_epoch
            || current.stack.members != *members
        {
            return Err(StackBranchError::StaleCut);
        }
        for m in members {
            self.check_member(&row.stack.account, m)?;
            if !row.shard_cuts.iter().any(|cut| cut.shard_id == m.shard_id) {
                return Err(internal("missing member cut"));
            }
        }
        let mut revisions = Vec::new();
        for cut in &row.shard_cuts {
            let shard = self.healthy_shard(cut.shard_id)?;
            let rt = shard.runtime();
            rt.read_fence().map_err(internal)?;
            // SQL main and overlay commits both advance the persisted
            // sequence. Physical checkpoints do not change that cut.
            let (mut pool, store_id) = (false, shard.store_id());
            for m in members.iter().filter(|m| m.shard_id == cut.shard_id) {
                if m.service == MemberService::Rdb {
                    let seq = self
                        .branch_router
                        .database_port(&Default::default())
                        .and_then(|db| db.stack_sequence(&m.resource, store_id))
                        .map_err(internal)?;
                    revisions.push((store_id, seq, None));
                } else {
                    pool = true;
                }
            }
            if pool {
                revisions.push((
                    store_id,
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
    pub(super) fn preflight(
        &self,
        ctx: &StackAuthContext,
        row: &StackRow,
        req: &MergeReq,
    ) -> StackBranchResult<MergePreview> {
        let before = self.sample(ctx, row, true)?;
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
        if self.sample(ctx, row, false)? != before {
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
}
