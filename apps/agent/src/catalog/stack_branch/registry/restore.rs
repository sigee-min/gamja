//! Restore-point persistence, point keys and guards, fork publication, and atomic pin release.
use super::*;
use contracts::{branch_stack::RestorePoint, table::platform_specs::BRANCH_RESTORE_POINTS_TABLE};

fn encode_point(point: &RestorePoint) -> StackBranchResult<String> {
    serde_json::to_string(point).map_err(|e| StackBranchError::Internal(e.to_string()))
}

fn decode_point(item: &Item) -> StackBranchResult<RestorePoint> {
    serde_json::from_str(&req_str(item, "point")?)
        .map_err(|e| StackBranchError::Internal(e.to_string()))
}

fn point_key(ctx: &StackAuthContext, scope: &str, name: &str) -> TableKey {
    TableKey {
        pk: KeyScalar::String(point_partition(ctx, scope)),
        sk: Some(KeyScalar::String(name.to_owned())),
    }
}

fn owned_in_region(item: &Item, ctx: &StackAuthContext) -> StackBranchResult<bool> {
    Ok(
        stored_owner(item).is_some_and(|owner| owner.owns(&ctx.owner))
            && req_str(item, attrs::REGION)? == ctx.region,
    )
}

fn point_partition(ctx: &StackAuthContext, scope: &str) -> String {
    // Named scopes retain their original keys. A slash cannot occur in a stack name.
    if scope == "main" {
        format!("{}/main/{}", ctx.account, ctx.region)
    } else {
        branch_stack_pk(&ctx.account, scope)
    }
}

impl StackRegistry {
    pub(in crate::catalog::stack_branch) fn save_point(
        &self,
        ctx: &StackAuthContext,
        scope: &str,
        point: &RestorePoint,
    ) -> StackBranchResult<()> {
        let table = self.ensure_table(BRANCH_RESTORE_POINTS_TABLE)?;
        let item = Item::from([
            (
                attrs::PK.into(),
                AttributeValue::S(point_partition(ctx, scope)),
            ),
            ("name".into(), AttributeValue::S(point.name.clone())),
            (
                QUALIFIED_OWNER.into(),
                AttributeValue::S(ctx.owner.encode()),
            ),
            (attrs::REGION.into(), AttributeValue::S(ctx.region.clone())),
            (
                "expires_at".into(),
                AttributeValue::N(point.expires_at.to_string()),
            ),
            ("point".into(), AttributeValue::S(encode_point(point)?)),
        ]);
        self.write_stack_items(
            vec![plan::insert(table, item)],
            StackBranchError::StackExists(point.name.clone()),
        )
    }

    pub(in crate::catalog::stack_branch) fn load_point(
        &self,
        ctx: &StackAuthContext,
        scope: &str,
        name: &str,
        now: u64,
    ) -> StackBranchResult<RestorePoint> {
        let missing = || StackBranchError::StackNotFound(name.to_owned());
        let table_id = self.ensure_table(BRANCH_RESTORE_POINTS_TABLE)?;
        let item = self
            .get_consistent(table_id, point_key(ctx, scope, name))?
            .ok_or_else(missing)?;
        let point = decode_point(&item)?;
        if point.expires_at <= now || point.name != name || !owned_in_region(&item, ctx)? {
            return Err(missing());
        }
        Ok(point)
    }

    pub(in crate::catalog::stack_branch) fn points(
        &self,
        ctx: &StackAuthContext,
        scope: &str,
        page: PageReq,
        now: u64,
    ) -> StackBranchResult<Page<RestorePoint>> {
        let pk = point_partition(ctx, scope);
        let start = self.decode_cursor(
            page.cursor.as_deref(),
            ctx,
            None,
            &pk,
            "invalid restore point cursor",
        )?;
        let result = self
            .table
            .query(&QueryReq {
                table_id: self.ensure_table(BRANCH_RESTORE_POINTS_TABLE)?,
                index_name: None,
                key_condition: KeyCondition {
                    expression: "pk = :pk".into(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([(":pk".into(), AttributeValue::S(pk))]),
                },
                filter: None,
                selection: Default::default(),
                expr_attr_names: BTreeMap::new(),
                consistent_read: true,
                scan_index_forward: true,
                limit: page.effective_limit().min(MAX_QUERY_LIMIT),
                exclusive_start_key: start,
            })
            .map_err(map_table_err)?;
        let mut items = Vec::new();
        for item in result.items {
            if !owned_in_region(&item, ctx)? {
                continue;
            }
            let point = decode_point(&item)?;
            if point.expires_at > now && point.name == req_str(&item, "name")? {
                items.push(point);
            }
        }
        let next_cursor = result
            .last_evaluated_key
            .map(|key| self.mint_cursor(ctx, None, key))
            .transpose()?;
        Ok(Page { items, next_cursor })
    }

    /// The point disappears in the transaction that makes its exact backing
    /// incarnation recoverably Deleting. A rollback claim competes on the same CAS.
    pub(in crate::catalog::stack_branch) fn retire_point(
        &self,
        ctx: &StackAuthContext,
        scope: &str,
        point: &RestorePoint,
        mut row: StackRow,
        now: u64,
    ) -> StackBranchResult<StackRow> {
        if row.stack.stack_id != point.stack_id
            || row.stack.name != point.stack
            || point.expires_at <= now / 1000
        {
            return Err(StackBranchError::StackNotFound(point.name.clone()));
        }
        if row.reader.is_some()
            || !matches!(row.stack.state, StackState::Ready | StackState::Failed)
        {
            return Err(StackBranchError::StackBusy {
                state: row.stack.state,
            });
        }
        let condition = write_condition(&row.stack, row.row_etag, row.lease_epoch);
        row.row_etag = next(row.row_etag)?;
        row.lease_epoch = next(row.lease_epoch)?;
        row.stack.state = StackState::Deleting;
        row.stack.updated_at_ms = now;
        let (table_id, key, point_guard) = self.point_guard(ctx, scope, point)?;
        self.write_stack_items(
            vec![
                TransactWriteAction::Delete {
                    table_id,
                    key,
                    condition: Some(point_guard),
                },
                TransactWriteAction::Put {
                    table_id: self.table_id()?,
                    item: encode_checkpoint(&row, row.row_etag),
                    condition: Some(condition),
                },
            ],
            StackBranchError::StackBusy {
                state: StackState::Deleting,
            },
        )?;
        Ok(row)
    }

    fn point_guard(
        &self,
        ctx: &StackAuthContext,
        scope: &str,
        point: &RestorePoint,
    ) -> StackBranchResult<(TableId, TableKey, ConditionExpr)> {
        let raw = encode_point(point)?;
        Ok((
            self.ensure_table(BRANCH_RESTORE_POINTS_TABLE)?,
            point_key(ctx, scope, &point.name),
            ConditionExpr {
                expression: "#point = :point AND #region = :region AND #owner = :owner".into(),
                expr_attr_names: BTreeMap::from([
                    ("#point".into(), "point".into()),
                    ("#owner".into(), QUALIFIED_OWNER.into()),
                    ("#region".into(), attrs::REGION.into()),
                ]),
                expr_attr_values: BTreeMap::from([
                    (":point".into(), AttributeValue::S(raw)),
                    (":owner".into(), AttributeValue::S(ctx.owner.encode())),
                    (":region".into(), AttributeValue::S(ctx.region.clone())),
                ]),
            },
        ))
    }

    pub(in crate::catalog::stack_branch) fn fork_point(
        &self,
        ctx: &StackAuthContext,
        scope: &str,
        point: &RestorePoint,
        mut source: StackRow,
        destination: &StackRow,
    ) -> StackBranchResult<()> {
        let (table_id, key, condition) = self.point_guard(ctx, scope, point)?;
        source.reader = Some(destination.stack.stack_id.clone());
        self.claim_create(
            destination,
            None,
            vec![
                TransactWriteAction::ConditionCheck {
                    table_id,
                    key,
                    condition,
                },
                self.replace_checkpoint(&source)?,
            ],
        )
        .map(|_| ())
    }

    // The source stays pinned across restart until either all child pins
    // are durable or compensation has removed them all.
    pub(in crate::catalog::stack_branch) fn finish_create(
        &self,
        row: &StackRow,
    ) -> StackBranchResult<()> {
        let Some((name, id)) = &row.source else {
            return self.cas_update(row, row.row_etag).map(|_| ());
        };
        let ctx = StackAuthContext::new(
            &row.stack.owner_principal,
            row.stack.qualified_owner()?.clone(),
            &row.stack.region,
        );
        let mut source = self
            .get(&ctx, name)?
            .filter(|r| r.stack.stack_id == *id && r.reader.as_ref() == Some(&row.stack.stack_id))
            .ok_or_else(|| StackBranchError::StackNotFound(name.clone()))?;
        source.reader = None;
        self.write_stack_items(
            vec![
                self.replace_checkpoint(&source)?,
                self.replace_checkpoint(row)?,
            ],
            StackBranchError::StackBusy {
                state: StackState::Creating,
            },
        )
    }
}
