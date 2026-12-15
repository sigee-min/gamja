//! Agent-side decision authority shared by local resolvers and the internal Table RPC.
//! Only base-table GetItem, conditional PutItem and a bounded pending-index Query are reachable.
use contracts::table::{codec::DecisionEvidence, decision::*, platform_specs, *};
use model::{Error, Result};

pub(crate) fn unknown(_: Error) -> Error {
    Error::OutcomeUnknown("transaction decision authority unavailable".into())
}

pub struct DecisionStore<'a> {
    pub clock: &'a dyn model::time::Clock,
    pub table: &'a dyn TablePort,
    pub directory: &'a dyn PartitionDirectoryPort,
    pub ensure: &'a dyn PlatformTableEnsurePort,
}

impl DecisionPort for DecisionStore<'_> {
    fn decision(&self, request: &DecisionRequest) -> Result<DecisionReply> {
        if !request.is_valid()
            || matches!(request, DecisionRequest::Branch { request, .. }
            if matches!(request.as_ref(), BranchDecision::Probe { .. }))
        {
            return Ok(DecisionReply::Rejected);
        }
        let local = self.directory.decision_authority().map_err(unknown)?;
        if let DecisionRequest::Branch { authority, .. } = request
            && *authority != local
        {
            return Err(Error::outcome_unknown("wrong branch decision authority"));
        }
        if let Some(bound) = request.id().and_then(|id| id.authority)
            && !local.is_some_and(|a| a.group == bound.group && a.term >= bound.term)
        {
            return Err(Error::outcome_unknown(
                "wrong decision primary or stale term",
            ));
        }
        if let DecisionRequest::Reserve(r) = request {
            if local.is_none() && r.groups.windows(2).any(|w| w[0] != w[1]) {
                return Err(Error::outcome_unknown(
                    "cross-group reservation requires a primary",
                ));
            }
            if r.id.authority.is_none() {
                let mut bound = r.clone();
                bound.id.authority = local;
                return self
                    .execute(&DecisionRequest::Reserve(bound))
                    .map_err(unknown);
            }
        }
        self.execute(request).map_err(unknown)
    }
}

impl DecisionStore<'_> {
    fn execute(&self, request: &DecisionRequest) -> Result<DecisionReply> {
        let spec = platform_specs::tx_decisions_spec();
        let name = TableName::parse(&spec.name)?;
        // Only initial reservations and projection discovery provision a missing table. Existing authorities upgrade
        // in place through the engine's checkpointed platform migration.
        let existing = self.directory.get_table_schema_by_name(&name);
        let provision = matches!(existing, Err(Error::NotFound)) && request.provisions_table();
        let resume = existing
            .as_ref()
            .is_err_and(|e| TableConflict::of(e) == Some(TableConflict::ItemLocked));
        let upgrade = existing.as_ref().is_ok_and(|s| s.lsis.is_empty());
        let schema = if provision || upgrade || resume {
            let reply = self
                .ensure
                .ensure_platform_tables(&EnsurePlatformTablesRequest {
                    tables: vec![spec.clone()],
                })?;
            let [table] = reply.tables.as_slice() else {
                return Err(Error::corruption("invalid decision ensure reply"));
            };
            if (!provision && table.created) || existing.is_ok_and(|s| s.id != table.table_id) {
                return Err(Error::corruption("decision table replaced"));
            }
            self.directory.get_table_schema(table.table_id)?
        } else {
            existing?
        };
        if !spec.matches_existing(&schema) || schema.stream_specification.is_some() {
            return Err(Error::corruption("unexpected decision schema"));
        }
        let rows = Rows {
            table: self.table,
            id: schema.id,
        };
        match request {
            DecisionRequest::Branch { request, .. } => rows.branch(request),
            DecisionRequest::Unresolved { cursor, limit } => rows.page(*cursor, *limit),
            DecisionRequest::Lookup(id) => {
                Ok(rows.get(*id)?.map_or(DecisionReply::Absent, |row| {
                    DecisionReply::Record(row.into_parts().0)
                }))
            }
            DecisionRequest::Reserve(r) => {
                let record = DecisionRecord::reserved(r.clone(), self.clock.now_ms());
                if r.attempt == 1
                    && r.id.authority == self.directory.decision_authority()?
                    && rows.put(&record, record.encode()?, None)?
                {
                    return Ok(DecisionReply::Record(record));
                }
                // A replay after promotion must discover the original term before
                // issuing a bound Reserve. Never replace it with the new term.
                let (existing, raw) = rows
                    .required(DecisionId {
                        authority: None,
                        ..r.id
                    })?
                    .into_parts();
                // Only the authority clock permits rollover. CAS the complete settled
                // generation so concurrent coordinators converge on the same successor.
                let now = self.clock.now_ms();
                if existing.can_advance(r, now) {
                    if rows.put(&record, record.encode()?, Some(raw))? {
                        return Ok(DecisionReply::Record(record));
                    }
                    return Ok(rows
                        .required(r.id)?
                        .into_parts()
                        .0
                        .reserve_reply(r, self.clock.now_ms()));
                }
                Ok(existing.reserve_reply(r, now))
            }
            DecisionRequest::Decide {
                reservation,
                revision,
                outcome,
                ..
            } => {
                let (mut record, expected) = rows.required(reservation.id)?.into_parts();
                if &record.reservation != reservation {
                    return Ok(DecisionReply::Rejected);
                }
                if record.decision.is_some() {
                    return Ok(terminal(record, *outcome));
                }
                if record.revision != *revision {
                    return Ok(DecisionReply::Rejected);
                }
                record.decision = Some(*outcome);
                record.revision += 1;
                if *outcome == Outcome::Commit
                    && let Some(deadline) = reservation.commit_guard()
                {
                    // Only this transition may mint a commit. A definite
                    // rejection still needs a durable abort against the exact
                    // undecided generation. Never infer abort from an error.
                    if rows.write(
                        record.decision_item(record.encode()?),
                        Some(expected.clone()),
                        Some(deadline),
                    )? {
                        return Ok(DecisionReply::Record(record));
                    }
                    record.decision = Some(Outcome::Abort);
                }
                if rows.put(&record, record.encode()?, Some(expected))? {
                    return Ok(DecisionReply::Record(record));
                }
                let winner = rows.required(reservation.id)?.into_parts().0;
                if winner.reservation != *reservation || winner.decision.is_none() {
                    return Err(Error::corruption("missing decision CAS winner"));
                }
                Ok(terminal(winner, *outcome))
            }
            DecisionRequest::Ack {
                reservation,
                outcome,
                participant,
            } => {
                // Each lost CAS must correspond to another participant settling.
                for _ in 0..=reservation.participants.len() {
                    let mut evidence = rows.required(reservation.id)?;
                    let record = evidence.record();
                    if &record.reservation != reservation || record.decision != Some(*outcome) {
                        return Ok(DecisionReply::Rejected);
                    }
                    let expected = evidence.acknowledge(*participant, self.clock.now_ms())?;
                    let (record, bytes) = evidence.into_parts();
                    if let Some(old) = expected
                        && !rows.put(&record, bytes, Some(old))?
                    {
                        continue;
                    }
                    return Ok(DecisionReply::Record(record));
                }
                Err(Error::corruption("decision acknowledgment contention"))
            }
        }
    }
}

fn terminal(record: DecisionRecord, outcome: Outcome) -> DecisionReply {
    if record.decision == Some(outcome) {
        DecisionReply::Record(record)
    } else {
        DecisionReply::Rejected
    }
}

struct Rows<'a> {
    table: &'a dyn TablePort,
    id: TableId,
}

fn key(id: DecisionId) -> TableKey {
    TableKey {
        pk: KeyScalar::Binary(vec![id.bucket()]),
        sk: Some(KeyScalar::Binary(id.key())),
    }
}

impl Rows<'_> {
    fn branch(&self, request: &BranchDecision) -> Result<DecisionReply> {
        let bucket = vec![request.bucket()];
        let key = request.key();
        let row = self
            .table
            .get_item(&GetItemReq {
                table_id: self.id,
                key: TableKey {
                    pk: KeyScalar::Binary(bucket.clone()),
                    sk: Some(KeyScalar::Binary(key.clone())),
                },
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: Default::default(),
            })?
            .item;
        let raw = if let Some(mut item) = row {
            let Some(AttributeValue::B(raw)) = item.remove("evidence") else {
                return Err(Error::corruption("missing reservation evidence"));
            };
            if item.len() != 2
                || item.get("bucket") != Some(&AttributeValue::B(bucket.clone()))
                || item.get("logical_id") != Some(&AttributeValue::B(key.clone()))
            {
                return Err(Error::corruption("invalid reservation key"));
            }
            Some(raw)
        } else {
            None
        };
        let (current, expected, next) = match request {
            BranchDecision::ProjectionRead(_) | BranchDecision::ProjectionCas { .. } => {
                let pin = raw
                    .as_deref()
                    .map(ProjectionClaim::decode)
                    .transpose()?
                    .map(Box::new);
                if pin
                    .as_ref()
                    .is_some_and(|p| p.id.as_str() != request.logical_id())
                {
                    return Err(Error::corruption("wrong projection claim"));
                }
                let BranchDecision::ProjectionCas { expected, next } = request else {
                    return Ok(DecisionReply::Projection(pin));
                };
                (
                    DecisionReply::Projection(pin),
                    DecisionReply::Projection(expected.clone()),
                    DecisionReply::Projection(Some(next.clone())),
                )
            }
            _ => {
                let row = raw.as_deref().map(BranchReservation::decode).transpose()?;
                if row
                    .as_ref()
                    .is_some_and(|r| r.branch != request.logical_id())
                {
                    return Err(Error::corruption("wrong branch reservation"));
                }
                let BranchDecision::CompareExchange { expected, next } = request else {
                    return Ok(DecisionReply::Branch(row));
                };
                (
                    DecisionReply::Branch(row),
                    DecisionReply::Branch(expected.as_deref().cloned()),
                    DecisionReply::Branch(Some(next.clone())),
                )
            }
        };
        if current == next {
            return Ok(current);
        }
        if current != expected {
            return Ok(DecisionReply::Rejected);
        }
        let bytes = match &next {
            DecisionReply::Branch(Some(r)) => r.encode()?,
            DecisionReply::Projection(Some(p)) => p.encode()?,
            _ => return Err(Error::corruption("missing reservation mutation")),
        };
        let item = Item::from([
            ("bucket".into(), AttributeValue::B(bucket)),
            ("logical_id".into(), AttributeValue::B(key)),
            ("evidence".into(), AttributeValue::B(bytes)),
        ]);
        if self.write(item, raw, None)? {
            Ok(next)
        } else {
            Ok(DecisionReply::Rejected)
        }
    }

    fn required(&self, id: DecisionId) -> Result<DecisionEvidence> {
        self.get(id)?.ok_or(Error::NotFound)
    }
    fn get(&self, id: DecisionId) -> Result<Option<DecisionEvidence>> {
        let result = self
            .table
            .get_item(&GetItemReq {
                table_id: self.id,
                key: key(id),
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: Default::default(),
            })?
            .item
            .map(DecisionEvidence::from_item)
            .transpose()?;
        if result.as_ref().is_some_and(|r| {
            r.record().reservation.id.logical_key() != id.logical_key()
                || (id.authority.is_some() && r.record().reservation.id != id)
        }) {
            return Err(Error::corruption("wrong decision row"));
        }
        Ok(result)
    }
    // Compare the entire prior value, including identity, revision and undecided state.
    fn put(
        &self,
        record: &DecisionRecord,
        encoded: Vec<u8>,
        expected: Option<Vec<u8>>,
    ) -> Result<bool> {
        self.write(record.decision_item(encoded), expected, None)
    }

    fn write(
        &self,
        item: Item,
        expected: Option<Vec<u8>>,
        deadline: Option<model::KvCommitDeadline>,
    ) -> Result<bool> {
        let condition = match expected {
            None => ConditionExpr {
                expression: "attribute_not_exists(logical_id)".into(),
                expr_attr_names: Default::default(),
                expr_attr_values: Default::default(),
            },
            Some(bytes) => ConditionExpr {
                expression: "evidence = :old".into(),
                expr_attr_names: Default::default(),
                expr_attr_values: [(":old".into(), AttributeValue::B(bytes))].into(),
            },
        };
        let req = PutItemReq {
            table_id: self.id,
            item,
            condition: Some(condition),
            return_values: ReturnValues::None,
        };
        let result = match deadline {
            Some(d) => self.table.put_decision_before(&req, d),
            None => self.table.put_item(&req).map(drop),
        };
        match result {
            Ok(_) => Ok(true),
            Err(e) if TableConflictReason::of(&e) == Some(TableConflictReason::ConditionFailed) => {
                Ok(false)
            }
            Err(e) => Err(e),
        }
    }
    // The sparse sort key equals the logical ID. An exclusive range survives
    // settlement of the previous page's last row and needs no physical cursor.
    fn page(&self, cursor: DecisionCursor, limit: usize) -> Result<DecisionReply> {
        let mut key_condition = KeyCondition {
            expression: "bucket = :bucket".into(),
            expr_attr_names: Default::default(),
            expr_attr_values: [(":bucket".into(), AttributeValue::B(vec![cursor.bucket]))].into(),
        };
        if let Some(after) = cursor.after {
            key_condition.expression.push_str(" AND #pending > :after");
            key_condition
                .expr_attr_names
                .insert("#pending".into(), platform_specs::TX_PENDING_ID.into());
            key_condition
                .expr_attr_values
                .insert(":after".into(), AttributeValue::B(after.key()));
        }
        let page = self.table.query(&QueryReq {
            table_id: self.id,
            index_name: Some(platform_specs::TX_PENDING_INDEX.into()),
            key_condition,
            filter: None,
            projection_expr: None,
            expr_attr_names: Default::default(),
            consistent_read: true,
            scan_index_forward: true,
            limit,
            exclusive_start_key: None,
        })?;
        if page.scanned_count != page.items.len() || page.scanned_count > limit {
            return Err(Error::corruption("invalid pending decision page size"));
        }
        let mut records = Vec::with_capacity(page.items.len());
        let mut last = cursor.after;
        for item in page.items {
            if item.get(platform_specs::TX_PENDING_ID) != item.get("logical_id") {
                return Err(Error::corruption("misaddressed pending decision"));
            }
            let record = DecisionEvidence::from_item(item)?.into_parts().0;
            let id = record.reservation.id;
            if record.settled()
                || id.bucket() != cursor.bucket
                || last.is_some_and(|prev| prev.logical_key() >= id.logical_key())
            {
                return Err(Error::corruption("invalid decision page order"));
            }
            last = Some(id);
            records.push(record);
        }
        let next = match page.last_evaluated_key {
            Some(k)
                if last != cursor.after
                    && k.pk == KeyScalar::Binary(vec![cursor.bucket])
                    && matches!(k.sk, Some(KeyScalar::Binary(ref pos)) if !pos.is_empty()) =>
            {
                Some(DecisionCursor {
                    after: last,
                    ..cursor
                })
            }
            Some(_) => return Err(Error::corruption("invalid decision continuation")),
            None => cursor.bucket.checked_add(1).map(|bucket| DecisionCursor {
                bucket,
                after: None,
            }),
        };
        Ok(DecisionReply::Page { records, next })
    }
}
