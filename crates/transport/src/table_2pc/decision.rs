//! Agent-side decision authority shared by local resolvers and the internal Table RPC.
//! Only base-table GetItem, conditional PutItem and a bounded Query are reachable.
use contracts::table::{decision::*, platform_specs, *};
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
        if !request.is_valid() {
            return Ok(DecisionReply::Rejected);
        }
        let local = self.directory.decision_authority().map_err(unknown)?;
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
        // Never create a replacement on recovery. Only initial reservation provisions.
        let schema = match self.directory.get_table_schema_by_name(&name) {
            Err(Error::NotFound) if matches!(request, DecisionRequest::Reserve(_)) => {
                let reply = self
                    .ensure
                    .ensure_platform_tables(&EnsurePlatformTablesRequest {
                        tables: vec![spec.clone()],
                    })?;
                let [created] = reply.tables.as_slice() else {
                    return Err(Error::corruption("invalid decision ensure reply"));
                };
                self.directory.get_table_schema(created.table_id)?
            }
            result => result?,
        };
        if !spec.matches_existing(&schema) || schema.stream_specification.is_some() {
            return Err(Error::corruption("unexpected decision schema"));
        }
        let rows = Rows {
            table: self.table,
            id: schema.id,
        };
        match request {
            DecisionRequest::Unresolved { cursor, limit } => rows.page(*cursor, *limit),
            DecisionRequest::Lookup(id) => Ok(rows
                .get(*id)?
                .map_or(DecisionReply::Absent, DecisionReply::Record)),
            DecisionRequest::Reserve(r) => {
                let record = DecisionRecord::reserved(r.clone(), self.clock.now_ms());
                if r.attempt == 1
                    && r.id.authority == self.directory.decision_authority()?
                    && rows.put(&record, None)?
                {
                    return Ok(DecisionReply::Record(record));
                }
                // A replay after promotion must discover the original term before
                // issuing a bound Reserve. Never replace it with the new term.
                let existing = rows.required(DecisionId {
                    authority: None,
                    ..r.id
                })?;
                // Only the authority clock permits rollover. CAS the complete settled
                // generation so concurrent coordinators converge on the same successor.
                let now = self.clock.now_ms();
                if existing.can_advance(r, now) {
                    if rows.put(&record, Some(existing.encode()?))? {
                        return Ok(DecisionReply::Record(record));
                    }
                    return Ok(rows.required(r.id)?.reserve_reply(r, self.clock.now_ms()));
                }
                Ok(existing.reserve_reply(r, now))
            }
            DecisionRequest::Decide {
                reservation,
                revision,
                outcome,
                ..
            } => {
                let mut record = rows.required(reservation.id)?;
                if &record.reservation != reservation {
                    return Ok(DecisionReply::Rejected);
                }
                if record.decision.is_some() {
                    return Ok(terminal(record, *outcome));
                }
                if record.revision != *revision {
                    return Ok(DecisionReply::Rejected);
                }
                let expected = record.encode()?;
                record.decision = Some(*outcome);
                record.revision += 1;
                if rows.put(&record, Some(expected))? {
                    return Ok(DecisionReply::Record(record));
                }
                let winner = rows.required(reservation.id)?;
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
                    let mut record = rows.required(reservation.id)?;
                    if &record.reservation != reservation || record.decision != Some(*outcome) {
                        return Ok(DecisionReply::Rejected);
                    }
                    let expected = record.encode()?;
                    if !record.record_ack(*participant, self.clock.now_ms())? {
                        return Ok(DecisionReply::Record(record));
                    }
                    if rows.put(&record, Some(expected))? {
                        return Ok(DecisionReply::Record(record));
                    }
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

fn decode(item: Item) -> Result<DecisionRecord> {
    let Some(AttributeValue::B(raw)) = item.get("evidence") else {
        return Err(Error::corruption("missing decision evidence"));
    };
    let record = DecisionRecord::decode(raw)?;
    let id = record.reservation.id;
    if item.get("logical_id") != Some(&AttributeValue::B(id.key()))
        || item.get("bucket") != Some(&AttributeValue::B(vec![id.bucket()]))
    {
        return Err(Error::corruption("misaddressed decision"));
    }
    Ok(record)
}

impl Rows<'_> {
    fn required(&self, id: DecisionId) -> Result<DecisionRecord> {
        self.get(id)?.ok_or(Error::NotFound)
    }
    fn get(&self, id: DecisionId) -> Result<Option<DecisionRecord>> {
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
            .map(decode)
            .transpose()?;
        if result.as_ref().is_some_and(|r| {
            r.reservation.id.key() != id.key() || (id.authority.is_some() && r.reservation.id != id)
        }) {
            return Err(Error::corruption("wrong decision row"));
        }
        Ok(result)
    }
    // Compare the entire prior value, including identity, revision and undecided state.
    fn put(&self, record: &DecisionRecord, expected: Option<Vec<u8>>) -> Result<bool> {
        let id = record.reservation.id;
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
        let result = self.table.put_item(&PutItemReq {
            table_id: self.id,
            item: [
                ("bucket".into(), AttributeValue::B(vec![id.bucket()])),
                ("logical_id".into(), AttributeValue::B(id.key())),
                ("evidence".into(), AttributeValue::B(record.encode()?)),
            ]
            .into(),
            condition: Some(condition),
            return_values: ReturnValues::None,
        });
        match result {
            Ok(_) => Ok(true),
            Err(e) if TableConflictReason::of(&e) == Some(TableConflictReason::ConditionFailed) => {
                Ok(false)
            }
            Err(e) => Err(e),
        }
    }
    // A page evaluates at most limit rows of one bucket, including settled rows.
    // An empty page can still carry a continuation.
    fn page(&self, cursor: DecisionCursor, limit: usize) -> Result<DecisionReply> {
        let page = self.table.query(&QueryReq {
            table_id: self.id,
            index_name: None,
            key_condition: KeyCondition {
                expression: "bucket = :bucket".into(),
                expr_attr_names: Default::default(),
                expr_attr_values: [(":bucket".into(), AttributeValue::B(vec![cursor.bucket]))]
                    .into(),
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: Default::default(),
            consistent_read: true,
            scan_index_forward: true,
            limit,
            exclusive_start_key: cursor.after.map(key),
        })?;
        let mut records = Vec::new();
        let mut last = cursor.after;
        for item in page.items {
            let record = decode(item)?;
            let id = record.reservation.id;
            if id.bucket() != cursor.bucket || last.is_some_and(|prev| prev.key() >= id.key()) {
                return Err(Error::corruption("invalid decision page order"));
            }
            last = Some(id);
            if !record.settled() {
                records.push(record)
            }
        }
        let next = match page.last_evaluated_key {
            Some(k) if last != cursor.after && last.map(key).as_ref() == Some(&k) => {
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
