//! Platform ownership fencing and cross-group 2PC resolution.
//! A platform caller submits one authorized request to the first key's
//! primary. Only agents resolve and contact the other participants.
use super::{
    MicroStoreTableRouter,
    table_batch::{MicroStoreTx2pcResolver, resolve_tx_actions},
};
use contracts::table::{decision::*, *};
use model::{Error, Result};
use std::{
    collections::{BTreeMap, btree_map::Entry},
    sync::Arc,
};
use transport::table_2pc::{ResolvedTxAction, Table2pcCoordinator, Tx2pcError, Tx2pcResolver};

pub(crate) struct PlatformTx<'a>(pub(crate) &'a MicroStoreTableRouter);

fn unavailable() -> Error {
    Error::resource_exhausted("platform placement unavailable")
}

impl MicroStoreTableRouter {
    pub(super) fn platform_range(
        &self,
        id: TableId,
        partition: Option<PartitionId>,
    ) -> Result<Option<PartitionRange>> {
        if !self.config.enrolled {
            return Ok(None);
        }
        let schema = self.get_table_schema(id)?;
        schema
            .is_platform_managed()
            .then(|| self.confirm_owner(&schema, partition, true))
            .transpose()
    }

    pub(super) fn confirm_owner(
        &self,
        schema: &TableSchema,
        partition: Option<PartitionId>,
        installed: bool,
    ) -> Result<PartitionRange> {
        let view = self.config.platform_directory(schema)?;
        let (_, replica) = self
            .config
            .platform_authority
            .as_ref()
            .ok_or_else(unavailable)?;
        let dir = view.directory;
        let moved = || partition_out_of_split_range(schema.id, dir.epoch);
        let mut local = dir
            .partitions
            .iter()
            .filter(|p| p.group_id == self.config.group_id);
        let part = local.next().ok_or_else(moved)?;
        if local.next().is_some() || partition.is_some_and(|pid| pid != part.id) {
            return Err(moved());
        }
        let group = view
            .groups
            .iter()
            .find(|g| g.group_id == part.group_id)
            .ok_or_else(unavailable)?;
        self.require_platform_leader(schema.id, group, *replica)?;
        if installed {
            let eng = self.engine_for_table(schema.id)?;
            let fence = eng.engine().split_state(schema.id)?;
            // The local seal counter advances on acquisition AND retirement.
            // It is not a directory revision. Only compare settled bounds.
            if fence.owner_token != 0
                || matches!(
                    fence.role,
                    SplitSealRole::TargetAbort | SplitSealRole::SourceAcquire
                )
                || part.start_key != fence.start_pk
                || part.end_key != fence.end_pk
            {
                return Err(moved());
            }
        } else if dir.epoch != 1 || dir.partitions.len() != 1 {
            return Err(unavailable());
        }
        Ok(part.clone())
    }

    // Authorization needs the actual schema even for tables installed only
    // on another owner. A by-name lookup terminates locally on that peer.
    pub(super) fn remote_platform_schema(&self, id: TableId) -> Result<TableSchema> {
        let (controller, _) = self
            .config
            .platform_authority
            .as_ref()
            .ok_or(Error::NotFound)?;
        let view = controller.platform_directory(id)?;
        let owner = view.directory.partitions.first().ok_or(Error::NotFound)?;
        if owner.group_id == self.config.group_id {
            return Err(Error::NotFound);
        }
        let schema = self
            .decision_routes
            .remote(owner.group_id)?
            .with_platform()
            .get_table_schema_by_name(&TableName::parse(view.binding.name())?)?;
        if PlatformTableIdRecord::from_schema(&schema)? != view.binding {
            return Err(Error::Unauthorized);
        }
        Ok(schema)
    }

    pub(super) fn coordinate_platform_before(
        &self,
        req: &TransactWriteReq,
        before_ms: u64,
    ) -> Result<()> {
        Table2pcCoordinator::execute_before(
            &PlatformTx(self),
            req,
            MAX_PLATFORM_ITEM_BYTES,
            before_ms,
        )
    }

    pub(super) fn guarded_delivery(
        &self,
        peer: transport::TableClient,
        participant: &Participant,
        group: contracts::replication::ReplicaGroupId,
    ) -> Result<transport::TableClient> {
        let (controller, _) = self
            .config
            .platform_authority
            .as_ref()
            .ok_or(Error::NotFound)?;
        let table = participant.table;
        match controller.platform_directory(table) {
            Ok(view)
                if view
                    .directory
                    .partitions
                    .iter()
                    .any(|part| part.id == participant.partition && part.group_id == group) =>
            {
                Ok(peer.with_platform())
            }
            Ok(view) => Err(partition_out_of_split_range(table, view.directory.epoch)),
            // Guarded user transactions share this log. Only the user
            // endpoint can affirm a user schema, never a platform schema.
            Err(err) => {
                let schema = peer.get_table_schema(table)?;
                if schema.id != table || schema.is_platform_managed() {
                    return Err(err);
                }
                Ok(peer)
            }
        }
    }

    fn platform_participant(
        &self,
        schema: &TableSchema,
        part: &PartitionRange,
        key: &TableKey,
    ) -> Result<Arc<dyn TablePort>> {
        if part.group_id == self.config.group_id {
            if self.confirm_owner(schema, Some(part.id), true)? != *part {
                return Err(partition_out_of_split_range(schema.id, part.epoch));
            }
            // Repeat the serving fence at prepare and delivery, too.
            return Ok(Arc::new(self.clone()));
        }
        let peer = self.decision_routes.remote(part.group_id)?.with_platform();
        if peer.route_key(schema.id, &key.encode_partition_key()?)? != *part {
            return Err(partition_out_of_split_range(schema.id, part.epoch));
        }
        // RouteKey returns a global cover even on a stale replica. One
        // projected point read per remote range also checks the serving
        // primary, term, writable lanes and installed bounds before reserve.
        let port =
            TablePort::with_schema_fences(&peer, &self.schema_fences).ok_or(Error::Unauthorized)?;
        port.get_item(&GetItemReq {
            table_id: schema.id,
            key: key.clone(),
            consistent_read: true,
            projection_expr: Some("#pk".into()),
            expr_attr_names: [("#pk".into(), schema.key_schema.partition_key.name.clone())].into(),
        })?;
        Ok(port)
    }
}

impl DecisionPort for PlatformTx<'_> {
    fn decision(&self, request: &DecisionRequest) -> Result<DecisionReply> {
        #[cfg(test)]
        if let DecisionRequest::Decide {
            reservation,
            outcome: Outcome::Commit,
            ..
        } = request
            && let Some(pause) = self.0.decision_routes.after_prepare.get()
        {
            let lose_reply = pause(reservation);
            let reply = MicroStoreTx2pcResolver(self.0).decision(request)?;
            if lose_reply {
                return Err(Error::outcome_unknown("test: lost decision reply"));
            }
            return Ok(reply);
        }
        MicroStoreTx2pcResolver(self.0).decision(request)
    }
}

impl Tx2pcResolver for PlatformTx<'_> {
    fn resolve_actions(
        &self,
        req: &TransactWriteReq,
    ) -> std::result::Result<Vec<ResolvedTxAction>, Tx2pcError> {
        if !self.0.config.enrolled {
            return MicroStoreTx2pcResolver(self.0).resolve_actions(req);
        }
        let mut tables = BTreeMap::new();
        let mut ports = BTreeMap::new();
        resolve_tx_actions(req, |index, table_id, extract_key| {
            let (schema, directory) = match tables.entry(table_id) {
                Entry::Occupied(e) => e.into_mut(),
                Entry::Vacant(e) => {
                    let schema = PartitionDirectoryPort::get_table_schema(self.0, table_id)
                        .map_err(Tx2pcError::Request)?;
                    if !schema.is_platform_managed() {
                        return Err(Tx2pcError::Request(Error::Unauthorized));
                    }
                    let view = self
                        .0
                        .config
                        .platform_directory(&schema)
                        .map_err(Tx2pcError::Request)?;
                    e.insert((schema, view.directory))
                }
            };
            let key = extract_key(schema)?;
            let pk = key.encode_partition_key().map_err(Tx2pcError::Request)?;
            let part = directory.locate(&pk).map_err(Tx2pcError::Request)?;
            if index == 0 && part.group_id != self.0.config.group_id {
                return Err(Tx2pcError::Request(partition_out_of_split_range(
                    table_id,
                    directory.epoch,
                )));
            }
            let port = match ports.entry((table_id, part.id)) {
                Entry::Occupied(e) => e.into_mut(),
                Entry::Vacant(e) => e.insert(
                    self.0
                        .platform_participant(schema, part, &key)
                        .map_err(Tx2pcError::Request)?,
                ),
            };
            Ok((
                part.id,
                Some(part.group_id),
                (table_id.get(), part.id.get()),
                port.clone(),
            ))
        })
    }
}
