use super::{
    AUDIT_LOG, AgentsSnapshot, CA_ROOT_KEY, CA_STATE_TABLE, CLIENT_DEDUP_TABLE, ControllerStore,
    ISSUED_CERTS_TABLE, PartitionDirectory, TableCatalog, commands::ClientDedupRecord,
    read_raft_meta_in_read,
};
use crate::{
    audit::{list_audit_entries, verify_stored_audit_chain},
    ca::{CaRootRecord, IssuedCertRecord, JoinTokenRecord},
};
use contracts::{
    controller::{
        AgentRecord, AuditEntry, IssuedCertListReply, IssuedCertListRequest, JoinTokenSummary,
        PlacementPolicyRecord, ReplicaGroupRecord,
    },
    replication::{ReplicaGroupId, ReplicaId},
    table::{
        PartitionDirectorySnapshot, PartitionId, PlatformTableIdRecord, TableId, TableIdCatalog,
        TableSchema,
    },
};
use model::{Error, Result};
use std::{cmp::Ordering, sync::Arc};

/// Result of checking a peer certificate against the active CA and `ISSUED_CERTS_TABLE`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerCertCheck {
    Active,
    Revoked,
    IssuerMismatch,
    IdentityMismatch,
}

fn list_catalog_tables_page(
    catalog: &TableCatalog,
    exclusive_start: Option<&str>,
    limit: usize,
    mut in_scope: impl FnMut(&TableSchema) -> bool,
) -> (Vec<TableSchema>, bool) {
    let candidates = match exclusive_start {
        // The seek skips every key that compares Less, including the cursor itself.
        Some(start) => catalog
            .tables
            .range_from_by(|name| name.as_ref().cmp(start).then(Ordering::Less)),
        None => catalog.tables.iter(),
    };
    let mut matching = candidates
        .map(|(_, table)| table.as_ref())
        .filter(|table| in_scope(table));
    let page = matching.by_ref().take(limit).cloned().collect();
    (page, matching.next().is_some())
}

impl ControllerStore {
    pub fn get_ca_root(&self) -> Result<Option<Arc<CaRootRecord>>> {
        Ok(self.snapshot.load().topology.ca_root.clone())
    }

    pub fn get_issued_cert(&self, serial: u64) -> Result<Option<IssuedCertRecord>> {
        let tx = self.db.begin_read()?;
        ISSUED_CERTS_TABLE.get_read(&tx, &serial.to_be_bytes())
    }

    /// Verify a peer's certificate against the active CA and the persisted `ISSUED_CERTS_TABLE`.
    /// Fails closed on any storage read error or if issued certificate records exist without an
    /// initialized Root CA.
    pub fn check_peer_cert(
        &self,
        peer: &pki::PeerPrincipal,
        peer_cert: Option<&pki::LeafCertIdentity>,
    ) -> Result<PeerCertCheck> {
        let tx = self.db.begin_read()?;
        if let Some(cert) = peer_cert {
            if &cert.principal != peer {
                return Ok(PeerCertCheck::IdentityMismatch);
            }
            let Some(ca) = CA_STATE_TABLE.get_read(&tx, CA_ROOT_KEY)? else {
                let has_issued = tx
                    .open_table(ISSUED_CERTS_TABLE.def())?
                    .iter()?
                    .next()
                    .transpose()?
                    .is_some();
                if has_issued {
                    return Err(Error::Corruption(
                        "issued certificate records present without initialized controller Root CA"
                            .into(),
                    ));
                }
                return Ok(PeerCertCheck::Active);
            };
            let ca_dn = pki::cert_subject_dn_der(ca.root_cert_pem.as_bytes()).map_err(|_| {
                Error::Corruption("active controller Root CA PEM is invalid".into())
            })?;
            if cert.issuer_dn_der != ca_dn || cert.aki != Some(ca.ski) {
                return Ok(PeerCertCheck::IssuerMismatch);
            }
            if let Some(rec) = ISSUED_CERTS_TABLE.get_read(&tx, &cert.serial.to_be_bytes())? {
                if rec.revoked {
                    return Ok(PeerCertCheck::Revoked);
                }
                if rec.fingerprint != peer.fingerprint
                    || rec.role != peer.role
                    || rec.node_id != peer.node_id
                {
                    return Ok(PeerCertCheck::IdentityMismatch);
                }
            }
            return Ok(PeerCertCheck::Active);
        }
        if let Some(&serial) = self
            .snapshot
            .load()
            .topology
            .revoked_cert_fingerprints
            .get(&peer.fingerprint)
            && ISSUED_CERTS_TABLE
                .get_read(&tx, &serial.to_be_bytes())?
                .is_some_and(|rec| rec.revoked)
        {
            return Ok(PeerCertCheck::Revoked);
        }
        Ok(PeerCertCheck::Active)
    }

    /// List public metadata for persisted issued peer certificates in ascending `serial` order.
    pub fn list_issued_certs(&self, req: &IssuedCertListRequest) -> Result<IssuedCertListReply> {
        req.validate()?;
        let tx = self.db.begin_read()?;
        let ca = CA_STATE_TABLE.get_read(&tx, CA_ROOT_KEY)?.ok_or_else(|| {
            Error::ResourceExhausted("controller Root CA is not initialized".into())
        })?;
        let matches_filters = |rec: &IssuedCertRecord| {
            req.role.is_none_or(|role| rec.role == role)
                && req
                    .node_id
                    .as_deref()
                    .is_none_or(|node| rec.node_id == node)
                && req.revoked.is_none_or(|revoked| rec.revoked == revoked)
        };
        if let Some(serial) = req.serial {
            let certs = ISSUED_CERTS_TABLE
                .get_read(&tx, &serial.to_be_bytes())?
                .filter(matches_filters)
                .map(|rec| rec.summary(ca.ca_sha256_pin))
                .into_iter()
                .collect();
            return Ok(IssuedCertListReply {
                issuer_ca_sha256_pin: ca.ca_sha256_pin,
                certs,
                has_more: false,
            });
        }
        let mut certs = Vec::new();
        let mut has_more = false;
        let tbl = tx.open_table(ISSUED_CERTS_TABLE.def())?;
        for row in tbl.iter()? {
            let (k, v) = row?;
            let key_bytes: [u8; 8] = k
                .value()
                .try_into()
                .map_err(|_| Error::Corruption("invalid issued_certs serial key".into()))?;
            let serial = u64::from_be_bytes(key_bytes);
            if serial <= req.after_serial {
                continue;
            }
            let rec = ISSUED_CERTS_TABLE.codec().decode(v.value())?;
            if !matches_filters(&rec) {
                continue;
            }
            if certs.len() >= req.limit {
                has_more = true;
                break;
            }
            certs.push(rec.summary(ca.ca_sha256_pin));
        }
        Ok(IssuedCertListReply {
            issuer_ca_sha256_pin: ca.ca_sha256_pin,
            certs,
            has_more,
        })
    }

    /// Return `true` iff `peer` is an active, non-revoked, unexpired enrolled `PeerRole::Autopilot`
    /// leaf certificate recorded in quorum state.
    pub fn is_registered_autopilot_peer(&self, peer: &pki::PeerPrincipal, now_ms: u64) -> bool {
        peer.role == contracts::controller::PeerRole::Autopilot
            && self
                .snapshot
                .load()
                .topology
                .autopilot_certs
                .get(&peer.fingerprint)
                .is_some_and(|cert| {
                    !cert.revoked
                        && cert.node_id.as_ref() == peer.node_id
                        && now_ms < cert.expires_at_ms
                })
    }

    pub fn get_client_dedup(&self, request_id: &str) -> Result<Option<ClientDedupRecord>> {
        let tx = self.db.begin_read()?;
        CLIENT_DEDUP_TABLE.get_read(&tx, request_id.as_bytes())
    }

    #[cfg(test)]
    pub fn client_dedup_count(&self) -> Result<u64> {
        let tx = self.db.begin_read()?;
        let tbl = tx.open_table(CLIENT_DEDUP_TABLE.def())?;
        tbl.len()
    }

    pub fn get_join_token(&self, token_id: &[u8; 16]) -> Result<Option<Arc<JoinTokenRecord>>> {
        Ok(self
            .snapshot
            .load()
            .topology
            .join_tokens
            .get(token_id)
            .cloned())
    }

    pub fn list_join_tokens(&self) -> Result<Vec<Arc<JoinTokenSummary>>> {
        Ok(self
            .snapshot
            .load()
            .topology
            .join_token_summaries
            .values()
            .cloned()
            .collect())
    }

    #[cfg(test)]
    pub fn list_agents(&self) -> Result<Vec<AgentRecord>> {
        Ok(self
            .snapshot
            .load()
            .topology
            .agents_sorted
            .values()
            .map(|a| (**a).clone())
            .collect())
    }

    /// Zero-allocation immutable snapshot handle over all registered agents in deterministic
    /// `(node_id, replica_id)` ascending order.
    pub fn agents_snapshot(&self) -> AgentsSnapshot {
        AgentsSnapshot::new(self.snapshot.load().topology.agents_sorted.clone())
    }

    /// Capture metadata, durable agents, and replica groups from one immutable snapshot
    /// at a single durable revision so callers can overlay ephemeral liveness without tearing.
    pub fn topology_snapshot_bundle(
        &self,
    ) -> (
        super::RaftMeta,
        AgentsSnapshot,
        Vec<Arc<ReplicaGroupRecord>>,
    ) {
        let snap = self.snapshot.load();
        let meta = snap.topology.meta.clone();
        let agents = AgentsSnapshot::new(snap.topology.agents_sorted.clone());
        let groups = snap.topology.replica_groups.values().cloned().collect();
        (meta, agents, groups)
    }

    pub fn find_agent_by_node_id(&self, node_id: &str) -> Result<Option<Arc<AgentRecord>>> {
        let snap = self.snapshot.load();
        Ok(snap
            .topology
            .agents_by_node
            .get(node_id)
            .and_then(|rid| snap.topology.agents_by_replica.get(rid))
            .cloned())
    }

    pub fn find_agent_by_replica_id(
        &self,
        replica_id: ReplicaId,
    ) -> Result<Option<Arc<AgentRecord>>> {
        Ok(self
            .snapshot
            .load()
            .topology
            .agents_by_replica
            .get(&replica_id)
            .cloned())
    }

    pub fn find_replica_group(
        &self,
        group_id: ReplicaGroupId,
    ) -> Result<Option<Arc<ReplicaGroupRecord>>> {
        Ok(self
            .snapshot
            .load()
            .topology
            .replica_groups
            .get(&group_id)
            .cloned())
    }

    pub fn find_replica_group_by_replica(
        &self,
        replica_id: ReplicaId,
    ) -> Option<Arc<ReplicaGroupRecord>> {
        self.snapshot
            .load()
            .topology
            .replica_groups
            .values()
            .find(|grp| grp.leader_replica == replica_id || grp.members.contains(&replica_id))
            .cloned()
    }

    #[cfg(test)]
    pub fn list_replica_groups(&self) -> Result<Vec<ReplicaGroupRecord>> {
        Ok(self
            .snapshot
            .load()
            .topology
            .replica_groups
            .values()
            .map(|g| (**g).clone())
            .collect())
    }

    pub fn list_replica_groups_arc(&self) -> Result<Vec<Arc<ReplicaGroupRecord>>> {
        Ok(self
            .snapshot
            .load()
            .topology
            .replica_groups
            .values()
            .cloned()
            .collect())
    }

    pub fn list_audit(
        &self,
        after_seq: u64,
        limit: usize,
    ) -> Result<(Vec<AuditEntry>, u64, [u8; 32], bool)> {
        let tx = self.db.begin_read()?;
        let meta = read_raft_meta_in_read(&tx)?;
        let table = tx.open_table(AUDIT_LOG)?;
        let (entries, has_more) = list_audit_entries(&table, after_seq, limit)?;
        Ok((entries, meta.audit_head_seq, meta.audit_head_hash, has_more))
    }

    /// Verify the entire persisted BLAKE3 hash-chained `audit_log` table end-to-end.
    pub fn verify_full_audit_chain(&self) -> Result<usize> {
        let tx = self.db.begin_read()?;
        let meta = read_raft_meta_in_read(&tx)?;
        let table = tx.open_table(AUDIT_LOG)?;
        verify_stored_audit_chain(&table, meta.audit_head_seq, meta.audit_head_hash)
    }

    pub fn token_and_cert_counts(&self, now_ms: u64) -> Result<(usize, usize)> {
        let snap = self.snapshot.load();
        let active_tokens = snap
            .topology
            .join_tokens
            .values()
            .filter(|rec| rec.is_active(now_ms))
            .count();
        Ok((active_tokens, snap.topology.issued_certs_count))
    }

    /// Wait-free `Arc` handle to the full `TableCatalog`.
    pub fn table_catalog(&self) -> Arc<TableCatalog> {
        Arc::clone(&self.snapshot.load().catalog.table_catalog)
    }

    /// Wait-free `Arc` handle to the full `PartitionDirectory`.
    pub fn partition_directory(&self) -> Arc<PartitionDirectory> {
        Arc::clone(&self.snapshot.load().catalog.partition_directory)
    }

    pub fn get_table_by_name(&self, name: &str) -> Result<Option<TableSchema>> {
        let snap = self.snapshot.load();
        if snap.catalog.ddl_names.contains_key(name) {
            return Err(Error::OutcomeUnknown("unresolved table publication".into()));
        }

        Ok(snap
            .catalog
            .table_catalog
            .tables
            .get(name)
            .map(|s| (**s).clone()))
    }

    pub(crate) fn rag_description(&self, id: TableId) -> Result<transport::RagTableReply> {
        let snap = self.snapshot.load();
        let catalog = &snap.catalog.table_catalog;
        let schema = catalog
            .table_ids
            .get(&id)
            .and_then(|name| catalog.tables.get(name.as_ref()))
            .map(|s| (**s).clone())
            .or_else(|| catalog.generation_tables.get(&id).map(|g| g.schema.clone()))
            .ok_or(Error::NotFound)?;
        let directory = snap
            .catalog
            .partition_directory
            .partitions
            .get(&id)
            .ok_or(Error::NotFound)?;
        let binding = catalog
            .rag_by_id
            .get(&id)
            .and_then(|key| catalog.rag_bindings.get(key.as_ref()))
            .map(|r| (**r).clone());
        Ok(transport::RagTableReply {
            schema,
            directory: (**directory).clone(),
            binding,
        })
    }

    pub fn get_table_by_id(&self, table_id: TableId) -> Result<Option<TableSchema>> {
        let snap = self.snapshot.load();
        if snap.catalog.pending_ddl.contains_key(&table_id) {
            return Err(Error::OutcomeUnknown("unresolved table publication".into()));
        }

        if let Some(schema) = snap
            .catalog
            .table_catalog
            .table_ids
            .get(&table_id)
            .and_then(|name| snap.catalog.table_catalog.tables.get(name.as_ref()))
        {
            return Ok(Some((**schema).clone()));
        }
        Ok(snap
            .catalog
            .table_catalog
            .generation_tables
            .get(&table_id)
            .map(|g| g.schema.clone()))
    }

    pub fn list_tables(&self) -> Result<Vec<TableSchema>> {
        let snap = self.snapshot.load();
        if !snap.catalog.pending_ddl.is_empty() {
            return Err(Error::OutcomeUnknown("unresolved table publication".into()));
        }

        Ok(snap
            .catalog
            .table_catalog
            .tables
            .values()
            .map(|s| (**s).clone())
            .collect())
    }

    pub fn list_tables_page(
        &self,
        exclusive_start: Option<&str>,
        limit: usize,
        scope: transport::ListTablesScope,
        visible: impl Fn(&TableSchema) -> bool,
    ) -> Result<(Vec<TableSchema>, bool)> {
        let snap = self.snapshot.load();
        if !snap.catalog.pending_ddl.is_empty() {
            return Err(Error::OutcomeUnknown("unresolved table publication".into()));
        }

        Ok(list_catalog_tables_page(
            &snap.catalog.table_catalog,
            exclusive_start,
            limit,
            |table| {
                let in_scope = match scope {
                    transport::ListTablesScope::UserOnly => !table.is_platform_managed(),
                    transport::ListTablesScope::PlatformOnly => table.is_platform_managed(),
                    transport::ListTablesScope::All => true,
                };
                in_scope && visible(table)
            },
        ))
    }

    pub fn get_partition_directory(
        &self,
        table_id: TableId,
    ) -> Result<Option<PartitionDirectorySnapshot>> {
        let snap = self.snapshot.load();
        if snap.catalog.pending_ddl.contains_key(&table_id) {
            return Err(Error::OutcomeUnknown("unresolved table publication".into()));
        }

        Ok(snap
            .catalog
            .partition_directory
            .partitions
            .get(&table_id)
            .map(|d| (**d).clone()))
    }

    pub fn get_table_split_op(&self, table_id: TableId) -> Option<crate::store::TableSplitOp> {
        let snap = self.snapshot.load();
        snap.catalog
            .split_ops
            .get(&table_id)
            .map(|op| (**op).clone())
    }

    pub fn list_table_split_ops(&self) -> Vec<crate::store::TableSplitOp> {
        let snap = self.snapshot.load();
        snap.catalog
            .split_ops
            .values()
            .map(|op| (**op).clone())
            .collect()
    }

    pub fn get_table_schema_publication(
        &self,
        table_id: TableId,
    ) -> Option<crate::store::TableSchemaPublication> {
        let snap = self.snapshot.load();
        snap.catalog
            .schema_publications
            .get(&table_id)
            .map(|p| (**p).clone())
    }

    pub fn list_table_schema_publications(&self) -> Vec<crate::store::TableSchemaPublication> {
        let snap = self.snapshot.load();
        snap.catalog
            .schema_publications
            .values()
            .map(|p| (**p).clone())
            .collect()
    }

    pub fn allocate_split_op_id(&self) -> u64 {
        let snap = self.snapshot.load();
        let max_active = snap
            .catalog
            .split_ops
            .values()
            .map(|op| op.op_id)
            .max()
            .unwrap_or(0);
        snap.topology
            .meta
            .revision
            .max(max_active)
            .saturating_add(1)
            .max(1)
    }

    /// Next `TableId` from the single catalog allocator ([`TableIdCatalog`]): strictly above the
    /// durable watermark, every user table id, and every platform-table binding.
    pub fn allocate_table_id(&self) -> Result<TableId> {
        let (watermark, max_assigned) = self.table_id_floor();
        TableIdCatalog::next_id(watermark, max_assigned)
    }

    /// Next user-table `TableId`: like [`Self::allocate_table_id`] but inside the catalog's user
    /// range, disjoint from platform tables agents still create locally (#889).
    pub fn allocate_user_table_id(&self) -> Result<TableId> {
        let (watermark, max_assigned) = self.table_id_floor();
        TableIdCatalog::next_user_id(watermark, max_assigned)
    }

    fn table_id_floor(&self) -> (u64, u64) {
        let snap = self.snapshot.load();
        let catalog = &snap.catalog;
        let max_user = catalog
            .table_catalog
            .table_ids
            .last_key_value()
            .map_or(0, |(id, _)| id.get());
        let max_platform = catalog
            .platform_table_ids
            .by_id
            .last_key_value()
            .map_or(0, |(id, _)| id.get());
        (snap.topology.meta.next_table_id, max_user.max(max_platform))
    }

    /// Committed platform-table binding for `name`, if any.
    pub fn get_platform_table_id(&self, name: &str) -> Option<Arc<PlatformTableIdRecord>> {
        self.snapshot
            .load()
            .catalog
            .platform_table_ids
            .by_name
            .get(name)
            .cloned()
    }

    /// Name of the committed table (user table or platform binding) holding `table_id`.
    pub fn table_id_holder(&self, table_id: TableId) -> Option<Arc<str>> {
        let snap = self.snapshot.load();
        snap.catalog
            .table_catalog
            .table_ids
            .get(&table_id)
            .or_else(|| snap.catalog.platform_table_ids.by_id.get(&table_id))
            .cloned()
    }

    pub fn allocate_partition_id(&self) -> PartitionId {
        let snap = self.snapshot.load();
        let max_existing = snap
            .catalog
            .partition_directory
            .partitions
            .values()
            .flat_map(|d| d.partitions.iter().map(|p| p.id.get()))
            .max()
            .unwrap_or(0);
        PartitionId(
            snap.topology
                .meta
                .next_partition_id
                .max(max_existing.saturating_add(1))
                .max(1),
        )
    }

    pub fn allocate_replica_group_id(&self) -> Result<ReplicaGroupId> {
        let snap = self.snapshot.load();
        for _ in 0..16 {
            let mut bytes = [0u8; 16];
            getrandom::fill(&mut bytes).map_err(|_| {
                Error::OutcomeUnknown("failed to generate random replica group ID".into())
            })?;
            let id = ReplicaGroupId(bytes);
            if bytes != [0u8; 16] && !snap.topology.replica_groups.contains_key(&id) {
                return Ok(id);
            }
        }
        Err(Error::OutcomeUnknown(
            "failed to allocate unique replica group ID".into(),
        ))
    }

    pub fn get_placement_policy(
        &self,
        policy_id: &str,
    ) -> Result<Option<Arc<PlacementPolicyRecord>>> {
        Ok(self
            .snapshot
            .load()
            .topology
            .placement_policies
            .get(policy_id)
            .cloned())
    }

    pub fn default_placement_policy(&self) -> Arc<PlacementPolicyRecord> {
        self.snapshot.load().topology.default_policy()
    }

    /// Resolve the default and enumerate named overrides from one revision.
    pub fn placement_plan_policies(
        &self,
    ) -> (Arc<PlacementPolicyRecord>, Vec<Arc<PlacementPolicyRecord>>) {
        let snap = self.snapshot.load();
        let named = snap
            .topology
            .placement_policies
            .values()
            .filter(|p| p.policy_id != PlacementPolicyRecord::DEFAULT_ID)
            .cloned()
            .collect();
        (snap.topology.default_policy(), named)
    }
}

#[cfg(test)]
mod tests {
    use super::super::snapshot::{CatalogSnapshotDelta, ControllerReadSnapshot};
    use super::list_catalog_tables_page;
    use super::{
        Arc, ControllerStore, ReplicaGroupId, ReplicaId, TableCatalog, TableId, TableSchema,
    };
    use contracts::table::{
        AttributeType, KeyAttribute, KeySchema, PlatformService, ProvisionedThroughput,
        TableOwnership,
    };
    use transport::ListTablesScope::{All, PlatformOnly, UserOnly};

    fn schema(id: u64, name: String, ownership: TableOwnership) -> TableSchema {
        TableSchema {
            id: TableId(id),
            name,
            ownership,
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "pk".into(),
                    kind: AttributeType::String,
                },
                sort_key: None,
            },
            lsis: Vec::new(),
            gsis: Vec::new(),
            vector_indexes: Vec::new(),
            sparse_indexes: Vec::new(),
            payload_indexes: Vec::new(),
            multi_vector_indexes: Vec::new(),
            ttl: None,
            throughput: ProvisionedThroughput::default(),
            created_at_ms: 0,
            incarnation: 0,
            stream_specification: None,
            schema_version: 0,
        }
    }

    #[test]
    fn list_tables_page_preserves_order_and_scoped_lookahead() {
        let dir = tempfile::tempdir().unwrap();
        let store =
            ControllerStore::open(dir.path(), ReplicaGroupId([1; 16]), ReplicaId([1; 16])).unwrap();
        let platform = TableOwnership::PlatformManaged {
            service: PlatformService::System,
        };
        let mut snapshot = ControllerReadSnapshot::default();
        snapshot.catalog.apply_delta(CatalogSnapshotDelta {
            upsert_tables: vec![
                schema(4, "zulu".into(), TableOwnership::User),
                schema(3, "_gamja.system.gamma".into(), platform),
                schema(2, "Alpha".into(), TableOwnership::User),
                schema(1, "_gamja.system.alpha".into(), platform),
            ],
            ..Default::default()
        });
        store.snapshot.store(Arc::new(snapshot));

        let assert_page = |scope, cursor, limit, expected_names: &[&str], expected_has_more| {
            let (tables, has_more) = store
                .list_tables_page(cursor, limit, scope, |_| true)
                .unwrap();
            let names: Vec<_> = tables.iter().map(|table| table.name.as_str()).collect();
            assert_eq!(names, expected_names, "{scope:?} after {cursor:?}");
            assert_eq!(has_more, expected_has_more, "{scope:?} after {cursor:?}");
        };
        assert_page(All, None, 2, &["Alpha", "_gamja.system.alpha"], true);
        assert_page(
            All,
            Some("_gamja.system.alpha"),
            2,
            &["_gamja.system.gamma", "zulu"],
            false,
        );
        assert_page(
            All,
            Some("_gamja.system.beta"),
            1,
            &["_gamja.system.gamma"],
            true,
        );
        assert_page(All, Some("zulu"), 1, &[], false);
        assert_page(All, Some("zzzz"), 1, &[], false);
        assert_page(UserOnly, None, 1, &["Alpha"], true);
        assert_page(UserOnly, Some("_gamja.system.alpha"), 1, &["zulu"], false);
        assert_page(PlatformOnly, None, 1, &["_gamja.system.alpha"], true);
        assert_page(
            PlatformOnly,
            Some("_gamja.system.alpha"),
            1,
            &["_gamja.system.gamma"],
            false,
        );
    }

    #[test]
    fn list_tables_page_at_catalog_capacity_visits_only_rows_after_cursor() {
        let count = super::super::MAX_RECORDS;
        let catalog = TableCatalog {
            tables: (0..count)
                .map(|id| {
                    let name = format!("table-{id:05}");
                    (
                        Arc::from(name.as_str()),
                        Arc::new(schema(id, name, TableOwnership::User)),
                    )
                })
                .collect(),
            ..Default::default()
        };
        let mut visited = 0;
        let mut cursor = None;
        for id in 0..count {
            let (mut page, has_more) =
                list_catalog_tables_page(&catalog, cursor.as_deref(), 1, |table| {
                    assert!(
                        cursor
                            .as_deref()
                            .is_none_or(|start| table.name.as_str() > start)
                    );
                    visited += 1;
                    true
                });
            assert_eq!(page.len(), 1);
            let table = page.pop().unwrap();
            assert_eq!(table.id, TableId(id));
            assert_eq!(has_more, id + 1 < count);
            cursor = Some(table.name);
        }
        assert_eq!(visited, 2 * count - 1);

        let (page, has_more) =
            list_catalog_tables_page(&catalog, Some("table-00000"), 256, |_| true);
        assert_eq!(page.len(), 256);
        assert_eq!(page.first().unwrap().id, TableId(1));
        assert_eq!(page.last().unwrap().id, TableId(256));
        assert!(has_more);
    }

    fn agent_rec(
        n: u8,
        node_state: contracts::agent::NodeState,
    ) -> contracts::controller::AgentRecord {
        contracts::controller::AgentRecord {
            replica_id: ReplicaId([n; 16]),
            node_id: format!("agent-{n}"),
            pool_id: "01".repeat(16),
            rack: "rack-1".into(),
            rpc_addr: format!("127.0.0.1:{}", 7000 + u16::from(n)),
            metrics_addr: None,
            role: contracts::replication::ReplicaRole::Follower,
            node_state,
            last_heartbeat_ms: 1_000,
            last_status: None,
            zone: None,
            media_class: None,
            tier_role: None,
            labels: Default::default(),
            primary_affinity: None,
        }
    }

    #[test]
    fn coalesced_delta_omits_recovered_and_removed_unavailable_replicas() {
        use contracts::{agent::NodeState, controller::TopologyDelta};
        let dir = tempfile::tempdir().unwrap();
        let store =
            ControllerStore::open(dir.path(), ReplicaGroupId([1; 16]), ReplicaId([1; 16])).unwrap();
        let mut snapshot = ControllerReadSnapshot::default();
        snapshot.topology.meta.revision = 4;
        snapshot.topology.meta.cluster_epoch = 1;
        let ring = |from, to, upserted, removed, unavailable| {
            (
                Arc::new(TopologyDelta {
                    from_revision: from,
                    to_revision: to,
                    epoch: 1,
                    upserted_agents: upserted,
                    removed_agents: removed,
                    unavailable_replicas: unavailable,
                    ..TopologyDelta::default()
                }),
                None,
            )
        };
        // rev 1->2: fence agents 2, 3 and 4; rev 2->3: agent 2 recovers; rev 3->4: agent 3 removed.
        let entries = &mut snapshot.topology.delta_ring.entries;
        entries.insert(
            2,
            ring(
                1,
                2,
                vec![
                    agent_rec(2, NodeState::Fenced),
                    agent_rec(3, NodeState::Fenced),
                    agent_rec(4, NodeState::Maintenance),
                ],
                vec![],
                vec![ReplicaId([2; 16]), ReplicaId([3; 16]), ReplicaId([4; 16])],
            ),
        );
        entries.insert(
            3,
            ring(2, 3, vec![agent_rec(2, NodeState::Active)], vec![], vec![]),
        );
        entries.insert(4, ring(3, 4, vec![], vec![ReplicaId([3; 16])], vec![]));
        store.snapshot.store(Arc::new(snapshot));

        let merged = || {
            vec![
                Arc::new(agent_rec(0, NodeState::Active)),
                Arc::new(agent_rec(2, NodeState::Active)),
                Arc::new(agent_rec(4, NodeState::Maintenance)),
            ]
        };
        let (rev, _, delta, full, _) = store.watch_topology_delta(1, None, |_| merged());
        assert_eq!(rev, 4);
        assert!(full.is_none());
        let delta = delta.unwrap();
        assert_eq!(delta.removed_agents, vec![ReplicaId([3; 16])]);
        assert_eq!(delta.unavailable_replicas, vec![ReplicaId([4; 16])]);
        delta.validate().unwrap();

        let (_, _, _, full, _) = store.watch_topology_delta(0, None, |_| merged());
        assert_eq!(
            full.unwrap().unavailable_replicas,
            delta.unavailable_replicas
        );
    }
}
