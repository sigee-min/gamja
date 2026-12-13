//! Discover through service-authorized platform RPCs. Only a committed
//! directory can select a data endpoint. A schema miss is local to one agent.
use super::*;

impl PooledTableClient {
    pub(super) fn platform_lookup<T>(
        &self,
        preferred: Option<ReplicaGroupId>,
        lookup: impl Fn(&TableClient) -> Result<T>,
    ) -> Result<T> {
        self.refresh_topology()?;
        // A cached group only orders probes. Even on a hit the agent must
        // fetch a fresh directory, and no lock spans the RPC.
        let first = preferred.and_then(|id| self.pool.try_group_endpoint(id));
        if let Some(ep) = &first {
            match lookup(&self.pool.platform_table_client_at(ep.address)?) {
                Err(Error::NotFound) => {}
                result => return result,
            }
        }
        for ep in self.pool.platform_metadata_candidates()? {
            if first
                .as_ref()
                .is_some_and(|tried| tried.address == ep.address)
            {
                continue;
            }
            match lookup(&self.pool.platform_table_client_at(ep.address)?) {
                Err(Error::NotFound) => continue,
                result => return result,
            }
        }
        Err(Error::NotFound)
    }

    pub(super) fn platform_schema(
        &self,
        id: Option<TableId>,
        lookup: impl Fn(&TableClient) -> Result<TableSchema>,
    ) -> Result<TableSchema> {
        // A name lookup supplies only an ID. Read the schema from a group
        // named in the authorized directory, even on a cold cache.
        let id = match id {
            Some(id) => id,
            None => self.platform_lookup(None, &lookup)?.id,
        };
        let directory = self.directory_for(id)?;
        let owner = self.single_partition_client(&directory)?;
        let schema = lookup(&owner)?;
        if schema.id != id {
            return Err(Error::corruption("platform schema identity mismatch"));
        }
        Ok(schema)
    }

    /// Only an explicit ownership rejection permits trying another leader.
    /// Each agent authorizes the request and verifies committed placement
    /// and local quorum before installation, including after a lost reply.
    pub fn ensure_platform_tables(
        &self,
        req: &EnsurePlatformTablesRequest,
    ) -> Result<EnsurePlatformTablesReply> {
        req.validate()?;
        self.refresh_topology()?;
        let candidates = self.pool.platform_metadata_candidates()?;
        let ensure = |request: &EnsurePlatformTablesRequest| {
            for ep in &candidates {
                match self
                    .pool
                    .platform_table_client_at(ep.address)?
                    .ensure_platform_tables(request)
                {
                    Err(err) if is_partition_moved_error(&err) => continue,
                    result => return result,
                }
            }
            Err(Error::resource_exhausted("platform owner unavailable"))
        };
        if candidates.len() == 1 || req.tables.len() == 1 {
            return ensure(req);
        }
        // Preserve authorization of the entire batch before splitting a
        // request whose tables may have different committed owners.
        match self
            .pool
            .platform_table_client_at(candidates[0].address)?
            .ensure_platform_tables(req)
        {
            Err(err) if is_partition_moved_error(&err) => {}
            result => return result,
        }
        let mut tables = Vec::with_capacity(req.tables.len());
        for spec in &req.tables {
            let reply = ensure(&EnsurePlatformTablesRequest {
                tables: vec![spec.clone()],
            })?;
            tables.extend(reply.tables);
        }
        Ok(EnsurePlatformTablesReply { tables })
    }
}
