//! Agent-side owner for controller-backed tables. Only the lease-checked
//! Publications service calls the private participant. No credentials cross
//! the controller boundary.
use super::{Publications, storage};
use contracts::table::ddl_publication::Plan;
use contracts::table::{
    EnsurePlatformTablesRequest, PlatformTableEnsurePort, TableName, TransactWriteAction,
    decision::{DecisionId, Outcome},
    platform_specs::tx_decisions_spec,
};
use model::{Error, Result};
use stack::{
    engine::{Lease, PhysicalId, StateError},
    publication::{
        Descriptor, Intent, PendingPage, Preparation, PublicationParticipant, Scope,
        table::{CatalogReply, CatalogRequest, ClusterImage, Placement, descriptor},
    },
};
use transport::ControllerClient;

struct Catalog<'a> {
    client: &'a ControllerClient,
    plan: Plan,
    placement: Placement,
}

fn unexpected() -> Error {
    Error::outcome_unknown("unexpected publication response")
}

impl Publications {
    /// Ensure the decision table exists before planning a stack table mutation.
    /// A registry created before first decision provisioning skips bootstrap_specs,
    /// so only a confirmed `NotFound` may trigger provisioning via the canonical
    /// `tx_decisions_spec`; incompatible schemas and lookup errors fail closed.
    fn ensure_decision_table(&self) -> Result<()> {
        let spec = tx_decisions_spec();
        let name = TableName::parse(&spec.name)?;
        let schema = match self.0.router.get_table_schema_by_name(&name) {
            Ok(schema) => schema,
            Err(Error::NotFound) => {
                let reply = self
                    .0
                    .router
                    .ensure_platform_tables(&EnsurePlatformTablesRequest {
                        tables: vec![spec.clone()],
                    })?;
                let [table] = reply.tables.as_slice() else {
                    return Err(Error::corruption("invalid decision ensure reply"));
                };
                if table.name != spec.name || table.service != spec.service {
                    return Err(Error::corruption("invalid decision ensure reply"));
                }
                self.0.router.get_table_schema(table.table_id)?
            }
            Err(err) => return Err(err),
        };
        if !spec.matches_existing(&schema) {
            return Err(Error::corruption("unexpected decision schema"));
        }
        Ok(())
    }

    /// The authorized owner retains this immutable plan for receipt replay.
    pub fn plan_table(&self, request: CatalogRequest) -> Result<(Plan, Placement)> {
        if !matches!(
            request,
            CatalogRequest::Create { .. } | CatalogRequest::Existing { .. }
        ) {
            return Err(Error::Unauthorized);
        }
        self.ensure_decision_table()?;
        match self
            .0
            .router
            .publication_client()?
            .table_publication(&request)?
        {
            CatalogReply::Planned(pair) => Ok(*pair),
            _ => Err(unexpected()),
        }
    }

    pub fn publish_embedded_table(
        &self,
        scope: &Scope<'_>,
        lease: &Lease,
        intent: Intent,
        plan: &Plan,
    ) -> std::result::Result<PhysicalId, StateError> {
        let d = descriptor(intent, scope.region, plan, &()).map_err(storage)?;
        let store = self
            .0
            .router
            .embedded_publication(plan.schema.id)
            .map_err(storage)?;
        self.publish(
            scope,
            lease,
            &d,
            &stack::publication::table::DirectTables {
                store: &store,
                plan,
            },
        )
    }

    pub(crate) fn publish_table(
        &self,
        scope: &Scope<'_>,
        lease: &Lease,
        intent: Intent,
        plan: Plan,
        placement: Placement,
    ) -> super::Attempt<PhysicalId> {
        let d = descriptor(intent, scope.region, &plan, &placement).map_err(storage)?;
        let client = self.0.router.publication_client().map_err(storage)?;
        self.attempt(
            scope,
            lease,
            &d,
            &Catalog {
                client,
                plan,
                placement,
            },
        )
    }
}

impl PublicationParticipant for Catalog<'_> {
    fn actions(&self, d: &Descriptor) -> Result<Vec<TransactWriteAction>> {
        if descriptor(d.intent.clone(), &d.region, &self.plan, &self.placement)? != *d {
            return Err(Error::conflict("table plan changed"));
        }
        Ok(vec![])
    }
    fn prepare(&self, p: &Preparation) -> Result<()> {
        let image = ClusterImage {
            reference: p.clone(),
            plan: self.plan.clone(),
            placement: self.placement.clone(),
        };
        match self
            .client
            .table_publication(&CatalogRequest::Prepare(Box::new(image)))?
        {
            CatalogReply::Ack => Ok(()),
            _ => Err(unexpected()),
        }
    }
    fn finalize(&self, p: &Preparation, o: Outcome) -> Result<()> {
        match self
            .client
            .table_publication(&CatalogRequest::Resolve(Box::new(p.clone())))?
        {
            CatalogReply::Closed(Some(winner)) if winner == o => Ok(()),
            _ => Err(unexpected()),
        }
    }
    fn pending(&self, after: Option<&[u8]>, limit: usize) -> Result<PendingPage> {
        match self
            .client
            .table_publication(&CatalogRequest::Pending(after.map(Vec::from), limit))?
        {
            CatalogReply::Pending(page) => Ok(page),
            _ => Err(unexpected()),
        }
    }
    fn released(&self, _: &Descriptor, id: DecisionId) -> Result<bool> {
        match self
            .client
            .table_publication(&CatalogRequest::Released(id))?
        {
            CatalogReply::Released(value) => Ok(value),
            _ => Err(unexpected()),
        }
    }
}
