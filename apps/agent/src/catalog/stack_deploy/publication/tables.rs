//! Agent-side owner for controller-backed tables. Only the lease-checked
//! Publications service calls the private participant. No credentials cross
//! the controller boundary.
use super::{Publications, storage};
use contracts::table::ddl_publication::Plan;
use contracts::table::{
    TransactWriteAction,
    decision::{DecisionId, Outcome},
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
    /// The authorized owner retains this immutable plan for receipt replay.
    pub fn plan_table(&self, request: CatalogRequest) -> Result<(Plan, Placement)> {
        if !matches!(
            request,
            CatalogRequest::Create { .. } | CatalogRequest::Existing { .. }
        ) {
            return Err(Error::Unauthorized);
        }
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

    pub fn publish_table(
        &self,
        scope: &Scope<'_>,
        lease: &Lease,
        intent: Intent,
        plan: Plan,
        placement: Placement,
    ) -> std::result::Result<PhysicalId, StateError> {
        let d = descriptor(intent, scope.region, &plan, &placement).map_err(storage)?;
        let client = self.0.router.publication_client().map_err(storage)?;
        self.publish(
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
