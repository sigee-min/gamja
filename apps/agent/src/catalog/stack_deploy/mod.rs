//! Lease-fenced stack registry. Resolve the local table participant on every request.
mod db;
mod journal;
mod publication;
pub use publication::{Owners, Publications};
mod spec;
#[cfg(test)]
mod tests;

use super::super::runtime::microstore_routing::MicroStoreTableRouter;
use contracts::{
    request_id::Ulid,
    stack_rpc::{Call, LeaseIntent, Operation, Reply, Response, Status, Summary},
    table::{
        EnsurePlatformTableSpec, EnsurePlatformTablesRequest, PlatformTableEnsurePort, TableId,
        TableName, TablePort,
        platform_specs::{
            STACK_REGISTRY_TABLE, auth_policies_spec, auth_resource_policies_spec,
            shield_quarantine_spec, stack_registry_spec, tx_decisions_spec,
        },
    },
};
use db::{Db, pack, payload, sk, unpack};
use model::time::Clock;
use serde::{Deserialize, Serialize};
use stack::{
    engine::{Lease, StackTarget, StateError},
    registry::{Registry, Row},
};
use std::{
    collections::BTreeMap,
    sync::{Arc, OnceLock},
};
use transport::ext_rpc::stack::Handler;

type Result<T> = std::result::Result<T, StateError>;
pub(super) fn storage(e: impl std::fmt::Display) -> StateError {
    StateError::Storage(e.to_string())
}
fn token() -> Result<String> {
    Ok(Ulid::try_new().map_err(storage)?.to_string())
}

fn bootstrap_specs() -> [EnsurePlatformTableSpec; 5] {
    // Keep stack_registry last so a crash mid-bootstrap leaves stack_registry
    // absent and retries idempotently; once stack_registry exists, subsequent
    // starts validate read-only and never recreate a missing guard table.
    // Provision tx_decisions here as well so the first stack table publication
    // does not lazily allocate a platform partition id between plan_table and
    // controller Prepare (which would advance next_partition_id and abort 2PC).
    [
        auth_policies_spec(),
        auth_resource_policies_spec(),
        shield_quarantine_spec(),
        tx_decisions_spec(),
        stack_registry_spec(),
    ]
}

fn validate_existing_table(
    router: &MicroStoreTableRouter,
    spec: &EnsurePlatformTableSpec,
) -> Result<TableId> {
    let name = TableName::parse(&spec.name).map_err(storage)?;
    let schema = router.get_table_schema_by_name(&name).map_err(storage)?;
    if !spec.matches_existing(&schema) {
        return Err(storage(format!(
            "platform table '{}' schema mismatch",
            spec.name
        )));
    }
    Ok(schema.id)
}

pub struct Service {
    router: Arc<MicroStoreTableRouter>,
    id: OnceLock<TableId>,
}
impl Service {
    pub fn new(router: Arc<MicroStoreTableRouter>) -> Self {
        Self {
            router,
            id: OnceLock::new(),
        }
    }

    /// Read-only resolution for an already-established store. Never creates
    /// missing tables; fails closed if the registry exists but any required
    /// stack authorization guard table is missing or has a mismatched schema.
    fn existing_table_id(&self) -> Result<Option<TableId>> {
        let name = TableName::parse(STACK_REGISTRY_TABLE).map_err(storage)?;
        let registry = match self.router.get_table_schema_by_name(&name) {
            Ok(schema) => schema,
            Err(model::Error::NotFound) => return Ok(None),
            Err(err) => return Err(storage(err)),
        };
        if !stack_registry_spec().matches_existing(&registry) {
            return Err(storage("registry schema mismatch"));
        }
        for spec in [
            auth_policies_spec(),
            auth_resource_policies_spec(),
            shield_quarantine_spec(),
        ] {
            validate_existing_table(&self.router, &spec)?;
        }
        Ok(Some(*self.id.get_or_init(|| registry.id)))
    }

    fn table_id(&self) -> Result<TableId> {
        if let Some(id) = self.id.get() {
            return Ok(*id);
        }
        if let Some(id) = self.existing_table_id()? {
            return Ok(id);
        }
        let specs = bootstrap_specs();
        let reply = self
            .router
            .ensure_platform_tables(&EnsurePlatformTablesRequest {
                tables: specs.to_vec(),
            })
            .map_err(storage)?;
        if reply.tables.len() != specs.len() {
            return Err(storage("incomplete platform table ensure reply"));
        }
        let mut registry_id = None;
        for spec in &specs {
            let ensured = reply
                .tables
                .iter()
                .find(|t| t.name == spec.name && t.service == spec.service)
                .ok_or_else(|| {
                    storage(format!(
                        "platform table '{}' missing from ensure reply",
                        spec.name
                    ))
                })?;
            let schema = self
                .router
                .get_table_schema(ensured.table_id)
                .map_err(storage)?;
            if !spec.matches_existing(&schema) {
                return Err(storage(format!(
                    "platform table '{}' schema mismatch after ensure",
                    spec.name
                )));
            }
            if spec.name == STACK_REGISTRY_TABLE {
                registry_id = Some(ensured.table_id);
            }
        }
        let id = registry_id.ok_or_else(|| storage("registry missing from ensure reply"))?;
        Ok(*self.id.get_or_init(|| id))
    }

    fn handle_unprovisioned(&self, req: Call<Registry>) -> Reply<Registry> {
        use Operation::*;
        segment(&req.target.account)?;
        if matches!(req.op, ListDeployments { .. }) {
            return Ok(Response::Page {
                items: vec![],
                next: None,
            });
        }
        req.target.validate_target().map_err(storage)?;
        match req.op {
            GetDeployment { cursor, etag, .. } => {
                if etag.as_ref().is_some_and(|v| !v.is_empty()) || cursor.is_some() {
                    return Err(storage("deployment changed during read"));
                }
                Ok(Response::Deployment {
                    summary: Summary::default(),
                    etag: String::new(),
                    rows: vec![],
                    next: None,
                    spec_toml_gz: vec![],
                })
            }
            DeleteDeployment => Ok(Response::Unit),
            RenewLease { lease, .. }
            | ReleaseLease { lease }
            | CheckLease { lease }
            | Journal { lease, .. }
            | FinalizeUnchanged { lease, .. }
            | Commit { lease, .. } => Err(StateError::LeaseLost {
                holder: lease.holder,
            }),
            AcquireLease { .. } | ListDeployments { .. } => {
                Err(storage("invalid unprovisioned dispatch"))
            }
        }
    }
}
#[cfg(feature = "stack-test-support")]
pub struct TestRegistry(pub Arc<dyn TablePort>, pub TableId);
#[cfg(feature = "stack-test-support")]
impl Handler for TestRegistry {
    type Api = Registry;
    fn handle(&self, req: Call<Registry>) -> Reply<Registry> {
        Db {
            table: self.0.as_ref(),
            id: self.1,
            t: &req.target,
        }
        .execute(req.op, &model::time::SystemClock)
    }
}

impl Handler for Service {
    type Api = Registry;
    fn handle(&self, req: Call<Registry>) -> Reply<Registry> {
        let id = if let Some(id) = self.id.get().copied() {
            id
        } else if matches!(req.op, Operation::AcquireLease { .. }) {
            self.table_id()?
        } else {
            match self.existing_table_id()? {
                Some(id) => id,
                None => return self.handle_unprovisioned(req),
            }
        };
        let table = self.router.engine_for_table(id).map_err(storage)?;
        Db {
            table: table.as_ref(),
            id,
            t: &req.target,
        }
        .execute(req.op, self.router.decision_clock.as_ref())
    }
}

#[derive(Default, Serialize, Deserialize)]
struct Header {
    deployment: String,
    etag: String,
    // Renewal rotates the writer CAS but leaves this snapshot intact.
    revision: String,
    destroy: bool,
    blockers: usize,
    last_journal: Option<stack::engine::Digest>,
    released: Option<Lease>,
    summary: Summary,
    lease: Option<Lease>,
    // Only an applying lease nominates a manager. A live lease without a
    // candidate can inspect evidence but cannot commit or publish.
    candidate: Option<String>,
    spec: Option<spec::Manifest>,
}
enum Receipt {
    Journal(stack::engine::Digest),
    Release,
    None,
}

impl Header {
    // Release consumes the lease. All other receipts require a live fence,
    // even when the ordered batch matches a previous writer's digest.
    fn check_receipt(&self, lease: &Lease, now: u64, receipt: &Receipt) -> Result<bool> {
        if matches!(receipt, Receipt::Release)
            && self.lease.is_none()
            && self
                .released
                .as_ref()
                .is_some_and(|r| r.token == lease.token && r.holder == lease.holder)
        {
            return Ok(true);
        }
        self.check(lease, now)?;
        Ok(
            matches!(receipt, Receipt::Journal(digest) if self.candidate.is_some() && self.last_journal.as_ref() == Some(digest)),
        )
    }

    fn require_apply(&self) -> Result<()> {
        self.candidate
            .as_ref()
            .map(|_| ())
            .ok_or_else(|| storage("observation-only lease"))
    }
    fn activate(&mut self) {
        self.summary.state = if self.destroy {
            Status::Destroying
        } else {
            Status::Applying
        };
    }

    fn settle(&mut self) -> Result<()> {
        if self.blockers != 0 {
            return Err(StateError::PendingNotEmpty(self.blockers));
        }
        self.summary.state = Status::Idle;
        self.summary.manager.clone_from(&self.candidate);
        Ok(())
    }

    fn check(&self, lease: &Lease, now: u64) -> Result<&Lease> {
        self.lease
            .as_ref()
            .filter(|l| l.token == lease.token && l.holder == lease.holder && l.expires_at_ms > now)
            .ok_or_else(|| StateError::LeaseLost {
                holder: lease.holder.clone(),
            })
    }
    fn busy(&self, now: u64) -> Result<()> {
        if let Some(l) = &self.lease
            && l.expires_at_ms > now
        {
            return Err(StateError::StackBusy {
                holder: l.holder.clone(),
                expires_at_ms: l.expires_at_ms,
            });
        }
        Ok(())
    }
}
fn expires(now: u64, ttl: u64) -> Result<u64> {
    now.checked_add(ttl)
        .filter(|v| *v > now)
        .ok_or_else(|| storage("invalid lease TTL"))
}
fn segment(s: &str) -> Result<()> {
    contracts::validation::validate_segment_id(s).map_err(storage)
}
fn manager_valid(m: &str) -> bool {
    m == "cli"
        || m.strip_prefix("operator:")
            .is_some_and(|s| s.split('/').count() == 3 && s.split('/').all(|p| segment(p).is_ok()))
}

impl Db<'_> {
    fn execute(
        &self,
        op: Operation<stack::engine::JournalEntry>,
        clock: &dyn Clock,
    ) -> Reply<Registry> {
        use Operation::*;
        segment(&self.t.account)?;
        if let ListDeployments { prefix, page } = op {
            let (items, next) = self.page(&format!("dep/{prefix}"), page.as_deref(), 32)?;
            let items = items
                .iter()
                .map(|i| {
                    Ok((
                        sk(i)?[4..].to_string(),
                        unpack::<Header>(payload(i)?)?.summary,
                    ))
                })
                .collect::<Result<_>>()?;
            return Ok(Response::Page { items, next });
        }
        self.t.validate_target().map_err(storage)?;
        let initial = self.header()?;
        let previous = initial.as_ref().map(|h| h.etag.clone());
        let mut h = initial.unwrap_or_default();
        let now = clock.now_ms();
        let renewal = matches!(op, RenewLease { .. });
        let receipt = match &op {
            ReleaseLease { .. } => Receipt::Release,
            Journal { entries, .. } => {
                // Hash the ordered batch directly without buffering pending values.
                Receipt::Journal(stack::engine::canonical_json_digest(entries).map_err(storage)?)
            }
            _ => Receipt::None,
        };
        let mut actions = vec![];
        let mut response = Response::Unit;
        let mut remove = false;
        let mut claims = vec![];
        let fence = match &op {
            Journal { lease, .. }
            | FinalizeUnchanged { lease, .. }
            | Commit { lease, .. }
            | RenewLease { lease, .. }
            | CheckLease { lease }
            | ReleaseLease { lease } => Some(lease.clone()),
            _ => None,
        };
        if let Some(l) = &fence
            && h.check_receipt(l, now, &receipt)?
        {
            return Ok(Response::Unit);
        }
        if matches!(
            op,
            Journal { .. } | FinalizeUnchanged { .. } | Commit { .. }
        ) {
            h.require_apply()?;
        }
        let deadline = h.lease.as_ref().map(|l| l.expires_at_ms);
        match op {
            GetDeployment {
                cursor,
                etag,
                state_only,
            } => return self.read(h, cursor, etag, state_only),
            ListDeployments { .. } => return Err(storage("invalid list dispatch")),
            AcquireLease {
                intent,
                holder,
                manager,
                takeover,
                ttl_ms,
                destroy,
            } => {
                if holder.trim().is_empty() || holder.len() > 256 || !manager_valid(&manager) {
                    return Err(storage("invalid lease holder or manager"));
                }
                h.busy(now)?;
                if let Some(old) = &h.summary.manager
                    && old != &manager
                    && !takeover
                {
                    return Err(StateError::ManagedElsewhere {
                        manager: old.clone(),
                    });
                }
                let l = Lease {
                    holder,
                    token: contracts::stack_rpc::publication::new_secret().map_err(storage)?,
                    expires_at_ms: expires(now, ttl_ms)?,
                };
                h.lease = Some(l.clone());
                h.candidate = (intent == LeaseIntent::Apply).then_some(manager);
                h.released = None;
                h.destroy = destroy;
                if intent == LeaseIntent::Apply {
                    h.last_journal = None;
                    h.activate();
                }
                response = Response::Lease(l)
            }
            RenewLease { mut lease, ttl_ms } => {
                lease.expires_at_ms = expires(now, ttl_ms)?;
                h.lease = Some(lease.clone());
                response = Response::Lease(lease)
            }
            ReleaseLease { .. } => {
                h.released = h.lease.take();
                if h.candidate.take().is_some() && h.summary.state != Status::Idle {
                    h.summary.state = Status::Failed
                }
            }
            CheckLease { .. } => return Ok(Response::Unit),
            Journal { lease, entries } => {
                // Planning reads rows separately from the initial header. An
                // overlapping publish can already have changed those rows.
                actions = match self.journal(entries, &mut claims, &mut h) {
                    Ok(actions) => actions,
                    Err(error) => {
                        if let Some(current) = self.header()?
                            && current.check_receipt(&lease, clock.now_ms(), &receipt)?
                        {
                            return Ok(Response::Unit);
                        }
                        return Err(error);
                    }
                };
                if let Receipt::Journal(intent) = &receipt {
                    h.last_journal = Some(intent.clone());
                }
            }
            FinalizeUnchanged {
                generation,
                spec_digest,
                ..
            } => {
                if generation == 0 || generation != h.summary.generation {
                    return Err(StateError::GenerationConflict {
                        expected: h.summary.generation,
                        actual: generation,
                    });
                }
                if spec_digest != h.summary.spec_digest {
                    return Err(storage("unchanged deployment digest mismatch"));
                }
                h.settle()?;
            }
            Commit {
                generation,
                spec_digest,
                spec_toml_gz,
                ..
            } => {
                let expected = h
                    .summary
                    .generation
                    .checked_add(1)
                    .ok_or_else(|| storage("generation exhausted"))?;
                if generation != expected {
                    return Err(StateError::GenerationConflict {
                        expected,
                        actual: generation,
                    });
                }
                h.settle()?;
                actions = self.replace_spec(&mut h, generation, &spec_toml_gz)?;
                h.summary.generation = generation;
                h.summary.applied_digest.clone_from(&spec_digest);
                h.summary.spec_digest = spec_digest;
            }
            DeleteDeployment => {
                h.busy(now)?;
                if previous.is_none() {
                    return Ok(Response::Unit);
                }
                for kind in ["inv", "pend", "ret"] {
                    if !self.page(&self.prefix(kind), None, 1)?.0.is_empty() {
                        return Err(StateError::NotEmpty);
                    }
                }
                if self
                    .get(&stack::registry::Key::StackBranch.sk(self.t))?
                    .is_some()
                {
                    return Err(StateError::NotEmpty);
                }
                actions = self.drop_spec(&h);
                remove = true;
            }
        }
        if h.deployment.is_empty() {
            h.deployment = token()?;
        }
        h.etag = token()?;
        if !renewal {
            h.revision.clone_from(&h.etag);
        }
        if let Some(l) = &fence
            && deadline.is_none_or(|d| d <= clock.now_ms())
        {
            return Err(StateError::LeaseLost {
                holder: l.holder.clone(),
            });
        }
        let mut req = self.prepare(previous.clone(), (!remove).then_some(&h), actions)?;
        // A renewal is still subject to the OLD lease. Release must also
        // serialize at the writer with takeover and outstanding publications.
        let result = if fence.is_some() {
            req.client_request_token = Some(h.etag.clone());
            self.table.transact_write_before(
                &req,
                deadline.ok_or_else(|| storage("missing lease bound"))?,
            )
        } else {
            self.table.transact_write(&req).map(drop)
        };
        if let Err(e) = result.map_err(storage) {
            let current = self.header()?;
            // The unique CAS value and every row were written atomically.
            // Check our receipt before testing the pre-write ownership claims.
            if !remove && current.as_ref().is_some_and(|v| v.etag == h.etag) {
                return Ok(response);
            }
            if let Some(current) = current
                && Some(&current.etag) != previous.as_ref()
            {
                if let Some(l) = fence {
                    if current.check_receipt(&l, clock.now_ms(), &receipt)? {
                        return Ok(Response::Unit);
                    }
                } else {
                    current.busy(clock.now_ms())?
                }
            }
            self.verify_claims(&claims)?;
            return Err(e);
        }
        Ok(response)
    }

    fn read(
        &self,
        h: Header,
        cursor: Option<String>,
        etag: Option<String>,
        state_only: bool,
    ) -> Reply<Registry> {
        if etag.as_ref().is_some_and(|v| v != &h.revision) || cursor.is_some() && etag.is_none() {
            return Err(storage("deployment changed during read"));
        }
        let spec_toml_gz = if !state_only && cursor.is_none() {
            self.read_spec(&h)?
        } else {
            vec![]
        };
        let kinds = ["inv", "pend", "ret"];
        let idx = match &cursor {
            None => 0,
            Some(c) => kinds
                .iter()
                .position(|k| c.starts_with(&self.prefix(k)))
                .ok_or_else(|| storage("invalid cursor"))?,
        };
        let prefix = self.prefix(kinds[idx]);
        let (items, next) = self.page(&prefix, cursor.as_deref().filter(|s| *s != prefix), 24)?;
        let next = next.or_else(|| kinds.get(idx + 1).map(|k| self.prefix(k)));
        let mut rows = items
            .iter()
            .map(|i| unpack::<Row>(payload(i)?))
            .collect::<Result<Vec<_>>>()?;
        if cursor.is_none()
            && let Some(bytes) = self.get(&stack::registry::Key::StackBranch.sk(self.t))?
        {
            rows.push(unpack::<Row>(&bytes)?);
        }
        if self.header()?.map(|v| v.revision).unwrap_or_default() != h.revision {
            return Err(storage("deployment changed during read"));
        }
        Ok(Response::Deployment {
            summary: h.summary,
            etag: h.revision,
            rows,
            next,
            spec_toml_gz,
        })
    }
}

#[cfg(test)]
mod scale {
    async fn check_graphs(graphs: impl IntoIterator<Item = usize>) {
        // Each graph has its own fake cluster and must also own its registry.
        // Retaining unrelated inventories fills the single table participant's
        // data region. Keep the same server for every transition within a case.
        for iter in graphs {
            let dir = tempfile::tempdir().unwrap();
            let (_workers, _, tables) = crate::test_support::open_k4_tables(dir.path()).unwrap();
            let (server, pool, _) = super::tests::serve(tables);
            let store = stack_client::StackRegistryClient::new(pool, super::tests::gzip(64));
            let result =
                stack_client::conformance::property::run_range(|| store.clone(), iter..iter + 1)
                    .await;
            drop(store);
            server.shutdown().unwrap();
            result.unwrap_or_else(|e| panic!("graph {iter}: {e:?}"));
        }
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn convergence() {
        // The two of the first five graphs that also run the update, prune and orphan step.
        check_graphs([0, 4]).await
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "heavy: 100 independent transport graphs"]
    async fn convergence_100_graphs() {
        check_graphs(0..100).await
    }
}
