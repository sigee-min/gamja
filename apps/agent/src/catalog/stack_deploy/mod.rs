//! Lease-fenced stack registry. Resolve the local table participant on every request.
mod db;
mod journal;
mod publication;
pub use publication::Publications;
mod spec;
#[cfg(test)]
mod tests;

use super::super::runtime::microstore_routing::MicroStoreTableRouter;
use contracts::{
    request_id::Ulid,
    stack_rpc::{Call, Operation, Reply, Response, Status, Summary},
    table::{
        EnsurePlatformTablesRequest, PlatformTableEnsurePort, TableId, TablePort,
        platform_specs::{STACK_REGISTRY_TABLE, stack_registry_spec},
    },
};
use db::{Db, pack, payload, sk, unpack};
use model::time::{Clock, SystemClock};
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
    fn table_id(&self) -> Result<TableId> {
        if let Some(id) = self.id.get() {
            return Ok(*id);
        }
        let id = self
            .router
            .ensure_platform_tables(&EnsurePlatformTablesRequest {
                tables: vec![stack_registry_spec()],
            })
            .map_err(storage)?
            .tables
            .into_iter()
            .find(|t| t.name == STACK_REGISTRY_TABLE)
            .ok_or_else(|| storage("registry missing from ensure reply"))?
            .table_id;
        Ok(*self.id.get_or_init(|| id))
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
        .execute(req.op, &SystemClock)
    }
}

impl Handler for Service {
    type Api = Registry;
    fn handle(&self, req: Call<Registry>) -> Reply<Registry> {
        let id = self.table_id()?;
        let table = self.router.engine_for_table(id).map_err(storage)?;
        Db {
            table: table.as_ref(),
            id,
            t: &req.target,
        }
        .execute(req.op, &SystemClock)
    }
}

#[derive(Default, Serialize, Deserialize)]
struct Header {
    #[serde(default)]
    deployment: String,
    etag: String,
    // Renewal rotates the writer CAS but leaves this snapshot intact.
    #[serde(default)]
    revision: String,
    #[serde(default)]
    destroy: bool,
    blockers: Option<usize>,
    last_journal: Option<stack::engine::Digest>,
    released: Option<Lease>,
    summary: Summary,
    lease: Option<Lease>,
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
            matches!(receipt, Receipt::Journal(digest) if self.last_journal.as_ref() == Some(digest)),
        )
    }

    fn activate(&mut self) {
        self.summary.state = if self.destroy {
            Status::Destroying
        } else {
            Status::Applying
        };
    }

    fn settle(&mut self) -> Result<()> {
        let count = self
            .blockers
            .ok_or_else(|| storage("missing blocker count"))?;
        if count != 0 {
            return Err(StateError::PendingNotEmpty(count));
        }
        self.summary.state = Status::Idle;
        self.summary.manager.clone_from(&self.candidate);
        Ok(())
    }

    fn check(&self, lease: &Lease, now: u64) -> Result<()> {
        if self.lease.as_ref().is_some_and(|l| {
            l.token == lease.token && l.holder == lease.holder && l.expires_at_ms > now
        }) {
            Ok(())
        } else {
            Err(StateError::LeaseLost {
                holder: lease.holder.clone(),
            })
        }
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

fn validate_target(target: &StackTarget) -> Result<()> {
    segment(&target.stack)?;
    if target.target != "main" {
        segment(
            target
                .target
                .strip_prefix("branch/")
                .ok_or_else(|| storage("invalid target"))?,
        )?;
    }
    Ok(())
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
        validate_target(self.t)?;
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
        if h.blockers.is_none()
            && matches!(
                op,
                AcquireLease { .. } | Journal { .. } | Commit { .. } | FinalizeUnchanged { .. }
            )
        {
            h.blockers = Some(if previous.is_none() {
                0
            } else {
                self.count_blockers()?
            });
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
                    token: token()?,
                    expires_at_ms: expires(now, ttl_ms)?,
                };
                h.lease = Some(l.clone());
                h.candidate = Some(manager);
                h.destroy = destroy;
                h.released = None;
                h.last_journal = None;
                h.activate();
                response = Response::Lease(l)
            }
            RenewLease { mut lease, ttl_ms } => {
                lease.expires_at_ms = expires(now, ttl_ms)?;
                h.lease = Some(lease.clone());
                response = Response::Lease(lease)
            }
            ReleaseLease { .. } => {
                h.released = h.lease.take();
                h.candidate = None;
                if h.summary.state != Status::Idle {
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
        #[cfg(test)]
        tests::pause(tests::Stage::Write);
        let result = if fence.is_some() {
            req.client_request_token = Some(h.etag.clone());
            self.table.transact_write_before(
                &req,
                deadline.ok_or_else(|| storage("missing lease bound"))?,
            )
        } else {
            self.table.transact_write(&req).map(drop)
        };
        #[cfg(test)]
        let result = result.and_then(|()| tests::transaction_reply());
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
        let rows = items
            .iter()
            .map(|i| unpack::<Row>(payload(i)?))
            .collect::<Result<_>>()?;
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
async fn check_graphs(start: usize) {
    // Each graph has its own fake cluster and must also own its registry.
    // Retaining unrelated inventories fills the single table participant's
    // data region. Keep the same server for every transition within a case.
    for iter in start..start + 20 {
        let f = crate::catalog::stack_branch::tests::K4Fixture::open_new(1000);
        let (server, pool, _) = tests::serve(&f);
        let store = stack_client::StackRegistryClient::new(pool, tests::gzip(64));
        let result =
            stack_client::conformance::property::run_range(|| store.clone(), iter..iter + 1).await;
        drop(store);
        server.shutdown().unwrap();
        result.unwrap_or_else(|e| panic!("graph {iter}: {e:?}"));
    }
}

#[cfg(test)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn engine_conformance_over_gjrpc() {
    check_graphs(0).await;
}

// Partition the remaining cases so each invocation fits the normal test timeout.
#[cfg(test)]
mod engine_conformance_over_gjrpc {
    macro_rules! graphs {
        ($($name:ident => $start:literal),+ $(,)?) => {
            $(
                #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
                async fn $name() {
                    super::check_graphs($start).await;
                }
            )+
        };
    }
    graphs! {
        graphs_020_039 => 20,
        graphs_040_059 => 40,
        graphs_060_079 => 60,
        graphs_080_099 => 80,
        graphs_100_119 => 100,
        graphs_120_139 => 120,
        graphs_140_159 => 140,
        graphs_160_179 => 160,
        graphs_180_199 => 180,
        graphs_200_219 => 200,
        graphs_220_239 => 220,
        graphs_240_259 => 240,
        graphs_260_279 => 260,
        graphs_280_299 => 280,
        graphs_300_319 => 300,
        graphs_320_339 => 320,
        graphs_340_359 => 340,
        graphs_360_379 => 360,
        graphs_380_399 => 380,
        graphs_400_419 => 400,
        graphs_420_439 => 420,
        graphs_440_459 => 440,
        graphs_460_479 => 460,
        graphs_480_499 => 480,
        graphs_500_519 => 500,
        graphs_520_539 => 520,
        graphs_540_559 => 540,
        graphs_560_579 => 560,
        graphs_580_599 => 580,
        graphs_600_619 => 600,
        graphs_620_639 => 620,
        graphs_640_659 => 640,
        graphs_660_679 => 660,
        graphs_680_699 => 680,
        graphs_700_719 => 700,
        graphs_720_739 => 720,
        graphs_740_759 => 740,
        graphs_760_779 => 760,
        graphs_780_799 => 780,
        graphs_800_819 => 800,
        graphs_820_839 => 820,
        graphs_840_859 => 840,
        graphs_860_879 => 860,
        graphs_880_899 => 880,
        graphs_900_919 => 900,
        graphs_920_939 => 920,
        graphs_940_959 => 940,
        graphs_960_979 => 960,
        graphs_980_999 => 980,
    }
}
