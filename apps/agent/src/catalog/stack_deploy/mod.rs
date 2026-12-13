//! Lease-fenced stack registry. Resolve the local table participant on every request.
mod db;
mod journal;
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
fn storage(e: impl std::fmt::Display) -> StateError {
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
    etag: String,
    summary: Summary,
    lease: Option<Lease>,
    candidate: Option<String>,
    spec: Option<spec::Manifest>,
}
impl Header {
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
        segment(&self.t.stack)?;
        if self.t.target != "main" {
            segment(
                self.t
                    .target
                    .strip_prefix("branch/")
                    .ok_or_else(|| storage("invalid target"))?,
            )?;
        }
        let initial = self.header()?;
        let previous = initial.as_ref().map(|h| h.etag.clone());
        let mut h = initial.unwrap_or_default();
        let now = clock.now_ms();
        let mut actions = vec![];
        let mut response = Response::Unit;
        let mut remove = false;
        let mut claims = vec![];
        let fence = match &op {
            Journal { lease, .. }
            | Commit { lease, .. }
            | RenewLease { lease, .. }
            | CheckLease { lease }
            | ReleaseLease { lease } => Some(lease.clone()),
            _ => None,
        };
        if let Some(l) = &fence {
            h.check(l, now)?;
        }
        let deadline = h.lease.as_ref().map(|l| l.expires_at_ms);
        match op {
            GetDeployment { cursor, etag } => return self.read(h, cursor, etag),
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
                h.summary.state = if destroy {
                    Status::Destroying
                } else {
                    Status::Applying
                };
                response = Response::Lease(l)
            }
            RenewLease { mut lease, ttl_ms } => {
                lease.expires_at_ms = expires(now, ttl_ms)?;
                h.lease = Some(lease.clone());
                response = Response::Lease(lease)
            }
            ReleaseLease { .. } => {
                h.lease = None;
                h.candidate = None;
                if h.summary.state != Status::Idle {
                    h.summary.state = Status::Failed
                }
            }
            CheckLease { .. } => return Ok(Response::Unit),
            Journal { entries, .. } => {
                actions = self.journal(entries, &mut claims)?;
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
                let mut count = 0;
                for kind in ["pend", "ret"] {
                    let mut cursor = None;
                    loop {
                        let (rows, next) = self.page(&self.prefix(kind), cursor.as_deref(), 32)?;
                        count += rows.len();
                        cursor = next;
                        if cursor.is_none() {
                            break;
                        }
                    }
                }
                if count != 0 {
                    return Err(StateError::PendingNotEmpty(count));
                }
                actions = self.replace_spec(&mut h, generation, &spec_toml_gz)?;
                h.summary = Summary {
                    generation,
                    applied_digest: spec_digest.clone(),
                    spec_digest,
                    state: Status::Idle,
                    manager: h.candidate.clone(),
                };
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
        h.etag = token()?;
        if let Some(l) = &fence
            && deadline.is_none_or(|d| d <= clock.now_ms())
        {
            return Err(StateError::LeaseLost {
                holder: l.holder.clone(),
            });
        }
        let req = self.prepare(previous.clone(), (!remove).then_some(&h), actions)?;
        if let Err(e) = self.table.transact_write(&req).map_err(storage) {
            self.verify_claims(&claims)?;
            if let Some(current) = self.header()?
                && Some(current.etag.clone()) != previous
            {
                if let Some(l) = fence {
                    current.check(&l, clock.now_ms())?
                } else {
                    current.busy(clock.now_ms())?
                }
            }
            return Err(e);
        }
        Ok(response)
    }

    fn read(&self, h: Header, cursor: Option<String>, etag: Option<String>) -> Reply<Registry> {
        if etag.as_ref().is_some_and(|v| v != &h.etag) || cursor.is_some() && etag.is_none() {
            return Err(storage("deployment changed during read"));
        }
        let spec_toml_gz = if cursor.is_none() {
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
        if self.header()?.map(|v| v.etag).unwrap_or_default() != h.etag {
            return Err(storage("deployment changed during read"));
        }
        Ok(Response::Deployment {
            summary: h.summary,
            etag: h.etag,
            rows,
            next,
            spec_toml_gz,
        })
    }
}

#[cfg(test)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn engine_conformance_over_gjrpc() {
    let f = crate::catalog::stack_branch::tests::K4Fixture::open_new(1000);
    let (server, pool, _) = tests::serve(&f);
    let store = stack_client::StackRegistryClient::new(pool, tests::gzip(64));
    stack_client::conformance::property::converge(|| store.clone())
        .await
        .unwrap();
    drop(store);
    server.shutdown().unwrap();
}
