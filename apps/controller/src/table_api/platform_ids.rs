//! `/v1/ctrl/tables/platform/{ensure,adopt}`: the controller catalog as the single `TableId`
//! authority for platform-managed tables (#889).
//!
//! Every id comes from [`ControllerStore::allocate_table_id`](crate::store::ControllerStore)
//! (backed by [`TableIdCatalog`]) and is committed through the replicated
//! `ReservePlatformTableId` command, whose apply step re-checks ownership, so concurrent ensures
//! and user-table creates can never commit the same id twice.

use crate::{
    api::{error_response, ok_json, propose_error_response},
    audit::AuditInput,
    consensus::ConsensusEngine,
    store::ControllerCommand,
};
use contracts::table::{
    EnsurePlatformTableSpec, EnsuredPlatformTable, PlatformTableIdRecord, TableIdCatalog,
    TableIdReservation, is_table_id_conflict,
};
use model::{Error, log::Field};
use pki::{PeerPrincipal, PeerRole, now_ms};
use std::sync::atomic::{AtomicU64, Ordering};
use transport::{
    AdoptPlatformTablesReply, AdoptPlatformTablesRequest, ControllerHttpResponse,
    EnsurePlatformTableRequest,
};

/// Cluster-internal service roles that may bind platform-table ids. Gateways, Console, CLI and
/// edge callers reach platform tables only through the agent and get `403` here.
pub(crate) const PLATFORM_TABLE_ID_ROLES: &[PeerRole] = &[PeerRole::Controller, PeerRole::Agent];

/// Fresh allocations retried when a concurrent commit took the allocated id first.
pub(super) const MAX_ALLOCATION_ATTEMPTS: usize = 8;

static TABLE_ID_CONFLICTS_TOTAL: AtomicU64 = AtomicU64::new(0);

/// Total fail-closed `TableIdConflict` rejections of platform-table adoption since start.
pub(crate) fn table_id_conflicts_total() -> u64 {
    TABLE_ID_CONFLICTS_TOTAL.load(Ordering::Relaxed)
}

type HttpResult<T> = std::result::Result<T, ControllerHttpResponse>;

fn audit(peer: &PeerPrincipal, action: &str, records: &[PlatformTableIdRecord]) -> AuditInput {
    let target = match records {
        [one] => one.name().to_owned(),
        many => format!("{} platform tables", many.len()),
    };
    let detail = records
        .iter()
        .map(|r| format!("{}={}", r.name(), r.table_id()))
        .collect::<Vec<_>>()
        .join(",");
    AuditInput {
        timestamp_ms: now_ms(),
        actor: peer.node_id.clone(),
        actor_role: peer.role,
        action: action.into(),
        target,
        confirmation_digest: None,
        outcome: "ok".into(),
        detail,
    }
}

/// Commit `records` as ONE all-or-nothing replicated command; `Ok(Err(e))` carries the domain
/// rejection so callers can tell races apart.
fn propose_reservation(
    consensus: &ConsensusEngine,
    peer: &PeerPrincipal,
    action: &str,
    records: Vec<PlatformTableIdRecord>,
) -> HttpResult<Result<(), Error>> {
    let audit = audit(peer, action, &records);
    let committed = consensus
        .propose(ControllerCommand::ReservePlatformTableIds {
            records,
            audit: Some(Box::new(audit)),
        })
        .map_err(propose_error_response)?;
    Ok(committed.into_result().map(|_| ()))
}

fn ensured(record: &PlatformTableIdRecord, created: bool) -> EnsuredPlatformTable {
    EnsuredPlatformTable {
        table_id: record.table_id(),
        name: record.name().to_owned(),
        service: record.service(),
        created,
    }
}

/// Keep the identity catalog usable before replication starts. Only a fresh
/// create can atomically place a table. Adoption never authorizes placement.
#[derive(serde::Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub(crate) enum PlatformRequest {
    Reserve(EnsurePlatformTableRequest),
    Create { create: EnsurePlatformTableSpec },
}

fn ensure_one(
    consensus: &ConsensusEngine,
    peer: &PeerPrincipal,
    request: &PlatformRequest,
) -> HttpResult<EnsuredPlatformTable> {
    let spec = match request {
        PlatformRequest::Reserve(req) => &req.spec,
        PlatformRequest::Create { create } => create,
    };
    spec.validate().map_err(error_response)?;
    let store = consensus.store();
    for _ in 0..MAX_ALLOCATION_ATTEMPTS {
        let _allocation = consensus.table_id_allocation.lock();
        if let Some(existing) = store.get_platform_table_id(&spec.name) {
            let wanted = PlatformTableIdRecord::from_spec(spec, existing.table_id())
                .map_err(error_response)?;
            TableIdCatalog::reserve(Some(&existing), None, &wanted).map_err(error_response)?;
            if matches!(request, PlatformRequest::Create { .. }) {
                store
                    .platform_directory(existing.table_id())
                    .map_err(error_response)?;
            }
            return Ok(ensured(&existing, false));
        }
        let table_id = store.allocate_table_id().map_err(error_response)?;
        let record = PlatformTableIdRecord::from_spec(spec, table_id).map_err(error_response)?;
        let result = match request {
            PlatformRequest::Reserve(_) => propose_reservation(
                consensus,
                peer,
                "platform_table_ensure",
                vec![record.clone()],
            )?,
            PlatformRequest::Create { .. } => {
                let revision = store.raft_meta().revision;
                let audit = audit(peer, "platform_table_ensure", std::slice::from_ref(&record));
                let committed = consensus
                    .propose(ControllerCommand::CreatePlatformTable {
                        record: Box::new(record.clone()),
                        expected_revision: revision,
                        audit: Some(Box::new(audit)),
                    })
                    .map_err(propose_error_response)?;
                committed.into_result().map(|_| ())
            }
        };
        match result {
            Ok(()) => return Ok(ensured(&record, true)),
            // A concurrent commit took this id (or bound this name): re-read and retry.
            Err(err) if is_table_id_conflict(&err) || matches!(err, Error::Conflict(_)) => {}
            Err(err) => return Err(error_response(err)),
        }
    }
    Err(error_response(Error::ResourceExhausted(
        "platform table id allocation remained contended".into(),
    )))
}

pub(crate) fn handle_ensure_platform_table(
    consensus: &ConsensusEngine,
    peer: PeerPrincipal,
    req: PlatformRequest,
) -> ControllerHttpResponse {
    if let Err(err) = consensus.require_leader() {
        return propose_error_response(err);
    }
    match ensure_one(consensus, &peer, &req) {
        Ok(reply) => ok_json(&reply),
        Err(resp) => resp,
    }
}

fn reject_conflict(peer: &PeerPrincipal, err: Error) -> ControllerHttpResponse {
    if is_table_id_conflict(&err) {
        TABLE_ID_CONFLICTS_TOTAL.fetch_add(1, Ordering::Relaxed);
        model::log::warn(
            "controller.table_ids",
            "platform_table_adoption_refused",
            &[
                Field::str("peer", &peer.node_id),
                Field::str("conflict", err.message().unwrap_or_default()),
            ],
        );
    }
    error_response(err)
}

/// Adopt the whole batch atomically: the pre-check reports `created` and refuses obvious
/// conflicts early, and the single replicated command re-decides every entry at apply time, so
/// a conflict that races the pre-check still commits nothing.
fn adopt_all(
    consensus: &ConsensusEngine,
    peer: &PeerPrincipal,
    req: &AdoptPlatformTablesRequest,
) -> HttpResult<AdoptPlatformTablesReply> {
    let store = consensus.store();
    let mut tables = Vec::with_capacity(req.tables.len());
    let mut binds = Vec::new();
    for schema in &req.tables {
        let record = PlatformTableIdRecord::from_schema(schema).map_err(error_response)?;
        let existing = store.get_platform_table_id(record.name());
        let holder = match existing {
            Some(_) => None,
            None => store.table_id_holder(record.table_id()),
        };
        let decision = TableIdCatalog::reserve(existing.as_deref(), holder.as_deref(), &record)
            .map_err(|err| reject_conflict(peer, err))?;
        let created = decision == TableIdReservation::Bind;
        tables.push(ensured(&record, created));
        if created {
            binds.push(record);
        }
    }
    if !binds.is_empty() {
        propose_reservation(consensus, peer, "platform_table_adopt", binds)?
            .map_err(|err| reject_conflict(peer, err))?;
    }
    Ok(AdoptPlatformTablesReply { tables })
}

pub(crate) fn handle_adopt_platform_tables(
    consensus: &ConsensusEngine,
    peer: PeerPrincipal,
    req: AdoptPlatformTablesRequest,
) -> ControllerHttpResponse {
    if let Err(err) = consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = req.validate() {
        return error_response(err);
    }
    match adopt_all(consensus, &peer, &req) {
        Ok(reply) => ok_json(&reply),
        Err(resp) => resp,
    }
}
