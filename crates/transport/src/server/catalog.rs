//! Single typed contract and server handlers for `/v1/catalog`
//! (`contracts::containers::{Directory, UploadActivity}`, commands `80..=86`),
//! with TTL-bounded server-side slot leases so crashed gateways never pin retirement.

use super::{ResponseBody, ServerState, dispatch::RpcRequest, rbac, work};
use crate::wire::{Decoder, Encoder};
use contracts::containers::{Create, Directory, Kind, UploadActivity};
use hyper::Response;
use model::{DatasetId, Error, Result, io::Class};
use parking_lot::Mutex;
use pki::PeerRole;
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

pub(crate) const PATH: &str = "/v1/catalog";
pub(crate) const DEFAULT_LEASE_TTL_MS: u32 = 30_000;
pub(crate) const MAX_LEASE_TTL_MS: u32 = 60_000;
pub(crate) const MAX_CATALOG_CONTAINERS: usize = 512;

pub(crate) const CMD_LIST: u8 = 80;
pub(crate) const CMD_CREATE: u8 = 81;
pub(crate) const CMD_DELETE: u8 = 82;
pub(crate) const CMD_RESOLVE: u8 = 83;
pub(crate) const CMD_LEASE_ENTER: u8 = 84;
pub(crate) const CMD_LEASE_RELEASE: u8 = 85;
pub(crate) const CMD_UPLOAD_ACTIVITY: u8 = 86;

const MAX_ACTIVE_LEASES: usize = 1024;

struct ActiveLease {
    _guard: Box<dyn Send + Sync>,
    expires_at: Instant,
}

/// Server-owned TTL-bounded registry of remote [`Directory::enter`] guards.
pub(crate) struct LeaseTable {
    next_id: AtomicU64,
    leases: Mutex<BTreeMap<u64, ActiveLease>>,
}

impl Default for LeaseTable {
    fn default() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            leases: Mutex::new(BTreeMap::new()),
        }
    }
}

impl LeaseTable {
    pub(crate) fn prune_expired(&self) {
        let now = Instant::now();
        self.leases.lock().retain(|_, lease| lease.expires_at > now);
    }

    fn insert(&self, guard: Box<dyn Send + Sync>, ttl: Duration) -> Result<u64> {
        let now = Instant::now();
        let mut table = self.leases.lock();
        if table.len() >= MAX_ACTIVE_LEASES {
            table.retain(|_, lease| lease.expires_at > now);
            if table.len() >= MAX_ACTIVE_LEASES {
                return Err(Error::ResourceExhausted(
                    "remote catalog lease table is full".into(),
                ));
            }
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        table.insert(
            id,
            ActiveLease {
                _guard: guard,
                expires_at: now + ttl,
            },
        );
        Ok(id)
    }

    fn release(&self, lease_id: u64) {
        drop(self.leases.lock().remove(&lease_id));
    }
}

pub(super) async fn handle(
    request: RpcRequest,
    role: Option<PeerRole>,
    state: &Arc<ServerState>,
) -> Response<ResponseBody> {
    let state_c = Arc::clone(state);
    work::message_class(request.into_body(), state, Class::Control, move |bytes| {
        let Some(cat_cfg) = &state_c.services.data.catalog else {
            return Err(Error::InvalidArgument("unknown RPC service path".into()));
        };
        if bytes.starts_with(model::binary::Magic::StackRegistryRpcWire.as_bytes()) {
            rbac::authorize_catalog_mutation(role, Kind::Bucket)?;
            return state_c.services.publication(role, PATH, bytes);
        }
        dispatch(
            cat_cfg.directory.as_ref(),
            cat_cfg.upload_activity.as_deref(),
            state_c.catalog_leases.as_ref(),
            role,
            bytes,
        )
    })
    .await
}

fn dispatch(
    directory: &dyn Directory,
    upload_activity: Option<&dyn UploadActivity>,
    leases: &LeaseTable,
    role: Option<PeerRole>,
    bytes: &[u8],
) -> Result<Vec<u8>> {
    let (cmd, mut d) = Decoder::request(bytes)?;
    match cmd {
        CMD_LIST => {
            let (kind, name): (Kind, Option<String>) = d.json_request()?;
            d.finish()?;
            if let Some(name) = name {
                if kind != Kind::Bucket {
                    return Err(Error::InvalidArgument(
                        "expected bucket lifecycle lookup".into(),
                    ));
                }
                return Encoder::json_response(&directory.bucket_lifecycle(&name)?);
            }
            let list = directory.containers(kind)?;
            if list.len() > MAX_CATALOG_CONTAINERS {
                return Err(Error::Corruption(
                    "catalog container list exceeds wire limit".into(),
                ));
            }
            Encoder::json_response(&list)
        }
        CMD_CREATE => {
            let req: Create = d.json_request()?;
            d.finish()?;
            rbac::authorize_catalog_mutation(role, req.kind)?;
            Encoder::json_response(&directory.create(req)?)
        }
        CMD_DELETE => {
            let (kind, name, revision): (Kind, String, u64) = d.json_request()?;
            d.finish()?;
            rbac::authorize_catalog_mutation(role, kind)?;
            directory.delete(kind, &name, revision)?;
            Encoder::json_response(&())
        }
        CMD_RESOLVE => {
            let (kind, name, raw_ttl): (Kind, String, u32) = d.json_request()?;
            d.finish()?;
            let ttl = raw_ttl.min(MAX_LEASE_TTL_MS);
            if ttl != 0 {
                if kind != Kind::Bucket {
                    return Err(Error::InvalidArgument("expected bucket admission".into()));
                }
                let admission = directory.admit_bucket(&name)?;
                let id = leases.insert(admission.guard, Duration::from_millis(u64::from(ttl)))?;
                return Encoder::json_response(&(admission.instance, id, ttl));
            }
            let instance = match kind {
                Kind::Bucket => directory.bucket_instance(&name)?,
                Kind::Share => directory
                    .containers(Kind::Share)?
                    .into_iter()
                    .find(|c| c.name == name)
                    .map(|c| c.bucket_instance())
                    .ok_or(Error::NotFound)?,
            };
            Encoder::json_response(&instance)
        }
        CMD_LEASE_ENTER => {
            let (dataset, requested_ttl_ms): (u64, u32) = d.json_request()?;
            d.finish()?;
            let ttl_ms = if requested_ttl_ms == 0 {
                DEFAULT_LEASE_TTL_MS
            } else {
                requested_ttl_ms.min(MAX_LEASE_TTL_MS)
            };
            let guard = directory.enter(DatasetId(dataset))?;
            let lease_id = leases.insert(guard, Duration::from_millis(u64::from(ttl_ms)))?;
            Encoder::json_response(&(lease_id, ttl_ms))
        }
        CMD_LEASE_RELEASE => {
            let lease_id: u64 = d.json_request()?;
            d.finish()?;
            leases.release(lease_id);
            Encoder::json_response(&())
        }
        CMD_UPLOAD_ACTIVITY => {
            let dataset: u64 = d.json_request()?;
            d.finish()?;
            let pending =
                upload_activity.map_or(Ok(false), |a| a.has_pending(DatasetId(dataset)))?;
            Encoder::json_response(&pending)
        }
        _ => Err(Error::InvalidArgument("unknown catalog RPC command".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    struct DropCnt(Arc<AtomicUsize>);
    impl Drop for DropCnt {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn lease_table_release_saturation_pruning_and_explicit_prune() {
        let t = LeaseTable::default();
        let (da, db) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let (ia, ib) = (
            t.insert(Box::new(DropCnt(da.clone())), Duration::from_secs(60))
                .unwrap(),
            t.insert(Box::new(DropCnt(db.clone())), Duration::from_secs(60))
                .unwrap(),
        );
        t.release(ia);
        t.release(ia);
        t.release(u64::MAX);
        assert_eq!(
            (da.load(Ordering::Relaxed), db.load(Ordering::Relaxed)),
            (1, 0)
        );
        t.release(ib);
        assert_eq!(db.load(Ordering::Relaxed), 1);

        let (exp_d, act_d, rej_d) = (
            Arc::new(AtomicUsize::new(0)),
            Arc::new(AtomicUsize::new(0)),
            Arc::new(AtomicUsize::new(0)),
        );
        for _ in 0..MAX_ACTIVE_LEASES {
            t.insert(Box::new(DropCnt(exp_d.clone())), Duration::ZERO)
                .unwrap();
        }
        assert_eq!(exp_d.load(Ordering::Relaxed), 0);
        let ids: Vec<_> = (0..MAX_ACTIVE_LEASES)
            .map(|_| {
                t.insert(Box::new(DropCnt(act_d.clone())), Duration::from_secs(60))
                    .unwrap()
            })
            .collect();
        assert_eq!(exp_d.load(Ordering::Relaxed), MAX_ACTIVE_LEASES);
        assert!(matches!(
            t.insert(Box::new(DropCnt(rej_d.clone())), Duration::from_secs(60)),
            Err(Error::ResourceExhausted(_))
        ));
        assert_eq!(rej_d.load(Ordering::Relaxed), 1);
        t.release(ids[0]);
        assert_ne!(
            t.insert(Box::new(DropCnt(act_d.clone())), Duration::from_secs(60))
                .unwrap(),
            ids[0]
        );

        let t2 = LeaseTable::default();
        let (e2, a2) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        t2.insert(Box::new(DropCnt(e2.clone())), Duration::ZERO)
            .unwrap();
        let aid = t2
            .insert(Box::new(DropCnt(a2.clone())), Duration::from_secs(60))
            .unwrap();
        t2.release(999_999);
        assert_eq!(
            (e2.load(Ordering::Relaxed), a2.load(Ordering::Relaxed)),
            (0, 0)
        );
        t2.prune_expired();
        assert_eq!(
            (e2.load(Ordering::Relaxed), a2.load(Ordering::Relaxed)),
            (1, 0)
        );
        t2.release(aid);
        assert_eq!(a2.load(Ordering::Relaxed), 1);
    }
}
