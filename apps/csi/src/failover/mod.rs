//! Non-graceful shutdown handling with an independent, read-only power authority.
mod https;
mod kubernetes;
mod pods;
mod power;

use crate::config;
use kubernetes::Kubernetes;
use model::{Error, ExponentialBackoff, Result};
use power::Redfish;
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

const POD_RECOVERY_LABEL: &str = "storage.gamja.io/fast-failover";
const OUT_OF_SERVICE: &str = "node.kubernetes.io/out-of-service";
const POD_RECOVERY_MAX_ATTEMPTS: usize = 5;
const POD_RECOVERY_BACKOFF: ExponentialBackoff = ExponentialBackoff::from_millis(25, 200);

struct PendingPodRecovery {
    worker: String,
    namespace: String,
    newly_tainted: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    api_origin: String,
    api_ca: PathBuf,
    api_token: PathBuf,
    redfish_ca: PathBuf,
    poll_seconds: u64,
    power_confirm_millis: Option<u64>,
    #[serde(default)]
    fast_pod_recovery_namespaces: Vec<String>,
    nodes: Vec<Worker>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Worker {
    name: String,
    node_uid: String,
    redfish_url: String,
    system_uuid: String,
    username_file: PathBuf,
    password_file: PathBuf,
}

pub struct Failover {
    api: Kubernetes,
    power: Redfish,
    workers: BTreeMap<String, Worker>,
    interval: Duration,
    confirm_delay: Duration,
    fast_pod_recovery_namespaces: Vec<String>,
}

impl Failover {
    pub fn open(path: &Path) -> Result<Self> {
        let config: Config = config::read_config(path)?;
        if !(1..=60).contains(&config.poll_seconds) || !(1..=64).contains(&config.nodes.len()) {
            return Err(Error::InvalidArgument(
                "failover expects 1..64 workers and a 1..60 second interval".into(),
            ));
        }
        if config
            .power_confirm_millis
            .is_some_and(|millis| !(100..=60_000).contains(&millis))
        {
            return Err(Error::InvalidArgument(
                "power confirmation interval must be 100..60000 milliseconds".into(),
            ));
        }
        let namespaces: BTreeSet<_> = config.fast_pod_recovery_namespaces.iter().collect();
        if namespaces.len() > 32
            || namespaces.len() != config.fast_pod_recovery_namespaces.len()
            || namespaces.iter().any(|name| !pods::valid_namespace(name))
        {
            return Err(Error::InvalidArgument(
                "fast Pod recovery expects up to 32 distinct namespace names".into(),
            ));
        }
        let mut workers = BTreeMap::new();
        let mut systems = BTreeSet::new();
        for worker in config.nodes {
            if !worker_name(&worker.name)
                || !uuid(&worker.node_uid)
                || !uuid(&worker.system_uuid)
                || !systems.insert(worker.system_uuid.to_ascii_lowercase())
                || !worker.username_file.is_absolute()
                || !worker.password_file.is_absolute()
            {
                return Err(Error::InvalidArgument(
                    "invalid failover worker identity or Redfish credentials".into(),
                ));
            }
            power::validate_url(&worker.redfish_url)?;
            if workers.insert(worker.name.clone(), worker).is_some() {
                return Err(Error::InvalidArgument("duplicate failover worker".into()));
            }
        }
        Ok(Self {
            api: Kubernetes::new(&config.api_origin, &config.api_ca, config.api_token)?,
            power: Redfish::new(&config.redfish_ca)?,
            workers,
            interval: Duration::from_secs(config.poll_seconds),
            confirm_delay: Duration::from_millis(
                config
                    .power_confirm_millis
                    .unwrap_or(config.poll_seconds * 1000),
            ),
            fast_pod_recovery_namespaces: config.fast_pod_recovery_namespaces,
        })
    }

    /// Guard every non-graceful revoke, including a Kubernetes force detach
    /// that did not originate in our watcher. Node readiness alone grants no proof.
    pub(crate) fn authorize_revoke(&self, node: &str) -> Result<()> {
        let record = self.api.node(node)?;
        let worker = self.workers.get(node);
        if worker.is_some_and(|worker| !record.matches(&worker.node_uid)) {
            return Err(Error::Conflict(
                "worker UID changed before revocation".into(),
            ));
        }
        if record.ready() && !record.out_of_service() {
            return Ok(());
        }
        let worker = worker.ok_or_else(|| {
            Error::Conflict("failed worker identity is not pinned for failover".into())
        })?;
        if !self.power.is_off(worker)? {
            return Err(Error::Conflict(
                "worker power-off has not been confirmed".into(),
            ));
        }
        model::log::info(
            "csi_failover",
            "revoke_power_verified",
            &[model::log::Field::str("node", node)],
        );
        Ok(())
    }

    pub async fn watch(self: Arc<Self>) {
        let mut schedule = model::JitterSchedule::new_default(self.interval);
        loop {
            let this = self.clone();
            match tokio::task::spawn_blocking(move || this.observe_workers()).await {
                Ok(Ok(candidates)) if !candidates.is_empty() => {
                    // Share one timer across candidates; healthy nodes keep the usual poll rate.
                    tokio::time::sleep(self.confirm_delay).await;
                    let this = self.clone();
                    let pending = match tokio::task::spawn_blocking(move || {
                        this.confirm_and_taint_workers(candidates)
                    })
                    .await
                    {
                        Ok(pending) => pending,
                        Err(_) => {
                            model::log::warn("csi_failover", "confirmation_failed", &[]);
                            Vec::new()
                        }
                    };
                    // Taint eviction is asynchronous. Revisit just the opted-in scopes with
                    // a Pod still waiting to terminate using cancellation-aware async sleeps,
                    // then hand off to regular reconciliation.
                    run_pod_recovery_backoff(pending, |batch| {
                        let this = self.clone();
                        async move {
                            match tokio::task::spawn_blocking(move || {
                                this.recover_pending_pods(batch)
                            })
                            .await
                            {
                                Ok(remaining) => remaining,
                                Err(_) => {
                                    model::log::warn("csi_failover", "confirmation_failed", &[]);
                                    Vec::new()
                                }
                            }
                        }
                    })
                    .await;
                }
                Ok(Ok(_)) => {}
                _ => model::log::warn("csi_failover", "observation_failed", &[]),
            }
            tokio::time::sleep(schedule.next_interval()).await;
        }
    }

    fn observe_workers(&self) -> Result<Vec<String>> {
        let mut off = Vec::new();
        for name in self.api.attached_nodes()? {
            let Some(worker) = self.workers.get(&name) else {
                continue;
            };
            match self.off_node(worker) {
                Ok(Some(_)) => {
                    model::log::info(
                        "csi_failover",
                        "power_off_observed",
                        &[model::log::Field::str("node", &name)],
                    );
                    off.push(name);
                }
                Ok(None) => {}
                Err(_) => model::log::warn(
                    "csi_failover",
                    "worker_observation_failed",
                    &[model::log::Field::str("node", &name)],
                ),
            }
        }
        Ok(off)
    }

    fn off_node(&self, worker: &Worker) -> Result<Option<kubernetes::Node>> {
        let node = self.api.node(&worker.name)?;
        if !node.matches(&worker.node_uid)
            || (node.out_of_service() && self.fast_pod_recovery_namespaces.is_empty())
            || !self.power.is_off(worker)?
        {
            return Ok(None);
        }
        Ok(Some(node))
    }

    fn confirm_and_taint_workers(&self, candidates: Vec<String>) -> Vec<PendingPodRecovery> {
        let Ok(attached) = self.api.attached_nodes() else {
            model::log::warn("csi_failover", "confirmation_failed", &[]);
            return Vec::new();
        };
        let mut pending = Vec::new();
        for name in &candidates {
            if !attached.contains(name) {
                continue;
            }
            let Some(worker) = self.workers.get(name) else {
                continue;
            };
            let node = match self.off_node(worker) {
                Ok(Some(node)) => node,
                Ok(None) => continue,
                Err(_) => {
                    model::log::warn(
                        "csi_failover",
                        "worker_observation_failed",
                        &[model::log::Field::str("node", name)],
                    );
                    continue;
                }
            };
            let newly_tainted = !node.out_of_service();
            if newly_tainted {
                model::log::info(
                    "csi_failover",
                    "power_off_confirmed",
                    &[
                        model::log::Field::str("node", name),
                        model::log::Field::bool("kube_ready", node.ready()),
                    ],
                );
                if self.api.mark_out_of_service(name, node).is_err() {
                    model::log::warn(
                        "csi_failover",
                        "taint_retry",
                        &[model::log::Field::str("node", name)],
                    );
                    continue;
                }
                model::log::info(
                    "csi_failover",
                    "out_of_service_published",
                    &[model::log::Field::str("node", name)],
                );
            }
            pending.extend(
                self.fast_pod_recovery_namespaces
                    .iter()
                    .map(|ns| PendingPodRecovery {
                        worker: worker.name.clone(),
                        namespace: ns.clone(),
                        newly_tainted,
                    }),
            );
        }
        pending
    }

    fn recover_pending_pods(
        &self,
        mut pending: Vec<PendingPodRecovery>,
    ) -> Vec<PendingPodRecovery> {
        pending.retain(|item| {
            let Some(worker) = self.workers.get(&item.worker) else {
                return false;
            };
            match self.recover_pods(worker, &item.namespace) {
                Ok(waiting_for_eviction) => item.newly_tainted && waiting_for_eviction,
                Err(_) => {
                    model::log::warn(
                        "csi_failover",
                        "pod_recovery_retry",
                        &[
                            model::log::Field::str("node", &worker.name),
                            model::log::Field::str("namespace", &item.namespace),
                        ],
                    );
                    false
                }
            }
        });
        pending
    }
}

async fn run_pod_recovery_backoff<F, Fut>(mut pending: Vec<PendingPodRecovery>, mut step: F)
where
    F: FnMut(Vec<PendingPodRecovery>) -> Fut,
    Fut: Future<Output = Vec<PendingPodRecovery>>,
{
    let mut backoff = POD_RECOVERY_BACKOFF;
    for attempt in 0..POD_RECOVERY_MAX_ATTEMPTS {
        if pending.is_empty() {
            break;
        }
        if attempt > 0 {
            tokio::time::sleep(backoff.next_delay()).await;
        }
        pending = step(pending).await;
    }
}

fn worker_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'.')
        })
}

fn uuid(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, byte)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
        && id.bytes().any(|byte| byte != b'-' && byte != b'0')
}
