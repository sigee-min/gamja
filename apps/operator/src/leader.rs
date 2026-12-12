//! `coordination.k8s.io/v1` Lease-based leader election (`gamja-operator-leader`).

use k8s_openapi::{
    api::coordination::v1::{Lease, LeaseSpec},
    apimachinery::pkg::apis::meta::v1::{MicroTime, ObjectMeta},
    jiff::Timestamp,
};
use kube::{Api, Client, api::PostParams};
use model::time::Clock;
use std::{sync::Arc, time::Duration};
use tokio::{
    sync::watch,
    time::{Instant, sleep_until, timeout_at},
};

const WRITE_ID_ANNOTATION: &str = "gamja.io/lease-write-id";

/// Configuration for `coordination.k8s.io/v1` Lease leader election.
#[derive(Clone, Debug)]
pub(crate) struct LeaderElectionConfig {
    pub lease_name: String,
    pub namespace: String,
    pub holder_identity: String,
    pub lease_duration: Duration,
    pub renew_period: Duration,
}

/// One term's locally enforceable deadline. Closing the channel revokes the term.
#[derive(Clone)]
pub(crate) struct Leadership(watch::Receiver<Instant>);

impl Leadership {
    pub(crate) async fn lost(&mut self) {
        loop {
            let deadline = *self.0.borrow_and_update();
            tokio::select! {
                biased;
                changed = self.0.changed() => {
                    if changed.is_err() {
                        return;
                    }
                }
                () = sleep_until(deadline) => {
                    if Instant::now() >= *self.0.borrow() {
                        return;
                    }
                }
            }
        }
    }
}

struct ObservedLease {
    resource_version: String,
    expires_at: Instant,
}

#[derive(Clone, Copy)]
struct LeaseTiming {
    lease_seconds: i32,
    lease_ttl: Duration,
    authority_window: Duration,
    renew_period: Duration,
    follower_period: Duration,
    api_budget: Duration,
}

impl LeaseTiming {
    fn from_config(config: &LeaderElectionConfig) -> Self {
        // A renewal can just miss a snapshot. Budget one poll interval, one
        // full observation GET and one combined acquisition GET + PUT. Round
        // the advertised TTL down to whole seconds, never the reservation.
        let renew_period = config.renew_period.min(config.lease_duration / 3);
        let target_budget = renew_period / 2;
        // With a short lease, leave a whole second for failover and keep
        // a two-second TTL where possible. Scale the API budget to fit.
        let minimum_ttl = (config.lease_duration.as_secs() - 1).min(2);
        let lease_seconds = config
            .lease_duration
            .saturating_sub(target_budget * 3)
            .as_secs()
            .clamp(minimum_ttl, i32::MAX as u64) as i32;
        let lease_ttl = Duration::from_secs(lease_seconds.cast_unsigned().into());
        let renew_period = renew_period.min(lease_ttl * 3 / 4);
        let api_budget = (renew_period / 2).min((config.lease_duration - lease_ttl) / 3);
        let follower_period = api_budget;
        // Same-duration GET-start followers budget min(R/2, (L-R)/4) <= L/6.
        // This margin cannot cover arbitrary older configurations (a 15/5 GET
        // can outlast the entire 3/1 TTL). The operator Deployment uses Recreate
        // to drain those followers before changing versions or timings.
        let max_read_skew =
            (config.lease_duration / 6).min(Duration::from_secs(i32::MAX as u64) / 4);
        let authority_window = lease_ttl - max_read_skew;
        // Leave at least a third of local authority for the renewal response.
        let renew_period = renew_period.min(authority_window * 2 / 3);
        Self {
            lease_seconds,
            lease_ttl,
            authority_window,
            renew_period,
            follower_period,
            api_budget,
        }
    }
}

struct PendingWrite {
    prev_resource_version: Option<String>,
    write_id: String,
    spec: Option<LeaseSpec>,
    write_started: Instant,
    deadline: Instant,
}

impl PendingWrite {
    fn matches(&self, lease: &Lease, holder_identity: &str) -> bool {
        let Some(version) = lease.metadata.resource_version.as_deref() else {
            return false;
        };
        if self.prev_resource_version.as_deref() == Some(version) {
            return false;
        }
        lease
            .metadata
            .annotations
            .as_ref()
            .and_then(|annotations| annotations.get(WRITE_ID_ANNOTATION))
            == Some(&self.write_id)
            && lease.spec == self.spec
            && lease
                .spec
                .as_ref()
                .and_then(|spec| spec.holder_identity.as_deref())
                == Some(holder_identity)
    }

    fn still_in_flight(&self, lease: Option<&Lease>) -> bool {
        match (&self.prev_resource_version, lease) {
            (None, None) => true,
            (Some(prev), Some(lease)) => {
                lease.metadata.resource_version.as_deref() == Some(prev.as_str())
            }
            _ => false,
        }
    }
}

enum ClaimOutcome {
    Acquired {
        write_started: Instant,
        deadline: Instant,
    },
    NotLeader,
}

/// Single-replica Lease leader elector.
pub(crate) struct LeaseElector {
    leases: Api<Lease>,
    config: LeaderElectionConfig,
    clock: Arc<dyn Clock>,
    observed: Option<ObservedLease>,
    current_lease: Option<Lease>,
    pending_write: Option<PendingWrite>,
}

impl LeaseElector {
    pub(crate) fn new(client: Client, config: LeaderElectionConfig, clock: Arc<dyn Clock>) -> Self {
        let leases = Api::namespaced(client, &config.namespace);
        Self {
            leases,
            config,
            clock,
            observed: None,
            current_lease: None,
            pending_write: None,
        }
    }

    /// Run the continuous renew/acquire loop until shutdown.
    pub(crate) async fn run(
        mut self,
        leader_tx: watch::Sender<Option<Leadership>>,
        mut shutdown: watch::Receiver<bool>,
    ) {
        let timing = LeaseTiming::from_config(&self.config);
        let mut term: Option<watch::Sender<Instant>> = None;
        let mut next_attempt = Instant::now();

        while !*shutdown.borrow() {
            let wake = term
                .as_ref()
                .map_or(next_attempt, |term| next_attempt.min(*term.borrow()));
            tokio::select! {
                biased;
                _ = shutdown.changed() => break,
                () = sleep_until(wake) => {}
            }

            let started = Instant::now();
            if term.as_ref().is_some_and(|term| started >= *term.borrow()) {
                self.revoke(&mut term, &leader_tx);
            }
            let call_deadline = started + timing.api_budget;
            let api_deadline = term
                .as_ref()
                .map_or(call_deadline, |term| call_deadline.min(*term.borrow()));
            let has_active_term = term.is_some();
            let result = tokio::select! {
                biased;
                _ = shutdown.changed() => break,
                result = timeout_at(
                    api_deadline,
                    self.try_claim(timing, api_deadline, has_active_term),
                ) => result,
            };

            let mut active_write_started = None;
            match result {
                Ok(Ok(ClaimOutcome::Acquired {
                    write_started,
                    deadline,
                })) if Instant::now() < deadline => {
                    active_write_started = Some(write_started);
                    let extended = term.as_ref().is_some_and(|term| {
                        term.send_if_modified(|old_deadline| {
                            if Instant::now() >= *old_deadline {
                                return false;
                            }
                            *old_deadline = deadline;
                            true
                        })
                    });
                    if !extended {
                        let (tx, rx) = watch::channel(deadline);
                        term = Some(tx);
                        leader_tx.send_replace(Some(Leadership(rx)));
                        self.log_leadership("acquired leader lease");
                    }
                }
                result => {
                    self.revoke(&mut term, &leader_tx);
                    if let Ok(Err(err)) = result
                        && !is_conflict(&err)
                    {
                        model::log::warn(
                            "gamja-operator",
                            "leader election lease request failed",
                            &[model::log::Field::display("error", &err)],
                        );
                    }
                }
            }

            let now = Instant::now();
            // Schedule from request/write start so response latency cannot accumulate between polls.
            next_attempt = if let Some(write_started) = active_write_started {
                write_started + timing.renew_period
            } else {
                started + timing.follower_period
            };
            if term.is_none()
                && let Some(observed) = &self.observed
                && observed.expires_at > now
            {
                next_attempt = next_attempt.min(observed.expires_at);
            }
        }
        self.revoke(&mut term, &leader_tx);
    }

    fn revoke(
        &mut self,
        term: &mut Option<watch::Sender<Instant>>,
        leader_tx: &watch::Sender<Option<Leadership>>,
    ) {
        self.current_lease = None;
        if term.take().is_some() {
            leader_tx.send_replace(None);
            self.log_leadership("lost leader lease; standing by as follower");
        }
    }

    fn log_leadership(&self, message: &str) {
        model::log::info(
            "gamja-operator",
            message,
            &[
                model::log::Field::str("lease", &self.config.lease_name),
                model::log::Field::str("holder", &self.config.holder_identity),
            ],
        );
    }

    async fn try_claim(
        &mut self,
        timing: LeaseTiming,
        api_deadline: Instant,
        has_active_term: bool,
    ) -> kube::Result<ClaimOutcome> {
        if self
            .pending_write
            .as_ref()
            .is_some_and(|pending| Instant::now() >= pending.deadline)
        {
            self.pending_write = None;
        }

        if has_active_term && let Some(cached) = self.current_lease.take() {
            match self.replace_lease(cached, timing).await {
                Ok(outcome) => return Ok(outcome),
                Err(err) if is_conflict(&err) && Instant::now() < api_deadline => {}
                Err(err) => return Err(err),
            }
        }

        let existing = self.leases.get_opt(&self.config.lease_name).await?;
        let now = Instant::now();
        if now >= api_deadline {
            return Ok(ClaimOutcome::NotLeader);
        }

        if !has_active_term && let Some(pending) = self.pending_write.as_ref() {
            if now >= pending.deadline {
                self.pending_write = None;
            } else if let Some(lease) = existing.as_ref()
                && pending.matches(lease, &self.config.holder_identity)
            {
                let write_started = pending.write_started;
                let deadline = pending.deadline;
                self.pending_write = None;
                self.observed = None;
                self.current_lease = lease
                    .metadata
                    .resource_version
                    .is_some()
                    .then(|| lease.clone());
                return Ok(ClaimOutcome::Acquired {
                    write_started,
                    deadline,
                });
            } else if !pending.still_in_flight(existing.as_ref()) {
                self.pending_write = None;
            }
        }

        // Wall time is recorded for Lease inspection only.
        let now_ts = MicroTime(timestamp_from_ms(self.clock.now_ms()));
        let Some(mut lease) = existing else {
            self.observed = None;
            return self.create_lease(now_ts, timing).await;
        };

        let spec = lease.spec.get_or_insert_with(LeaseSpec::default);
        let holder = spec.holder_identity.as_deref().unwrap_or("");
        // Every replacement must be conditional, including renewal by the current holder.
        let Some(version) = lease.metadata.resource_version.as_deref() else {
            return Ok(ClaimOutcome::NotLeader);
        };
        if !has_active_term {
            // Never extend a Lease without an active local leadership term: even if
            // holder_identity matches this replica (e.g. an unadoptable ambiguous write
            // or a restarted pod), wait for the Lease to expire before acquiring.
            if !holder.is_empty()
                && !self.observed_expired(version, spec.lease_duration_seconds, timing.lease_ttl)
            {
                return Ok(ClaimOutcome::NotLeader);
            }
            if holder != self.config.holder_identity {
                spec.holder_identity = Some(self.config.holder_identity.clone());
                spec.lease_transitions =
                    Some(spec.lease_transitions.unwrap_or(0).saturating_add(1));
            }
            spec.acquire_time = Some(now_ts.clone());
        } else if holder != self.config.holder_identity {
            self.observed_expired(version, spec.lease_duration_seconds, timing.lease_ttl);
            return Ok(ClaimOutcome::NotLeader);
        }

        self.replace_lease_with_time(lease, now_ts, timing).await
    }

    async fn create_lease(
        &mut self,
        now_ts: MicroTime,
        timing: LeaseTiming,
    ) -> kube::Result<ClaimOutcome> {
        let lease = Lease {
            metadata: ObjectMeta {
                name: Some(self.config.lease_name.clone()),
                namespace: Some(self.config.namespace.clone()),
                ..ObjectMeta::default()
            },
            spec: Some(LeaseSpec {
                holder_identity: Some(self.config.holder_identity.clone()),
                lease_duration_seconds: Some(timing.lease_seconds),
                acquire_time: Some(now_ts.clone()),
                renew_time: Some(now_ts),
                lease_transitions: Some(0),
                ..LeaseSpec::default()
            }),
        };
        self.write_lease(lease, timing).await
    }

    async fn replace_lease(
        &mut self,
        lease: Lease,
        timing: LeaseTiming,
    ) -> kube::Result<ClaimOutcome> {
        let now_ts = MicroTime(timestamp_from_ms(self.clock.now_ms()));
        self.replace_lease_with_time(lease, now_ts, timing).await
    }

    async fn replace_lease_with_time(
        &mut self,
        mut lease: Lease,
        now_ts: MicroTime,
        timing: LeaseTiming,
    ) -> kube::Result<ClaimOutcome> {
        if lease.metadata.resource_version.is_none() {
            return Ok(ClaimOutcome::NotLeader);
        }
        let spec = lease.spec.get_or_insert_with(LeaseSpec::default);
        spec.renew_time = Some(now_ts);
        spec.lease_duration_seconds = Some(timing.lease_seconds);
        self.write_lease(lease, timing).await
    }

    async fn write_lease(
        &mut self,
        mut lease: Lease,
        timing: LeaseTiming,
    ) -> kube::Result<ClaimOutcome> {
        // The same holder and timestamps can appear in multiple conditional writes.
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).map_err(|err| kube::Error::Service(err.to_string().into()))?;
        let write_id = model::hex::encode(&nonce);
        lease
            .metadata
            .annotations
            .get_or_insert_with(Default::default)
            .insert(WRITE_ID_ANNOTATION.to_owned(), write_id.clone());

        let prev_resource_version = lease.metadata.resource_version.clone();
        let create = prev_resource_version.is_none();
        let write_started = Instant::now();
        let deadline = write_started + timing.authority_window;
        self.pending_write = Some(PendingWrite {
            prev_resource_version,
            write_id,
            spec: lease.spec.clone(),
            write_started,
            deadline,
        });
        let params = PostParams::default();
        let result = if create {
            self.leases.create(&params, &lease).await
        } else {
            self.leases
                .replace(&self.config.lease_name, &params, &lease)
                .await
        };
        match result {
            Ok(updated) => {
                self.pending_write = None;
                self.observed = None;
                self.current_lease = updated
                    .metadata
                    .resource_version
                    .is_some()
                    .then_some(updated);
                Ok(ClaimOutcome::Acquired {
                    write_started,
                    deadline,
                })
            }
            Err(err) => {
                if is_definitive_rejection(&err) {
                    self.pending_write = None;
                }
                Err(err)
            }
        }
    }

    fn observed_expired(
        &mut self,
        version: &str,
        lease_seconds: Option<i32>,
        fallback: Duration,
    ) -> bool {
        let now = Instant::now();
        if let Some(observed) = &self.observed
            && observed.resource_version == version
        {
            return now >= observed.expires_at;
        }
        let ttl = lease_seconds
            .filter(|seconds| *seconds > 0)
            .map_or(fallback, |seconds| {
                Duration::from_secs(seconds.cast_unsigned().into())
            });
        self.observed = Some(ObservedLease {
            resource_version: version.to_owned(),
            // The write can commit during our GET. Only completion bounds the
            // snapshot across replicas with independent API budgets.
            expires_at: now + ttl,
        });
        false
    }
}

fn is_conflict(err: &kube::Error) -> bool {
    matches!(err, kube::Error::Api(response) if response.code == 409)
}

fn is_definitive_rejection(err: &kube::Error) -> bool {
    matches!(
        err,
        kube::Error::Api(response)
            if (400..500).contains(&response.code) && response.code != 408
    )
}

fn timestamp_from_ms(ms: u64) -> Timestamp {
    let signed = i64::try_from(ms).unwrap_or(i64::MAX);
    Timestamp::from_millisecond(signed).unwrap_or(Timestamp::UNIX_EPOCH)
}

#[cfg(test)]
mod tests;
