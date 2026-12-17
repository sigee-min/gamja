//! 60-second Event Bus Incident Coalescer and Maintenance Conflict Guard.

use contracts::events::{CloudEvent, EventSeverity};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
};

/// Maximum number of active incidents retained in [`IncidentCoalescer`].
pub const MAX_ACTIVE_INCIDENTS: usize = 4_096;
/// Maximum number of unique correlated event IDs stored per [`CoalescedIncident`].
pub const MAX_CORRELATED_EVENT_IDS: usize = 128;
/// Maximum number of unique event types stored per [`CoalescedIncident`].
pub const MAX_EVENT_TYPES: usize = 32;

/// Normalized alert fed into [`IncidentCoalescer`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertEvent {
    pub event_id: String,
    pub cluster: String,
    pub zone: String,
    pub subject: String,
    pub event_type: String,
    pub severity: EventSeverity,
    pub timestamp_ms: u64,
    pub summary: String,
    #[serde(default)]
    pub details: serde_json::Value,
}

impl AlertEvent {
    /// Convert a canonical [`CloudEvent`] into an [`AlertEvent`] with cluster/zone context.
    pub fn from_cloud_event(
        event: &CloudEvent,
        cluster: impl Into<String>,
        zone: impl Into<String>,
    ) -> Self {
        let summary = event
            .data
            .get("summary")
            .and_then(|v| v.as_str())
            .map(str::to_owned)
            .unwrap_or_else(|| format!("{} on {}", event.event_type, event.subject));
        Self {
            event_id: event.id.clone(),
            cluster: cluster.into(),
            zone: zone.into(),
            subject: event.subject.clone(),
            event_type: event.event_type.clone(),
            severity: event.severity,
            timestamp_ms: event.time_ms,
            summary,
            details: event.data.clone(),
        }
    }
}

/// Root ticket representing one coalesced incident across correlated/flapping alerts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoalescedIncident {
    pub incident_id: String,
    pub cluster: String,
    pub zone: String,
    pub subject: String,
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
    pub alert_count: usize,
    pub suppressed_duplicates: usize,
    pub max_severity: EventSeverity,
    pub event_types: Vec<String>,
    pub correlated_event_ids: Vec<String>,
    pub latest_summary: String,
}

/// Outcome of ingesting an alert into [`IncidentCoalescer`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CoalesceDecision {
    NewRoot(CoalescedIncident),
    SuppressedDuplicate {
        incident_id: String,
        alert_count: usize,
        suppressed_duplicates: usize,
    },
}

#[derive(Clone, Debug)]
struct ActiveIncident {
    seq: u64,
    incident: Arc<CoalescedIncident>,
}

/// Groups correlated/flapping alerts on `(cluster, zone, subject)` inside a `window_ms` window.
///
/// Keyed by `Arc<str>` subject so duplicate-alert lookups borrow `&str` with zero key allocations,
/// while bounding active incidents, event types, and correlated event IDs against alert storms.
#[derive(Clone, Debug)]
pub struct IncidentCoalescer {
    window_ms: u64,
    next_seq: u64,
    incidents: HashMap<String, ActiveIncident>,
    active_by_subject: HashMap<Arc<str>, Vec<String>>,
    expiry_order: BTreeMap<(u64, u64), String>,
}

impl IncidentCoalescer {
    pub fn new(window_secs: u64) -> Self {
        Self {
            window_ms: window_secs.max(1).saturating_mul(1000),
            next_seq: 1,
            incidents: HashMap::new(),
            active_by_subject: HashMap::new(),
            expiry_order: BTreeMap::new(),
        }
    }

    pub fn window_ms(&self) -> u64 {
        self.window_ms
    }

    pub fn active_incidents(&self) -> Vec<Arc<CoalescedIncident>> {
        self.expiry_order
            .values()
            .filter_map(|id| {
                self.incidents
                    .get(id)
                    .map(|entry| Arc::clone(&entry.incident))
            })
            .collect()
    }

    pub fn get(&self, incident_id: &str) -> Option<&CoalescedIncident> {
        self.incidents
            .get(incident_id)
            .map(|entry| entry.incident.as_ref())
    }

    /// Ingest an alert, opening a root ticket or suppressing a duplicate within the window.
    pub fn ingest(&mut self, alert: &AlertEvent) -> CoalesceDecision {
        let existing_id = self
            .active_by_subject
            .get(alert.subject.as_str())
            .and_then(|bucket| {
                bucket.iter().find(|id| {
                    self.incidents.get(id.as_str()).is_some_and(|entry| {
                        entry.incident.cluster == alert.cluster && entry.incident.zone == alert.zone
                    })
                })
            })
            .cloned();

        if let Some(id) = existing_id
            && let Some(entry) = self.incidents.get_mut(&id)
        {
            let existing = &mut entry.incident;
            let within_window = alert.timestamp_ms >= existing.first_seen_ms
                && alert.timestamp_ms.saturating_sub(existing.first_seen_ms) <= self.window_ms;
            if within_window {
                let existing = Arc::make_mut(existing);
                existing.last_seen_ms = existing.last_seen_ms.max(alert.timestamp_ms);
                existing.alert_count += 1;
                existing.suppressed_duplicates += 1;
                if alert.severity > existing.max_severity {
                    existing.max_severity = alert.severity;
                }
                if existing.event_types.len() < MAX_EVENT_TYPES
                    && !existing.event_types.contains(&alert.event_type)
                {
                    existing.event_types.push(alert.event_type.clone());
                }
                if existing.correlated_event_ids.len() < MAX_CORRELATED_EVENT_IDS
                    && !existing.correlated_event_ids.contains(&alert.event_id)
                {
                    existing.correlated_event_ids.push(alert.event_id.clone());
                }
                existing.latest_summary.clear();
                existing.latest_summary.push_str(&alert.summary);
                return CoalesceDecision::SuppressedDuplicate {
                    incident_id: existing.incident_id.clone(),
                    alert_count: existing.alert_count,
                    suppressed_duplicates: existing.suppressed_duplicates,
                };
            }
            self.remove_incident_by_id(&id);
        }

        self.prune_expired(alert.timestamp_ms);
        while self.incidents.len() >= MAX_ACTIVE_INCIDENTS {
            let Some((_, oldest_id)) = self.expiry_order.pop_first() else {
                break;
            };
            self.remove_incident_by_id(&oldest_id);
        }

        let seq = self.next_seq;
        let incident = Self::build_incident(&mut self.next_seq, alert);
        let id = incident.incident_id.clone();
        let first_seen_ms = incident.first_seen_ms;
        let subject_key: Arc<str> = Arc::from(alert.subject.as_str());
        self.active_by_subject
            .entry(subject_key)
            .or_default()
            .push(id.clone());
        self.expiry_order.insert((first_seen_ms, seq), id.clone());
        self.incidents.insert(
            id,
            ActiveIncident {
                seq,
                incident: Arc::new(incident.clone()),
            },
        );
        CoalesceDecision::NewRoot(incident)
    }

    fn prune_expired(&mut self, now_ms: u64) {
        let Some(cutoff_exclusive) = now_ms.checked_sub(self.window_ms) else {
            return;
        };
        while let Some((&(first_seen_ms, _), _)) = self.expiry_order.first_key_value() {
            if first_seen_ms < cutoff_exclusive {
                let Some((_, id)) = self.expiry_order.pop_first() else {
                    break;
                };
                self.remove_incident_by_id(&id);
            } else {
                break;
            }
        }
    }

    fn remove_incident_by_id(&mut self, incident_id: &str) {
        if let Some(entry) = self.incidents.remove(incident_id) {
            self.expiry_order
                .remove(&(entry.incident.first_seen_ms, entry.seq));
            if let Some(bucket) = self
                .active_by_subject
                .get_mut(entry.incident.subject.as_str())
            {
                bucket.retain(|id| id != incident_id);
                if bucket.is_empty() {
                    self.active_by_subject
                        .remove(entry.incident.subject.as_str());
                }
            }
        }
    }

    fn build_incident(next_seq: &mut u64, alert: &AlertEvent) -> CoalescedIncident {
        let incident_id = format!("inc-{:06}", *next_seq);
        *next_seq += 1;
        CoalescedIncident {
            incident_id,
            cluster: alert.cluster.clone(),
            zone: alert.zone.clone(),
            subject: alert.subject.clone(),
            first_seen_ms: alert.timestamp_ms,
            last_seen_ms: alert.timestamp_ms,
            alert_count: 1,
            suppressed_duplicates: 0,
            max_severity: alert.severity,
            event_types: vec![alert.event_type.clone()],
            correlated_event_ids: vec![alert.event_id.clone()],
            latest_summary: alert.summary.clone(),
        }
    }
}

/// Categories of planned maintenance that suppress autonomous remediation/failover.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MaintenanceKind {
    Drain,
    RollingUpgrade,
    ScrubWindow,
}

/// Active maintenance window marker tracked by [`MaintenanceConflictGuard`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintenanceMarker {
    pub marker_id: String,
    pub kind: MaintenanceKind,
    pub cluster: String,
    pub zone: Option<String>,
    pub subject: Option<String>,
    pub started_at_ms: u64,
    pub expires_at_ms: Option<u64>,
    pub reason: String,
}

impl MaintenanceMarker {
    pub fn is_active_at(&self, now_ms: u64) -> bool {
        now_ms >= self.started_at_ms && self.expires_at_ms.is_none_or(|exp| now_ms <= exp)
    }

    pub fn matches_scope(&self, cluster: &str, zone: Option<&str>, subject: Option<&str>) -> bool {
        if self.cluster != cluster {
            return false;
        }
        if let Some(m_zone) = self.zone.as_deref()
            && zone != Some(m_zone)
        {
            return false;
        }
        if let Some(m_subject) = self.subject.as_deref()
            && subject != Some(m_subject)
        {
            return false;
        }
        true
    }
}

/// Built off-lock from one controller response. Request order breaks ties
/// when concurrent refreshes observe the same committed controller state.
#[derive(Clone, Debug)]
pub struct ControllerMaintenance {
    version: (u64, u64, u64, std::time::Instant),
    markers: Vec<MaintenanceMarker>,
}

impl ControllerMaintenance {
    pub fn new(
        term: u64,
        revision: u64,
        applied_order: u64,
        requested: std::time::Instant,
        markers: impl IntoIterator<Item = MaintenanceMarker>,
    ) -> Self {
        Self {
            version: (term, revision, applied_order, requested),
            markers: Self::index_markers::<String>(markers, std::hash::RandomState::new()),
        }
    }

    fn index_markers<K: From<String> + Eq + std::hash::Hash>(
        markers: impl IntoIterator<Item = MaintenanceMarker>,
        hasher: impl std::hash::BuildHasher,
    ) -> Vec<MaintenanceMarker> {
        let markers = markers.into_iter();
        let mut positions = HashMap::with_capacity_and_hasher(markers.size_hint().0, hasher);
        let mut batch = Vec::new();
        for marker in markers {
            let pos = *positions
                .entry(K::from(marker.marker_id.clone()))
                .or_insert(batch.len());
            if pos == batch.len() {
                batch.push(marker);
            } else {
                batch[pos] = marker;
            }
        }
        batch
    }
}

/// Guards against autonomous remediation/failover during active planned maintenance.
#[derive(Clone, Debug, Default)]
pub struct MaintenanceConflictGuard {
    local: Vec<MaintenanceMarker>,
    controller: Option<ControllerMaintenance>,
    #[cfg(test)]
    lookups: Arc<std::sync::atomic::AtomicUsize>,
}

impl MaintenanceConflictGuard {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_marker(&mut self, marker: MaintenanceMarker) {
        self.local.retain(|m| m.marker_id != marker.marker_id);
        self.local.push(marker);
    }

    pub fn clear_marker(&mut self, marker_id: &str) -> bool {
        let before = self.local.len();
        self.local.retain(|m| m.marker_id != marker_id);
        self.local.len() != before
    }

    pub fn prune_expired(&mut self, now_ms: u64) {
        self.local
            .retain(|m| m.expires_at_ms.is_none_or(|exp| now_ms <= exp));
    }

    pub fn replace_controller(&mut self, snapshot: ControllerMaintenance) {
        if self
            .controller
            .as_ref()
            .is_none_or(|old| old.version < snapshot.version)
        {
            self.controller = Some(snapshot);
        }
    }

    pub fn in_flight_markers(&self) -> impl Iterator<Item = &MaintenanceMarker> {
        self.local
            .iter()
            .chain(self.controller.iter().flat_map(|s| &s.markers))
    }

    // Local markers describe time windows. A controller snapshot describes
    // current state until superseded, even for alerts delivered out of order.
    fn active_markers(&self, now_ms: u64) -> impl Iterator<Item = &MaintenanceMarker> {
        self.local
            .iter()
            .filter(move |m| m.is_active_at(now_ms))
            .chain(self.controller.iter().flat_map(|s| &s.markers))
    }

    pub(crate) fn active_for_alert(&self, alert: &AlertEvent) -> Option<&MaintenanceMarker> {
        self.active_conflict(
            &alert.cluster,
            Some(&alert.zone),
            Some(&alert.subject),
            alert.timestamp_ms,
        )
    }

    /// Returns the first active maintenance marker matching `(cluster, zone, subject)` at `now_ms`.
    pub fn active_conflict(
        &self,
        cluster: &str,
        zone: Option<&str>,
        subject: Option<&str>,
        now_ms: u64,
    ) -> Option<&MaintenanceMarker> {
        #[cfg(test)]
        self.lookups
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.active_markers(now_ms)
            .find(|m| m.matches_scope(cluster, zone, subject))
    }

    /// Returns `true` if any active marker at `now_ms` conflicts with `scope` and optional `target`.
    pub fn has_conflict_for_action(
        &self,
        scope: crate::policy::MaintenanceScopeKind,
        target: Option<&str>,
        now_ms: u64,
    ) -> bool {
        match scope {
            crate::policy::MaintenanceScopeKind::None => false,
            crate::policy::MaintenanceScopeKind::ClusterWide => {
                self.active_markers(now_ms).next().is_some()
            }
            crate::policy::MaintenanceScopeKind::TargetNode => self
                .active_markers(now_ms)
                .any(|m| m.subject.as_deref().is_none_or(|s| Some(s) == target)),
        }
    }
}
