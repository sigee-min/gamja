#![forbid(unsafe_code)]
//! Zero-ms Ransomware Entropy Kill-Switch & Immutable WORM Snapshot contracts.

use crate::{
    events::{CloudEvent, EventSeverity},
    serde_defaults::default_true,
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};

/// Canonical CloudEvents 1.0 type emitted when a write burst indicates suspected ransomware encryption.
pub const RANSOMWARE_EVENT: &str = "io.gamja.security.ransomware_suspected";

/// Canonical HTTP 403 message returned when a quarantined principal attempts a write/mutation/STS call.
pub const QUARANTINED_MSG: &str = "principal quarantined by ransomware shield";

/// Reserved `volume::Store` keyspace prefix for fail-closed WORM lock records (`\x82worm_lock/<lock_id>`).
pub const WORM_LOCK_PREFIX: &[u8] = b"\x82worm_lock/";

/// Maximum identifier byte length for WORM locks, snapshots, incidents, and principals.
pub const MAX_SHIELD_ID_BYTES: usize = 128;

/// Maximum text byte length for scope and reason fields.
pub const MAX_SHIELD_TEXT_BYTES: usize = 512;

/// Maximum number of sample keys attached to a [`RansomwareAlertPayload`].
pub const MAX_SHIELD_SAMPLE_KEYS: usize = 16;

/// Maximum number of entries in `exempt_principals` or `exempt_buckets` on [`ShieldPolicy`].
pub const MAX_SHIELD_EXEMPT_ENTRIES: usize = 256;

/// Maximum WORM retention period in seconds (10 years).
pub const MAX_WORM_RETAIN_SECS: u64 = 10 * 365 * 86_400;

/// Maximum sliding-window duration in seconds (24 hours).
pub const MAX_SHIELD_WINDOW_SECS: u64 = 86_400;

const fn default_compression_ratio_floor() -> f64 {
    0.96
}

const fn default_min_burst_ops() -> u32 {
    32
}

const fn default_min_burst_bytes() -> u64 {
    1024 * 1024
}

const fn default_window_secs() -> u64 {
    30
}

const fn default_worm_retain_secs() -> u64 {
    86_400
}

/// Validate a shield identifier (`1..=MAX_SHIELD_ID_BYTES`, non-`.`/`..`, ASCII `[A-Za-z0-9._-:/]`).
pub fn validate_identifier(value: &str, err: &'static str) -> Result<()> {
    crate::validation::validate_identifier_with(value, 1, MAX_SHIELD_ID_BYTES, b":/", err)
}

/// Validate a path-safe shield identifier (`1..=MAX_SHIELD_ID_BYTES`, non-`.`/`..`, ASCII `[A-Za-z0-9._-]`).
pub fn validate_path_safe_id(value: &str, err: &'static str) -> Result<()> {
    crate::validation::validate_identifier(value, MAX_SHIELD_ID_BYTES, err)
}

/// Validate non-empty printable text bounded to `max_bytes` without control characters.
pub fn validate_non_empty_text(value: &str, max_bytes: usize, err: &'static str) -> Result<()> {
    crate::validation::non_empty_trimmed_text(value, max_bytes, err)
}

/// Derive a deterministic, bounded WORM lock ID from a base generation and snapshot ID.
pub fn derive_worm_lock_id(base_generation: u64, snapshot_id: &str) -> String {
    let raw = format!("worm-{base_generation}-{snapshot_id}");
    if raw.len() <= MAX_SHIELD_ID_BYTES {
        raw
    } else {
        raw[..MAX_SHIELD_ID_BYTES].to_owned()
    }
}

/// Configurable policy governing zero-ms ransomware burst detection and automated defense.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShieldPolicy {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_compression_ratio_floor")]
    pub compression_ratio_floor: f64,
    #[serde(default = "default_min_burst_ops")]
    pub min_burst_ops: u32,
    #[serde(default = "default_min_burst_bytes")]
    pub min_burst_bytes: u64,
    #[serde(default = "default_window_secs")]
    pub window_secs: u64,
    #[serde(default = "default_true")]
    pub auto_worm_freeze: bool,
    #[serde(default = "default_true")]
    pub auto_quarantine_principal: bool,
    #[serde(default = "default_worm_retain_secs")]
    pub worm_retain_secs: u64,
    #[serde(default)]
    pub exempt_principals: Vec<String>,
    #[serde(default)]
    pub exempt_buckets: Vec<String>,
}

impl Default for ShieldPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            compression_ratio_floor: default_compression_ratio_floor(),
            min_burst_ops: default_min_burst_ops(),
            min_burst_bytes: default_min_burst_bytes(),
            window_secs: default_window_secs(),
            auto_worm_freeze: true,
            auto_quarantine_principal: true,
            worm_retain_secs: default_worm_retain_secs(),
            exempt_principals: Vec::new(),
            exempt_buckets: Vec::new(),
        }
    }
}

impl ShieldPolicy {
    /// Returns `true` when either `principal` or `bucket` matches an explicit exemption entry.
    pub fn is_exempt(&self, principal: &str, bucket: &str) -> bool {
        self.exempt_principals.iter().any(|p| p == principal)
            || self.exempt_buckets.iter().any(|b| b == bucket)
    }

    /// Validate policy thresholds and bounds.
    pub fn validate(&self) -> Result<()> {
        if !self.compression_ratio_floor.is_finite()
            || self.compression_ratio_floor <= 0.0
            || self.compression_ratio_floor > 1.0
        {
            return Err(Error::InvalidArgument(
                "compression_ratio_floor must be finite within (0.0, 1.0]".into(),
            ));
        }
        if self.min_burst_ops == 0 || self.min_burst_ops > 1_000_000 {
            return Err(Error::InvalidArgument(
                "min_burst_ops must be within 1..=1_000_000".into(),
            ));
        }
        if self.min_burst_bytes == 0 {
            return Err(Error::InvalidArgument(
                "min_burst_bytes must be >= 1".into(),
            ));
        }
        if self.window_secs == 0 || self.window_secs > MAX_SHIELD_WINDOW_SECS {
            return Err(Error::InvalidArgument(
                "window_secs must be within 1..=86400".into(),
            ));
        }
        if self.worm_retain_secs == 0 || self.worm_retain_secs > MAX_WORM_RETAIN_SECS {
            return Err(Error::InvalidArgument(
                "worm_retain_secs must be within 1..=315360000".into(),
            ));
        }
        if self.exempt_principals.len() > MAX_SHIELD_EXEMPT_ENTRIES {
            return Err(Error::InvalidArgument(
                "exempt_principals exceeds max count (256)".into(),
            ));
        }
        for principal in &self.exempt_principals {
            validate_non_empty_text(
                principal,
                MAX_SHIELD_ID_BYTES,
                "invalid exempt_principal in ShieldPolicy",
            )?;
        }
        if self.exempt_buckets.len() > MAX_SHIELD_EXEMPT_ENTRIES {
            return Err(Error::InvalidArgument(
                "exempt_buckets exceeds max count (256)".into(),
            ));
        }
        for bucket in &self.exempt_buckets {
            validate_non_empty_text(bucket, 256, "invalid exempt_bucket in ShieldPolicy")?;
        }
        Ok(())
    }
}

/// Shared target and attribution fields composed across [`WormLockRecord`],
/// `transport::SealWormRequest`, and `pool::backup::SealWormSnapshotReq`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WormLockTarget {
    pub scope: String,
    pub snapshot_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_id: Option<String>,
    pub base_generation: u64,
    pub principal_id: String,
    pub reason: String,
}

impl WormLockTarget {
    /// Validate scope, snapshot ID, optional branch ID, principal ID, and reason bounds.
    pub fn validate(&self) -> Result<()> {
        validate_non_empty_text(&self.scope, MAX_SHIELD_TEXT_BYTES, "invalid worm scope")?;
        validate_path_safe_id(&self.snapshot_id, "invalid worm snapshot_id")?;
        if let Some(branch_id) = &self.branch_id {
            crate::validation::validate_branch_id(branch_id)?;
        }
        validate_non_empty_text(
            &self.principal_id,
            MAX_SHIELD_ID_BYTES,
            "invalid worm principal_id",
        )?;
        validate_non_empty_text(&self.reason, MAX_SHIELD_TEXT_BYTES, "invalid worm reason")?;
        Ok(())
    }
}

/// Fail-closed immutable WORM retention lock pinned over a pre-infection snapshot or branch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "WormLockRecordWire")]
pub struct WormLockRecord {
    pub lock_id: String,
    #[serde(flatten)]
    pub target: WormLockTarget,
    pub retain_until_ms: u64,
    pub sealed_at_ms: u64,
    pub sealed_by: String,
}

#[derive(Deserialize)]
struct WormLockRecordWire {
    lock_id: String,
    #[serde(flatten)]
    target: WormLockTarget,
    retain_until_ms: u64,
    sealed_at_ms: u64,
    sealed_by: String,
    #[serde(flatten)]
    _deny_unknown: crate::validation::RejectUnknownFields,
}

impl From<WormLockRecordWire> for WormLockRecord {
    fn from(w: WormLockRecordWire) -> Self {
        Self {
            lock_id: w.lock_id,
            target: w.target,
            retain_until_ms: w.retain_until_ms,
            sealed_at_ms: w.sealed_at_ms,
            sealed_by: w.sealed_by,
        }
    }
}

impl WormLockRecord {
    /// Returns `true` only when `now_ms` has reached or passed `retain_until_ms`.
    pub const fn can_expire_at(&self, now_ms: u64) -> bool {
        now_ms >= self.retain_until_ms
    }

    /// Validate identifier bounds and retention timestamps.
    pub fn validate(&self) -> Result<()> {
        validate_path_safe_id(&self.lock_id, "invalid worm lock_id")?;
        self.target.validate()?;
        if self.retain_until_ms < self.sealed_at_ms {
            return Err(Error::InvalidArgument(
                "worm retain_until_ms must be >= sealed_at_ms".into(),
            ));
        }
        validate_non_empty_text(
            &self.sealed_by,
            MAX_SHIELD_ID_BYTES,
            "invalid worm sealed_by",
        )?;
        Ok(())
    }
}

/// Shared principal, reason, and optional WORM lock reference composed across
/// [`QuarantinedPrincipal`] and `transport::QuarantineRequest`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuarantineTarget {
    pub principal_id: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worm_lock_id: Option<String>,
}

impl QuarantineTarget {
    /// Validate principal ID, reason, and optional WORM lock ID bounds.
    pub fn validate(&self) -> Result<()> {
        validate_non_empty_text(
            &self.principal_id,
            MAX_SHIELD_ID_BYTES,
            "invalid quarantined principal_id",
        )?;
        validate_non_empty_text(
            &self.reason,
            MAX_SHIELD_TEXT_BYTES,
            "invalid quarantine reason",
        )?;
        if let Some(lock_id) = &self.worm_lock_id {
            validate_path_safe_id(lock_id, "invalid quarantine worm_lock_id")?;
        }
        Ok(())
    }
}

/// Record of an attacker or anomalous principal quarantined by the ransomware shield.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "QuarantinedPrincipalWire")]
pub struct QuarantinedPrincipal {
    #[serde(flatten)]
    pub target: QuarantineTarget,
    pub incident_id: String,
    pub quarantined_at_ms: u64,
    pub quarantined_by: String,
}

#[derive(Deserialize)]
struct QuarantinedPrincipalWire {
    #[serde(flatten)]
    target: QuarantineTarget,
    incident_id: String,
    quarantined_at_ms: u64,
    quarantined_by: String,
    #[serde(flatten)]
    _deny_unknown: crate::validation::RejectUnknownFields,
}

impl From<QuarantinedPrincipalWire> for QuarantinedPrincipal {
    fn from(w: QuarantinedPrincipalWire) -> Self {
        Self {
            target: w.target,
            incident_id: w.incident_id,
            quarantined_at_ms: w.quarantined_at_ms,
            quarantined_by: w.quarantined_by,
        }
    }
}

impl QuarantinedPrincipal {
    /// Validate quarantine record bounds.
    pub fn validate(&self) -> Result<()> {
        self.target.validate()?;
        validate_identifier(&self.incident_id, "invalid quarantine incident_id")?;
        validate_non_empty_text(
            &self.quarantined_by,
            MAX_SHIELD_ID_BYTES,
            "invalid quarantined_by",
        )?;
        Ok(())
    }
}

/// Telemetry alert payload emitted when a principal exhibits a high-entropy incompressible write burst.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RansomwareAlertPayload {
    pub principal_id: String,
    pub bucket: String,
    pub burst_ops: u32,
    pub burst_bytes: u64,
    pub observed_ratio_pct: u32,
    pub window_secs: u64,
    pub pre_infection_generation: u64,
    #[serde(default)]
    pub sample_keys: Vec<String>,
    pub detected_at_ms: u64,
    #[serde(default)]
    pub overwrite_ops: u32,
    #[serde(default)]
    pub delete_ops: u32,
    #[serde(default)]
    pub extension_mutated_ops: u32,
    #[serde(default)]
    pub ransom_note_detected: bool,
}

impl RansomwareAlertPayload {
    /// Returns `true` only when definite destructive ransomware evidence is present:
    /// a ransom note was detected, or extension-mutated writes occurred alongside
    /// destruction of existing objects (`overwrite_ops > 0` or `delete_ops > 0`).
    ///
    /// Normal overwrite bursts (`overwrite_ops > 0`, `delete_ops == 0`,
    /// `extension_mutated_ops == 0`, `!ransom_note_detected`) return `false`.
    pub const fn has_ransomware_signal(&self) -> bool {
        self.ransom_note_detected
            || (self.extension_mutated_ops > 0 && (self.overwrite_ops > 0 || self.delete_ops > 0))
    }

    /// Validate payload bounds.
    pub fn validate(&self) -> Result<()> {
        validate_non_empty_text(
            &self.principal_id,
            MAX_SHIELD_ID_BYTES,
            "invalid alert principal_id",
        )?;
        validate_non_empty_text(&self.bucket, 256, "invalid alert bucket")?;
        if self.burst_ops == 0 {
            return Err(Error::InvalidArgument(
                "alert burst_ops must be >= 1".into(),
            ));
        }
        if self.burst_bytes == 0 {
            return Err(Error::InvalidArgument(
                "alert burst_bytes must be >= 1".into(),
            ));
        }
        if self.observed_ratio_pct > 100 {
            return Err(Error::InvalidArgument(
                "alert observed_ratio_pct must be <= 100".into(),
            ));
        }
        if self.window_secs == 0 || self.window_secs > MAX_SHIELD_WINDOW_SECS {
            return Err(Error::InvalidArgument("invalid alert window_secs".into()));
        }
        if self.sample_keys.len() > MAX_SHIELD_SAMPLE_KEYS {
            return Err(Error::InvalidArgument(
                "alert sample_keys exceeds max count".into(),
            ));
        }
        for key in &self.sample_keys {
            if key.is_empty() || key.len() > 4096 || key.chars().any(char::is_control) {
                return Err(Error::InvalidArgument("invalid sample_key in alert".into()));
            }
        }
        Ok(())
    }

    /// Wrap this payload into a validated CloudEvents 1.0 [`CloudEvent`] (`io.gamja.security.ransomware_suspected`).
    pub fn to_cloud_event(
        &self,
        event_id: impl Into<String>,
        source: impl Into<String>,
    ) -> Result<CloudEvent> {
        self.validate()?;
        let data = serde_json::to_value(self).map_err(|_| {
            Error::InvalidArgument("failed to encode RansomwareAlertPayload".into())
        })?;
        let evt = CloudEvent::new(
            event_id,
            source,
            RANSOMWARE_EVENT,
            self.detected_at_ms,
            self.principal_id.clone(),
            EventSeverity::Critical,
            data,
        );
        evt.validate()?;
        Ok(evt)
    }

    /// Extract and validate a [`RansomwareAlertPayload`] from a [`CloudEvent`].
    pub fn from_cloud_event(event: &CloudEvent) -> Result<Self> {
        event.validate()?;
        if event.event_type != RANSOMWARE_EVENT {
            return Err(Error::InvalidArgument(
                "CloudEvent type is not io.gamja.security.ransomware_suspected".into(),
            ));
        }
        let payload: Self = serde_json::from_value(event.data.clone()).map_err(|_| {
            Error::InvalidArgument("invalid RansomwareAlertPayload in CloudEvent".into())
        })?;
        payload.validate()?;
        Ok(payload)
    }
}

/// Full policy replacement bound to the revision observed by the caller.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShieldPolicyUpdate {
    pub expected_policy_revision: u64,
    pub policy: ShieldPolicy,
}

/// Policy and revision of one successful Raft command.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShieldPolicyReply {
    pub policy_revision: u64,
    pub policy: ShieldPolicy,
}

/// Controller observations carry a revision. Agent-local diagnostics use unit
/// because the detector has no authority to issue controller write tokens.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShieldStatusReply<R = u64> {
    pub policy_revision: R,
    pub policy: ShieldPolicy,
    #[serde(default)]
    pub active_worm_locks: Vec<WormLockRecord>,
    #[serde(default)]
    pub quarantined_principals: Vec<QuarantinedPrincipal>,
    pub suspected_alerts_total: u64,
}

impl ShieldStatusReply {
    /// Validate status reply components.
    pub fn validate(&self) -> Result<()> {
        self.policy.validate()?;
        for lock in &self.active_worm_locks {
            lock.validate()?;
        }
        for principal in &self.quarantined_principals {
            principal.validate()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shield_policy_validation_exemptions_and_defaults() -> Result<()> {
        let mut p = ShieldPolicy::default();
        p.validate()?;
        assert!(p.enabled && (p.compression_ratio_floor - 0.96).abs() < f64::EPSILON);
        assert!(
            p.exempt_principals.is_empty()
                && p.exempt_buckets.is_empty()
                && !p.is_exempt("svc:backup", "backups")
        );

        for bad in [
            ShieldPolicy {
                compression_ratio_floor: 1.05,
                ..Default::default()
            },
            ShieldPolicy {
                compression_ratio_floor: f64::NAN,
                ..Default::default()
            },
            ShieldPolicy {
                min_burst_ops: 0,
                ..Default::default()
            },
            ShieldPolicy {
                exempt_principals: (0..=MAX_SHIELD_EXEMPT_ENTRIES)
                    .map(|i| format!("p-{i}"))
                    .collect(),
                ..Default::default()
            },
            ShieldPolicy {
                exempt_buckets: (0..=MAX_SHIELD_EXEMPT_ENTRIES)
                    .map(|i| format!("b-{i}"))
                    .collect(),
                ..Default::default()
            },
            ShieldPolicy {
                exempt_principals: vec!["   ".into()],
                ..Default::default()
            },
            ShieldPolicy {
                exempt_principals: vec!["user:\nalice".into()],
                ..Default::default()
            },
            ShieldPolicy {
                exempt_principals: vec!["a".repeat(MAX_SHIELD_ID_BYTES + 1)],
                ..Default::default()
            },
            ShieldPolicy {
                exempt_buckets: vec!["".into()],
                ..Default::default()
            },
            ShieldPolicy {
                exempt_buckets: vec!["bucket\x00".into()],
                ..Default::default()
            },
            ShieldPolicy {
                exempt_buckets: vec!["b".repeat(257)],
                ..Default::default()
            },
        ] {
            assert!(bad.validate().is_err());
        }
        ShieldPolicy {
            exempt_principals: (0..MAX_SHIELD_EXEMPT_ENTRIES)
                .map(|i| format!("p-{i}"))
                .collect(),
            exempt_buckets: (0..MAX_SHIELD_EXEMPT_ENTRIES)
                .map(|i| format!("b-{i}"))
                .collect(),
            ..Default::default()
        }
        .validate()?;

        p.exempt_principals = vec!["svc:backup".into(), "user:alice".into()];
        p.exempt_buckets = vec!["backups".into(), "etl-staging".into()];
        p.validate()?;
        for (pr, bk, ok) in [
            ("svc:backup", "other", true),
            ("other", "backups", true),
            ("user:alice", "etl-staging", true),
            ("svc:backup-2", "other", false),
            ("svc", "backup", false),
            ("", "", false),
        ] {
            assert_eq!(p.is_exempt(pr, bk), ok);
        }

        let minimal_policy: ShieldPolicy = serde_json::from_value(serde_json::json!({
            "enabled": true, "compression_ratio_floor": 0.96, "min_burst_ops": 32,
            "min_burst_bytes": 1048576, "window_secs": 30, "auto_worm_freeze": true,
            "auto_quarantine_principal": true, "worm_retain_secs": 86400
        }))
        .map_err(|_| Error::InvalidArgument("policy json decode".into()))?;
        minimal_policy.validate()?;
        assert!(
            minimal_policy.exempt_principals.is_empty() && minimal_policy.exempt_buckets.is_empty()
        );

        let minimal_alert: RansomwareAlertPayload = serde_json::from_value(serde_json::json!({
            "principal_id": "user:alice", "bucket": "docs", "burst_ops": 32,
            "burst_bytes": 2097152, "observed_ratio_pct": 98, "window_secs": 30,
            "pre_infection_generation": 10, "sample_keys": ["report.json"],
            "detected_at_ms": 1700000000000u64
        }))
        .map_err(|_| Error::InvalidArgument("alert json decode".into()))?;
        minimal_alert.validate()?;
        assert_eq!(
            (
                minimal_alert.overwrite_ops,
                minimal_alert.delete_ops,
                minimal_alert.extension_mutated_ops,
                minimal_alert.ransom_note_detected
            ),
            (0, 0, 0, false)
        );
        assert!(!minimal_alert.has_ransomware_signal());
        Ok(())
    }

    #[test]
    fn worm_lock_cloud_event_and_definite_ransomware_boundaries() -> Result<()> {
        let lock = WormLockRecord {
            lock_id: "worm-001".into(),
            target: WormLockTarget {
                scope: "bucket:finance".into(),
                snapshot_id: "pre-attack-snap-1".into(),
                branch_id: Some("recovery/gen-42".into()),
                base_generation: 42,
                principal_id: "user:alice".into(),
                reason: "ransomware suspected".into(),
            },
            retain_until_ms: 2_000_000,
            sealed_at_ms: 1_000_000,
            sealed_by: "native-decision-engine".into(),
        };
        lock.validate()?;
        assert!(
            !lock.can_expire_at(1_999_999)
                && lock.can_expire_at(2_000_000)
                && lock.can_expire_at(2_500_000)
        );
        // Verify flattened wire JSON matches Dashboard Web persisted shape exactly.
        let lock_json = serde_json::to_value(&lock).unwrap();
        assert_eq!(
            lock_json,
            serde_json::json!({
                "lock_id": "worm-001",
                "scope": "bucket:finance",
                "snapshot_id": "pre-attack-snap-1",
                "branch_id": "recovery/gen-42",
                "base_generation": 42,
                "retain_until_ms": 2_000_000,
                "sealed_at_ms": 1_000_000,
                "reason": "ransomware suspected",
                "principal_id": "user:alice",
                "sealed_by": "native-decision-engine"
            })
        );
        assert_eq!(
            serde_json::from_value::<WormLockRecord>(lock_json.clone()).unwrap(),
            lock
        );
        let mut bad_lock_json = lock_json;
        bad_lock_json
            .as_object_mut()
            .unwrap()
            .insert("unknown".into(), serde_json::json!(1));
        assert!(serde_json::from_value::<WormLockRecord>(bad_lock_json).is_err());

        let base = RansomwareAlertPayload {
            principal_id: "user:mallory".into(),
            bucket: "finance".into(),
            burst_ops: 64,
            burst_bytes: 4 * 1024 * 1024,
            observed_ratio_pct: 99,
            window_secs: 30,
            pre_infection_generation: 42,
            sample_keys: vec!["ledger.csv.locked".into()],
            detected_at_ms: 1_000_000,
            overwrite_ops: 0,
            delete_ops: 0,
            extension_mutated_ops: 0,
            ransom_note_detected: false,
        };
        base.validate()?;
        for (ow, del, ext, note, definite) in [
            (0, 0, 0, false, false),
            (64, 0, 0, false, false),
            (0, 64, 0, false, false),
            (32, 32, 0, false, false),
            (0, 0, 16, false, false),
            (0, 16, 16, false, true),
            (16, 0, 16, false, true),
            (0, 0, 0, true, true),
        ] {
            let p = RansomwareAlertPayload {
                overwrite_ops: ow,
                delete_ops: del,
                extension_mutated_ops: ext,
                ransom_note_detected: note,
                ..base.clone()
            };
            assert_eq!(p.has_ransomware_signal(), definite);
        }

        let payload = RansomwareAlertPayload {
            delete_ops: 64,
            extension_mutated_ops: 64,
            ..base
        };
        let evt = payload.to_cloud_event("evt-rw-1", "gamja-pool")?;
        assert_eq!(evt.event_type, RANSOMWARE_EVENT);
        assert_eq!(RansomwareAlertPayload::from_cloud_event(&evt)?, payload);

        let qp = QuarantinedPrincipal {
            target: QuarantineTarget {
                principal_id: "user:mallory".into(),
                reason: "ransomware burst".into(),
                worm_lock_id: Some("worm-001".into()),
            },
            incident_id: "inc-001".into(),
            quarantined_at_ms: 1_000_010,
            quarantined_by: "native-decision-engine".into(),
        };
        let qp_json = serde_json::to_value(&qp).unwrap();
        assert_eq!(
            qp_json,
            serde_json::json!({
                "principal_id": "user:mallory",
                "reason": "ransomware burst",
                "incident_id": "inc-001",
                "worm_lock_id": "worm-001",
                "quarantined_at_ms": 1_000_010,
                "quarantined_by": "native-decision-engine"
            })
        );
        assert_eq!(
            serde_json::from_value::<QuarantinedPrincipal>(qp_json.clone()).unwrap(),
            qp
        );
        let mut bad_qp_json = qp_json;
        bad_qp_json
            .as_object_mut()
            .unwrap()
            .insert("unknown".into(), serde_json::json!(true));
        assert!(serde_json::from_value::<QuarantinedPrincipal>(bad_qp_json).is_err());

        ShieldStatusReply {
            policy_revision: 0_u64,
            policy: ShieldPolicy::default(),
            active_worm_locks: vec![lock],
            quarantined_principals: vec![qp],
            suspected_alerts_total: 1,
        }
        .validate()?;
        Ok(())
    }

    #[test]
    fn shared_shield_validators_enforce_charset_bounds_and_control_chars() {
        assert!(validate_identifier("inc:2026/01-a_b.1", "bad id").is_ok());
        assert!(validate_identifier("", "bad id").is_err());
        assert!(validate_identifier("..", "bad id").is_err());
        assert!(validate_identifier("bad id!", "bad id").is_err());

        assert!(validate_path_safe_id("worm_lock-01.snap", "bad path id").is_ok());
        assert!(validate_path_safe_id("dir/escape", "bad path id").is_err());
        assert!(validate_path_safe_id(".", "bad path id").is_err());

        assert!(validate_non_empty_text("valid reason", 64, "bad text").is_ok());
        assert!(validate_non_empty_text("   ", 64, "bad text").is_err());
        assert!(validate_non_empty_text("line1\nline2", 64, "bad text").is_err());
        assert!(validate_non_empty_text("too long", 4, "bad text").is_err());
    }
}
