#![forbid(unsafe_code)]
//! Ransomware Shield & WORM Retention Lock JSON-over-mTLS client methods and DTOs
//! for `gamja-controller:7443/v1/ctrl/ops/shield/*`.

use crate::control::ControllerClient;
use contracts::security_shield::{
    MAX_SHIELD_ID_BYTES, MAX_SHIELD_TEXT_BYTES, MAX_WORM_RETAIN_SECS, QuarantineTarget,
    QuarantinedPrincipal, ShieldPolicyReply, ShieldPolicyUpdate, ShieldStatusReply, WormLockRecord,
    WormLockTarget, validate_identifier, validate_non_empty_text as validate_text,
    validate_path_safe_id,
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};

/// Request payload for `POST /v1/ctrl/ops/shield/worm/seal`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "SealWormRequestWire")]
pub struct SealWormRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock_id: Option<String>,
    #[serde(flatten)]
    pub target: WormLockTarget,
    pub retain_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retain_until_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed_by: Option<String>,
}

#[derive(Deserialize)]
struct SealWormRequestWire {
    #[serde(default)]
    lock_id: Option<String>,
    #[serde(flatten)]
    target: WormLockTarget,
    retain_secs: u64,
    #[serde(default)]
    sealed_at_ms: Option<u64>,
    #[serde(default)]
    retain_until_ms: Option<u64>,
    #[serde(default)]
    sealed_by: Option<String>,
    #[serde(flatten)]
    _deny_unknown: contracts::validation::RejectUnknownFields,
}

impl From<SealWormRequestWire> for SealWormRequest {
    fn from(w: SealWormRequestWire) -> Self {
        Self {
            lock_id: w.lock_id,
            target: w.target,
            retain_secs: w.retain_secs,
            sealed_at_ms: w.sealed_at_ms,
            retain_until_ms: w.retain_until_ms,
            sealed_by: w.sealed_by,
        }
    }
}

impl SealWormRequest {
    pub fn validate(&self) -> Result<()> {
        if let Some(lock_id) = &self.lock_id {
            validate_path_safe_id(lock_id, "invalid worm lock_id")?;
        }
        self.target.validate()?;
        if self.retain_secs == 0 || self.retain_secs > MAX_WORM_RETAIN_SECS {
            return Err(Error::InvalidArgument(
                "worm retain_secs must be within 1..=315360000".into(),
            ));
        }
        if let Some(sealed_by) = &self.sealed_by {
            validate_text(sealed_by, MAX_SHIELD_ID_BYTES, "invalid worm sealed_by")?;
        }
        Ok(())
    }
}

/// Request payload for `POST /v1/ctrl/ops/shield/worm/restore`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreWormRequest {
    pub lock_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl RestoreWormRequest {
    pub fn validate(&self) -> Result<()> {
        validate_path_safe_id(&self.lock_id, "invalid worm lock_id")?;
        if let Some(scope) = &self.target_scope {
            validate_text(scope, MAX_SHIELD_TEXT_BYTES, "invalid restore target_scope")?;
        }
        if let Some(reason) = &self.reason {
            validate_text(reason, MAX_SHIELD_TEXT_BYTES, "invalid restore reason")?;
        }
        Ok(())
    }
}

/// Response payload for `POST /v1/ctrl/ops/shield/worm/restore`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreWormReply {
    pub restored: bool,
    pub lock: WormLockRecord,
    pub target_scope: String,
    pub target_generation: u64,
    pub restored_at_ms: u64,
}

/// Selector payload for `POST /v1/ctrl/ops/shield/worm/delete`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteWormRequest {
    pub lock_id: String,
}

impl DeleteWormRequest {
    pub fn validate(&self) -> Result<()> {
        validate_path_safe_id(&self.lock_id, "invalid worm lock_id")
    }
}

/// Request payload for `POST /v1/ctrl/ops/shield/quarantine`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "QuarantineRequestWire")]
pub struct QuarantineRequest {
    #[serde(flatten)]
    pub target: QuarantineTarget,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incident_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantined_by: Option<String>,
}

#[derive(Deserialize)]
struct QuarantineRequestWire {
    #[serde(flatten)]
    target: QuarantineTarget,
    #[serde(default)]
    incident_id: Option<String>,
    #[serde(default)]
    quarantined_by: Option<String>,
    #[serde(flatten)]
    _deny_unknown: contracts::validation::RejectUnknownFields,
}

impl From<QuarantineRequestWire> for QuarantineRequest {
    fn from(w: QuarantineRequestWire) -> Self {
        Self {
            target: w.target,
            incident_id: w.incident_id,
            quarantined_by: w.quarantined_by,
        }
    }
}

impl QuarantineRequest {
    pub fn validate(&self) -> Result<()> {
        self.target.validate()?;
        if let Some(incident_id) = &self.incident_id {
            validate_identifier(incident_id, "invalid quarantine incident_id")?;
        }
        if let Some(by) = &self.quarantined_by {
            validate_text(by, MAX_SHIELD_ID_BYTES, "invalid quarantined_by")?;
        }
        Ok(())
    }
}

/// Selector payload for `POST /v1/ctrl/ops/shield/unquarantine`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnquarantineRequest {
    pub principal_id: String,
}

impl UnquarantineRequest {
    pub fn validate(&self) -> Result<()> {
        validate_text(
            &self.principal_id,
            MAX_SHIELD_ID_BYTES,
            "invalid quarantined principal_id",
        )
    }
}

/// Response payload for `POST /v1/ctrl/ops/shield/unquarantine`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnquarantineReply {
    pub unquarantined: bool,
    pub principal: QuarantinedPrincipal,
}

impl ControllerClient {
    pub fn shield_status(&self) -> Result<ShieldStatusReply> {
        self.query_json("/v1/ctrl/ops/shield/status", &serde_json::json!({}), None)
    }

    pub fn shield_update_policy(&self, update: &ShieldPolicyUpdate) -> Result<ShieldPolicyReply> {
        update.policy.validate()?;
        self.post_json("/v1/ctrl/ops/shield/policy", update, None)
    }

    pub fn shield_seal_worm(&self, req: &SealWormRequest) -> Result<WormLockRecord> {
        req.validate()?;
        self.post_json("/v1/ctrl/ops/shield/worm/seal", req, None)
    }

    pub fn shield_restore_worm(&self, req: &RestoreWormRequest) -> Result<RestoreWormReply> {
        req.validate()?;
        self.post_json("/v1/ctrl/ops/shield/worm/restore", req, None)
    }

    pub fn shield_quarantine(&self, req: &QuarantineRequest) -> Result<QuarantinedPrincipal> {
        req.validate()?;
        self.post_json("/v1/ctrl/ops/shield/quarantine", req, None)
    }

    pub fn shield_unquarantine(&self, principal_id: &str) -> Result<UnquarantineReply> {
        let req = UnquarantineRequest {
            principal_id: principal_id.to_owned(),
        };
        req.validate()?;
        self.post_json("/v1/ctrl/ops/shield/unquarantine", &req, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_worm_and_quarantine_requests_preserve_flat_wire_json_and_reject_unknown_fields() {
        let seal_raw = serde_json::json!({
            "lock_id": "worm-1",
            "scope": "bucket:finance",
            "snapshot_id": "snap-42",
            "branch_id": "recovery/gen-42",
            "base_generation": 42,
            "retain_secs": 86_400,
            "principal_id": "user:mallory",
            "reason": "ransomware burst",
            "sealed_by": "console"
        });
        let seal: SealWormRequest = serde_json::from_value(seal_raw.clone()).unwrap();
        seal.validate().unwrap();
        assert_eq!(serde_json::to_value(&seal).unwrap(), seal_raw);

        let mut bad_seal = seal_raw;
        bad_seal
            .as_object_mut()
            .unwrap()
            .insert("unknown_field".into(), serde_json::json!(true));
        assert!(serde_json::from_value::<SealWormRequest>(bad_seal).is_err());

        let q_raw = serde_json::json!({
            "principal_id": "user:mallory",
            "reason": "ransomware burst",
            "incident_id": "inc-001",
            "worm_lock_id": "worm-1",
            "quarantined_by": "console"
        });
        let q: QuarantineRequest = serde_json::from_value(q_raw.clone()).unwrap();
        q.validate().unwrap();
        assert_eq!(serde_json::to_value(&q).unwrap(), q_raw);

        let mut bad_q = q_raw;
        bad_q
            .as_object_mut()
            .unwrap()
            .insert("unknown_field".into(), serde_json::json!(1));
        assert!(serde_json::from_value::<QuarantineRequest>(bad_q).is_err());
    }
}
