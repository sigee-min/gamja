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

contracts::deny_unknown_flattened! {
    /// Request payload for `POST /v1/ctrl/ops/shield/worm/seal`.
    pub struct SealWormRequest(SealWormRequestWire, "SealWormRequestWire") {
        #[serde(default, skip_serializing_if = "Option::is_none")] @field #[serde(default)] pub lock_id: Option<String>,
        #[serde(flatten)] @field #[serde(flatten)] pub target: WormLockTarget,
        @field pub retain_secs: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")] @field #[serde(default)] pub sealed_at_ms: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")] @field #[serde(default)] pub retain_until_ms: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")] @field #[serde(default)] pub sealed_by: Option<String>,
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

contracts::deny_unknown_flattened! {
    /// Request payload for `POST /v1/ctrl/ops/shield/quarantine`.
    pub struct QuarantineRequest(QuarantineRequestWire, "QuarantineRequestWire") {
        #[serde(flatten)] @field #[serde(flatten)] pub target: QuarantineTarget,
        #[serde(default, skip_serializing_if = "Option::is_none")] @field #[serde(default)] pub incident_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")] @field #[serde(default)] pub quarantined_by: Option<String>,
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
    pub fn shield_update_policy(&self, update: &ShieldPolicyUpdate) -> Result<ShieldPolicyReply> {
        update.policy.validate()?;
        self.call_json(ctrl_route!(OpsShieldPolicy), update, None)
    }
}

ctrl_json_methods! {
    empty shield_status => OpsShieldStatus -> ShieldStatusReply;
    validated shield_seal_worm(SealWormRequest) => OpsShieldWormSeal -> WormLockRecord;
    validated shield_restore_worm(RestoreWormRequest) => OpsShieldWormRestore -> RestoreWormReply;
    validated shield_quarantine(QuarantineRequest) => OpsShieldQuarantine -> QuarantinedPrincipal;
    validated_str shield_unquarantine(principal_id => UnquarantineRequest) => OpsShieldUnquarantine -> UnquarantineReply;
}
