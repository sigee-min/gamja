//! Typed redrive configuration for SQS persistence.

use super::{
    SqsError, SqsResult, canonical_queue_arn, validation::MAX_RECEIVE_COUNT, wire_queue_arn,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedrivePolicy {
    #[serde(rename = "deadLetterTargetArn")]
    pub dead_letter_target_arn: String,
    #[serde(rename = "maxReceiveCount")]
    pub max_receive_count: u32,
}

impl RedrivePolicy {
    pub fn parse_canonical(raw: &str) -> SqsResult<Self> {
        let mut policy: Self = serde_json::from_str(raw)
            .map_err(|_| SqsError::invalid_attr_val("Invalid RedrivePolicy JSON"))?;
        if !(1..=MAX_RECEIVE_COUNT).contains(&policy.max_receive_count) {
            return Err(SqsError::invalid_attr_val(
                "maxReceiveCount must be 1..=1000",
            ));
        }
        policy.dead_letter_target_arn = canonical_queue_arn(&policy.dead_letter_target_arn)?;
        Ok(policy)
    }

    pub fn canonical_json(&self) -> SqsResult<String> {
        serde_json::to_string(self).map_err(|_| SqsError::internal("serialize RedrivePolicy"))
    }

    pub fn wire_json(mut self) -> SqsResult<String> {
        self.dead_letter_target_arn = wire_queue_arn(&self.dead_letter_target_arn)?;
        serde_json::to_string(&self).map_err(|_| SqsError::internal("serialize RedrivePolicy"))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedriveAllowPolicy {
    #[serde(rename = "redrivePermission")]
    pub redrive_permission: String,
    #[serde(rename = "sourceQueueArns", default)]
    pub source_queue_arns: Vec<String>,
}

impl RedriveAllowPolicy {
    pub fn parse_canonical(raw: &str) -> SqsResult<Self> {
        let mut policy: Self = serde_json::from_str(raw)
            .map_err(|_| SqsError::invalid_attr_val("Invalid RedriveAllowPolicy JSON"))?;
        if !matches!(
            policy.redrive_permission.as_str(),
            "allowAll" | "denyAll" | "byQueue"
        ) {
            return Err(SqsError::invalid_attr_val(
                "redrivePermission must be allowAll, denyAll, or byQueue",
            ));
        }
        for source in &mut policy.source_queue_arns {
            *source = canonical_queue_arn(source)?;
        }
        Ok(policy)
    }

    pub fn canonical_json(&self) -> SqsResult<String> {
        serde_json::to_string(self).map_err(|_| SqsError::internal("serialize RedriveAllowPolicy"))
    }

    pub fn wire_json(mut self) -> SqsResult<String> {
        for source in &mut self.source_queue_arns {
            *source = wire_queue_arn(source)?;
        }
        serde_json::to_string(&self).map_err(|_| SqsError::internal("serialize RedriveAllowPolicy"))
    }
}
