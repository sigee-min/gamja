//! AWS Lambda REST-JSON resource-based policy routes (`AddPermission`, `GetPolicy`, `RemovePermission`).

use super::validation::FunctionTarget;
use serde::{Deserialize, Serialize};

/// Parsed Lambda resource-based policy operation.
pub enum PolicyRoute {
    AddPermission {
        target: FunctionTarget,
        request: AddPermissionRequest,
    },
    GetPolicy(FunctionTarget),
    RemovePermission {
        target: FunctionTarget,
        statement_id: String,
        revision_id: Option<String>,
    },
}

impl PolicyRoute {
    pub(super) const fn is_mutation(&self) -> bool {
        matches!(
            self,
            Self::AddPermission { .. } | Self::RemovePermission { .. }
        )
    }
}

/// Wire body for `POST /2015-03-31/functions/{name}/policy`.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub struct AddPermissionRequest {
    pub statement_id: String,
    pub action: String,
    pub principal: String,
    #[serde(default)]
    pub source_arn: Option<String>,
    #[serde(default)]
    pub source_account: Option<String>,
    #[serde(default)]
    pub revision_id: Option<String>,
}

/// Wire response for `POST /2015-03-31/functions/{name}/policy` (`201 Created`).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AddPermissionResponse {
    pub statement: String,
}

/// Wire response for `GET /2015-03-31/functions/{name}/policy` (`200 OK`).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct GetPolicyResponse {
    pub policy: String,
    pub revision_id: String,
}
