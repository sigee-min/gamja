//! Canonical STS role keys and the independent, presentation-only caller identity spelling.

use super::{
    Issued,
    assume::{build_assumed_role_arn, canonical_session_role_arn},
};
use crate::identity::Identity;
use contracts::authz::{
    Partition, canonical_role_key, format_assumed_role_user_arn, normalize_account_to_namespace,
    parse_arn,
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};

/// The requested partition/account spelling is not a lookup key or an authorization
/// input. Retain it so GetCallerIdentity can reproduce the original wire identity
/// after normalizing the actual role key.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WireRoleStyle {
    partition: String,
    pub(super) account: String,
}

impl Issued {
    pub(crate) fn new(
        identity: Identity,
        role: &str,
        session_name: &str,
        expires: u64,
    ) -> Result<Self> {
        let role_arn = canonical_session_role_arn(role)?;
        let parsed = parse_arn(role)?;
        Ok(Self {
            principal_id: identity.principal(&role_arn),
            identity,
            role_arn,
            wire_role: WireRoleStyle {
                partition: parsed.partition.as_str().to_owned(),
                account: parsed.account,
            },
            session_name: session_name.to_owned(),
            expires,
            revoked: false,
            operator_revision: None,
            inline_policy_json: None,
            session_policy_json: None,
            chain_depth: 0,
            revocation_epoch: None,
            user_revocation_gen: None,
            email_verified: None,
        })
    }

    pub(super) fn validate_role(&self) -> Result<()> {
        if canonical_session_role_arn(&self.role_arn)? != self.role_arn
            || self.principal_id != self.identity.principal(&self.role_arn)
            || Partition::parse(&self.wire_role.partition).is_none()
            || normalize_account_to_namespace(&self.wire_role.account)
                != parse_arn(&self.role_arn)?.namespace
        {
            return Err(Error::Corruption("invalid STS role identity".into()));
        }
        build_assumed_role_arn(&self.role_arn, &self.session_name)?;
        self.wire_caller_arn()?;
        Ok(())
    }

    pub(super) fn wire_caller_arn(&self) -> Result<String> {
        let style = &self.wire_role;
        let (_, role_name) = canonical_role_key(&self.role_arn)?;
        let wire_role = format!(
            "arn:{}:iam::{}:role/{role_name}",
            style.partition, style.account
        );
        format_assumed_role_user_arn(&wire_role, &self.session_name)
    }
}
