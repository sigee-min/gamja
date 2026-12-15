//! Shared public API service scopes and edge routing signals.

/// Public AWS-compatible API scopes shared by clients and the edge data router.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ServiceId {
    S3,
    Ecr,
    Sqs,
    Lambda,
    RdsData,
    DynamoDb,
    GamjaVector,
    Kms,
    SecretsManager,
    Sts,
    Pki,
    Ssh,
    Stack,
    Branch,
    Iam,
    Kvstore,
}

pub const BRANCH_PATH: &str = "/branch/v1";

pub fn is_branch_path(path: &str) -> bool {
    path.strip_prefix(BRANCH_PATH)
        .and_then(|s| s.strip_prefix('/'))
        .is_some_and(|s| crate::request_id::Ulid::parse_strict(s).is_ok())
}

pub const STACK_PATH: &str = "/stack/v1";

/// A fresh signed path component distinguishes identical calls in the same second.
pub fn is_stack_path(path: &str) -> bool {
    path == STACK_PATH
        || path
            .strip_prefix(STACK_PATH)
            .and_then(|s| s.strip_prefix('/'))
            .is_some_and(|s| crate::request_id::Ulid::parse_strict(s).is_ok())
}

pub const STS_PATH: &str = "/sts";

impl ServiceId {
    pub const ALL: [Self; 16] = [
        Self::S3,
        Self::Ecr,
        Self::Sqs,
        Self::Lambda,
        Self::RdsData,
        Self::DynamoDb,
        Self::GamjaVector,
        Self::Kms,
        Self::SecretsManager,
        Self::Sts,
        Self::Pki,
        Self::Ssh,
        Self::Stack,
        Self::Branch,
        Self::Iam,
        Self::Kvstore,
    ];

    pub const fn sigv4_name(self) -> &'static str {
        match self {
            Self::S3 => "s3",
            Self::Ecr => "ecr",
            Self::Sqs => "sqs",
            Self::Lambda => "lambda",
            Self::RdsData => "rds-data",
            Self::DynamoDb => "dynamodb",
            Self::GamjaVector => "gamjavector",
            Self::Kms => "kms",
            Self::SecretsManager => "secretsmanager",
            Self::Sts => "sts",
            Self::Pki => "pki",
            Self::Ssh => "ssh",
            Self::Stack => "stack",
            Self::Branch => "branch",
            Self::Iam => "iam",
            Self::Kvstore => "kvstore",
        }
    }

    pub fn from_sigv4(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|service| service.sigv4_name() == name)
    }

    /// The edge accepts versioned DynamoDB and vector prefixes, rather than
    /// limiting protocol clients to a single version.
    const fn target_match_prefix(self) -> Option<&'static str> {
        match self {
            Self::Ecr => Some("AmazonEC2ContainerRegistry_V20150921."),
            Self::Sqs => Some("AmazonSQS."),
            Self::DynamoDb => Some("DynamoDB_"),
            Self::GamjaVector => Some("GamjaVector_"),
            Self::Kms => Some("TrentService."),
            Self::SecretsManager => Some("secretsmanager."),
            _ => None,
        }
    }

    pub fn from_amz_target(target: &str) -> Option<Self> {
        let target = target.trim();
        Self::ALL.into_iter().find(|service| {
            service
                .target_match_prefix()
                .is_some_and(|prefix| target.starts_with(prefix))
        })
    }

    /// Construct the current JSON protocol target; path/query protocols return None.
    pub fn amz_target(self, operation: &str) -> Option<String> {
        let prefix = match self {
            Self::DynamoDb => "DynamoDB_20120810.",
            Self::GamjaVector => "GamjaVector_20260101.",
            other => other.target_match_prefix()?,
        };
        Some(format!("{prefix}{operation}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_service_scope_and_target_round_trip() {
        for service in ServiceId::ALL {
            assert_eq!(ServiceId::from_sigv4(service.sigv4_name()), Some(service));
            if let Some(target) = service.amz_target("Operation") {
                assert_eq!(ServiceId::from_amz_target(&target), Some(service));
            }
        }
        assert_eq!(
            ServiceId::from_amz_target("DynamoDB_20120810.ListTables"),
            Some(ServiceId::DynamoDb)
        );
        assert_eq!(
            ServiceId::from_amz_target("GamjaVector_20250101.HybridSearch"),
            Some(ServiceId::GamjaVector)
        );
        assert_eq!(ServiceId::from_sigv4("unknown"), None);
        assert_eq!(ServiceId::from_amz_target("Unknown.Operation"), None);
    }
}
