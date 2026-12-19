//! Shared public API service scopes and edge routing signals.

struct ServiceMeta {
    sigv4_name: &'static str,
    /// Accepted `X-Amz-Target` prefix; DynamoDB and vector accept any version.
    target_match_prefix: Option<&'static str>,
    amz_target_prefix: Option<&'static str>,
}

macro_rules! define_services {
    ($( $variant:ident => $sigv4:literal $(, target: $match_prefix:literal $(=> $target_prefix:literal)? )?; )+) => {
        /// Public AWS-compatible API scopes shared by clients and the edge data router.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum ServiceId {
            $( $variant, )+
        }

        const SERVICE_COUNT: usize = [$( stringify!($variant) ),+].len();

        impl ServiceId {
            pub const ALL: [Self; SERVICE_COUNT] = [$( Self::$variant, )+];

            const fn meta(self) -> &'static ServiceMeta {
                match self {
                    $(
                        Self::$variant => &ServiceMeta {
                            sigv4_name: $sigv4,
                            target_match_prefix: define_services!(@opt $( $match_prefix )?),
                            amz_target_prefix: define_services!(@target $( $match_prefix $(=> $target_prefix)? )?),
                        },
                    )+
                }
            }
        }
    };
    (@opt) => { None };
    (@opt $value:literal) => { Some($value) };
    (@target) => { None };
    (@target $match_prefix:literal) => { Some($match_prefix) };
    (@target $match_prefix:literal => $target_prefix:literal) => { Some($target_prefix) };
}

// Declaration order defines `ServiceId::ALL` and `from_amz_target` prefix precedence.
define_services! {
    S3 => "s3";
    Ecr => "ecr", target: "AmazonEC2ContainerRegistry_V20150921.";
    Sqs => "sqs", target: "AmazonSQS.";
    Lambda => "lambda";
    RdsData => "rds-data";
    DynamoDb => "dynamodb", target: "DynamoDB_" => "DynamoDB_20120810.";
    GamjaVector => "gamjavector", target: "GamjaVector_" => "GamjaVector_20260101.";
    Kms => "kms", target: "TrentService.";
    SecretsManager => "secretsmanager", target: "secretsmanager.";
    Sts => "sts";
    Pki => "pki";
    Ssh => "ssh";
    Stack => "stack";
    Branch => "branch";
    Iam => "iam";
    Kvstore => "kvstore";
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
    pub const fn sigv4_name(self) -> &'static str {
        self.meta().sigv4_name
    }

    pub fn from_sigv4(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|service| service.sigv4_name() == name)
    }

    pub fn from_amz_target(target: &str) -> Option<Self> {
        let target = target.trim();
        Self::ALL.into_iter().find(|service| {
            service
                .meta()
                .target_match_prefix
                .is_some_and(|prefix| target.starts_with(prefix))
        })
    }

    /// Construct the current JSON protocol target; path/query protocols return None.
    pub fn amz_target(self, operation: &str) -> Option<String> {
        self.meta()
            .amz_target_prefix
            .map(|prefix| format!("{prefix}{operation}"))
    }
}
