//! Route classification and IAM authorization for `/2015-03-31/event-source-mappings`.

use super::{router::ListPage, validation::FunctionTarget};

pub const EVENT_SOURCE_MAPPINGS_PREFIX: &str = "/2015-03-31/event-source-mappings";

/// Parsed Event Source Mapping route.
pub enum EsmRoute {
    Create {
        source_arn: String,
        target: FunctionTarget,
        request: super::esm_types::CreateEventSourceMappingRequest,
    },
    Get(String),
    Update {
        uuid: String,
        target: Option<FunctionTarget>,
        request: super::esm_types::UpdateEventSourceMappingRequest,
    },
    Delete(String),
    List(EsmListFilter),
}

impl EsmRoute {
    pub const fn is_mutation(&self) -> bool {
        matches!(
            self,
            Self::Create { .. } | Self::Update { .. } | Self::Delete(_)
        )
    }
}

/// Parsed filter & pagination options for `ListEventSourceMappings`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EsmListFilter {
    pub event_source_arn: Option<String>,
    pub function_target: Option<FunctionTarget>,
    pub page: ListPage<String>,
}
