use super::*;

pub const STACK_REGISTRY_TABLE: &str = "_gamja.stack.registry";

pub fn stack_registry_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Stack,
        STACK_REGISTRY_TABLE,
        ("pk", AttributeType::String),
        Some(("sk", AttributeType::String)),
        vec![],
        None,
    )
}
