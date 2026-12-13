use super::AgentNode;
impl AgentNode {
    /// Trusted stack owner composition only. The caller checks ordinary
    /// bucket permissions on every invocation, including receipt replay.
    pub fn publish_stack_bucket(
        &self,
        scope: &stack::publication::Scope<'_>,
        lease: &stack::engine::Lease,
        intent: &stack::publication::Intent,
        ownership: &dyn contracts::containers::ownership::BucketOwnership,
    ) -> std::result::Result<stack::engine::PhysicalId, stack::engine::StateError> {
        let stopped = || stack::engine::StateError::Storage("bucket service stopped".into());
        self.data
            .catalog
            .as_ref()
            .ok_or_else(stopped)?
            .publish_bucket(
                self.data.table_router.clone().ok_or_else(stopped)?,
                scope,
                lease,
                intent,
                ownership,
            )
    }
}
