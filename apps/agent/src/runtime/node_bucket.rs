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

    /// Internal signed stack owner operation. Absence of a lease selects
    /// authorized read-only receipt lookup, which cannot issue a write.
    pub fn stack_bucket_policy(
        &self,
        scope: &stack::publication::Scope<'_>,
        lease: Option<&stack::engine::Lease>,
        intent: &stack::publication::Intent,
        write: &contracts::containers::ownership::PolicyWrite,
        adapter: &dyn contracts::containers::ownership::BucketPolicy,
    ) -> std::result::Result<Option<stack::engine::PhysicalId>, stack::engine::StateError> {
        let stopped = || stack::engine::StateError::Storage("bucket service stopped".into());
        self.data
            .catalog
            .as_ref()
            .ok_or_else(stopped)?
            .publish_policy(
                self.data.table_router.clone().ok_or_else(stopped)?,
                scope,
                lease,
                intent,
                write,
                adapter,
            )
    }
}
