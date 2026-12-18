//! Signed stack requests require a fresh authorization for every publication attempt.
use super::GatewaySigV4Authorizer;
use auth::{
    authz::AuthzRequest,
    sigv4::{
        SigV4Request,
        stack::{StackAllow, StackVerifier},
    },
};
use contracts::stack_rpc::mutation::{Effect, ServiceCall};

impl GatewaySigV4Authorizer {
    /// One forward per live Allow. Any uncertain outcome goes back to
    /// the caller so a retry must repeat the entire signature and IAM check.
    pub async fn publish_stack(
        &self,
        request: SigV4Request<'_>,
        mut check: AuthzRequest<'_>,
        mut effect: Effect,
    ) -> model::Result<Vec<u8>> {
        if let Effect::CreateQueue { tags, .. } = &effect {
            check.request_tags = tags;
        }
        let evaluation = self
            .authorize_stack(request, check, |_, _| async { Ok(None) })
            .await?
            .into_evaluation();
        if let Effect::CreateTable { spec, .. } = &mut effect {
            spec.ownership = contracts::table::TableOwnership::user(evaluation.account.clone());
        }
        let reply = self
            .stack_pool
            .as_ref()
            .ok_or(model::Error::FeatureNotActive)?
            .publish_stack_resource(&ServiceCall { evaluation, effect })
            .await?;
        contracts::stack_rpc::encode(&reply)
    }

    /// Stack dispatch consumes a signed service operation and can never
    /// downgrade to anonymous or cached authorization.
    pub async fn authorize_stack<F>(
        &self,
        request: SigV4Request<'_>,
        check: AuthzRequest<'_>,
        resolve: impl FnOnce(&contracts::authz::Principal, &str) -> F,
    ) -> model::Result<StackAllow>
    where
        F: Future<Output = model::Result<Option<contracts::containers::BucketInstance>>>,
    {
        self.authority
            .as_ref()
            .ok_or(model::Error::Unauthorized)?
            .authorize_stack(request, &self.stack_verifier()?, check, resolve)
            .await
    }

    pub async fn authorize_function_read(
        &self,
        request: SigV4Request<'_>,
        check: AuthzRequest<'_>,
    ) -> model::Result<StackAllow<contracts::stack_rpc::function::Observe>> {
        self.authority
            .as_ref()
            .ok_or(model::Error::Unauthorized)?
            .authorize_function_read(request, &self.stack_verifier()?, check)
            .await
    }

    fn stack_verifier(&self) -> model::Result<StackVerifier<'_>> {
        self.check_sync_freshness()
            .map_err(|_| model::Error::Unauthorized)?;
        let sync_deadline_ms = self.sync_tracker.as_ref().map_or(u64::MAX, |tracker| {
            tracker
                .last_sync_at_ms()
                .saturating_add(tracker.max_staleness_ms())
                .saturating_add(1)
        });
        Ok(StackVerifier {
            region: &self.region,
            services: self.allowed_services,
            max_clock_skew_secs: self.max_clock_skew_secs,
            sync_deadline_ms,
        })
    }
}
