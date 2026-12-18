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
    /// Signed stack user-table Create may reauthorize from scratch at most once
    /// after a proven sole second-boundary expiry.
    pub async fn publish_stack(
        &self,
        request: SigV4Request<'_>,
        check: AuthzRequest<'_>,
        mut effect: Effect,
    ) -> model::Result<Vec<u8>> {
        use contracts::stack_rpc::mutation::{Action, Kind, ServiceReply};
        let pool = self
            .stack_pool
            .as_ref()
            .ok_or(model::Error::FeatureNotActive)?;
        let first = {
            let mut first_check = check.clone();
            if let Effect::CreateQueue { tags, .. } = &effect {
                first_check.request_tags = tags;
            }
            self.authorize_stack(request, first_check, |_, _| async { Ok(None) })
                .await?
                .into_evaluation()
        };
        let allow_table_create_retry = matches!(&effect, Effect::CreateTable { .. })
            && first.context.kind == Kind::Table
            && first.context.action == Action::Create
            && !contracts::table::is_platform_table_name(&first.context.name);
        if let Effect::CreateTable { spec, .. } = &mut effect {
            spec.ownership = contracts::table::TableOwnership::user(first.account.clone());
        }
        let first_call = ServiceCall {
            evaluation: first,
            effect,
        };
        let reply = pool.publish_stack_resource(&first_call).await?;
        let reply = match reply {
            ServiceReply::SecondBoundaryExpired if allow_table_create_retry => {
                let fresh = self
                    .authorize_stack(request, check, |_, _| async { Ok(None) })
                    .await?
                    .into_evaluation();
                if !same_table_create_intent(&first_call.evaluation, &fresh) {
                    return Err(model::Error::Unauthorized);
                }
                let mut effect = first_call.effect;
                if let Effect::CreateTable { spec, .. } = &mut effect {
                    spec.ownership = contracts::table::TableOwnership::user(fresh.account.clone());
                }
                match pool
                    .publish_stack_resource(&ServiceCall {
                        evaluation: fresh,
                        effect,
                    })
                    .await?
                {
                    ServiceReply::SecondBoundaryExpired => {
                        return Err(model::Error::Unauthorized);
                    }
                    reply => reply,
                }
            }
            ServiceReply::SecondBoundaryExpired => return Err(model::Error::Unauthorized),
            reply => reply,
        };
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

fn same_table_create_intent(
    first: &contracts::stack_rpc::mutation::Evaluated,
    fresh: &contracts::stack_rpc::mutation::Evaluated,
) -> bool {
    first.session == fresh.session
        && first.account == fresh.account
        && first.arn == fresh.arn
        && first.userid == fresh.userid
        && first.region == fresh.region
        && first.context.target == fresh.context.target
        && first.context.kind == fresh.context.kind
        && first.context.logical == fresh.context.logical
        && first.context.name == fresh.context.name
        && first.context.action == fresh.context.action
        && first.context.expected_revision == fresh.context.expected_revision
        && first.context.operation_id == fresh.context.operation_id
        && first.context.dependencies == fresh.context.dependencies
        && first.context.payload == fresh.context.payload
        && first.context.lease == fresh.context.lease
}
