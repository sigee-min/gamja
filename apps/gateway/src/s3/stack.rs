//! Live S3 Allow followed by an exact catalog candidate and a pure owner plan.
use auth::{Authority, SigV4Request, authz::AuthzRequest};
use contracts::{
    authz::AuthMethod,
    containers::ownership::{
        BucketOwnership, BucketPolicy, ExistingPolicyTables, OwnerSource, PolicyWrite,
    },
    stack_rpc::{
        bucket::Projection,
        mutation::{Action, Effect, Kind, LiveBinding, ServiceCall, ServiceReply},
    },
};
use gateway_kit::sigv4::GatewaySigV4Authorizer;
use model::{Error, Result};
use std::sync::Arc;

pub(crate) struct StackS3 {
    pub pool: transport::AgentPool,
    pub catalog: Arc<transport::CatalogClient>,
    pub authority: Arc<Authority>,
    pub verifier: GatewaySigV4Authorizer,
    pub quarantine: Arc<contracts::QuarantineSet>,
}

#[async_trait::async_trait]
impl s3::bucket::StackPort for StackS3 {
    async fn publish(
        &self,
        request: SigV4Request<'_>,
        check: AuthzRequest<'_>,
        resolve: s3::bucket::ResolveBucket,
        dispatcher: Option<&dyn s3::notification::FunctionEventDispatcher>,
    ) -> Result<ServiceReply> {
        let allow = self
            .verifier
            .authorize_stack(request, check, |principal, key| {
                let admitted = principal.auth_method() == AuthMethod::SigV4
                    && !self.quarantine.is_quarantined(key)
                    && !principal
                        .quarantine_keys()
                        .iter()
                        .any(|v| self.quarantine.is_quarantined(v));
                async move {
                    if !admitted {
                        return Err(Error::Unauthorized);
                    }
                    resolve.await
                }
            })
            .await?;
        let principal = allow.caller().clone();
        let instance = allow.instance();
        let context = allow.context();
        let recover = context.action == Action::Recover;
        let effect = if recover {
            Effect::Recover
        } else if matches!(context.kind, Kind::AutoIndex | Kind::Trigger) {
            let effect = if context.kind == Kind::Trigger {
                let cfg: s3::notification::BucketNotificationConfig =
                    serde_json::from_slice(request.body)
                        .map_err(|_| Error::invalid_input("notification", "invalid document"))?;
                if serde_json::to_vec(&cfg).map_err(Error::backend)? != request.body {
                    return Err(Error::Unauthorized);
                }
                let auth = self.authority.authorizer().clone();
                let bucket = context.name.clone();
                let owner =
                    tokio::task::spawn_blocking(move || auth.store().get_bucket_owner(&bucket))
                        .await
                        .map_err(Error::backend)??
                        .ok_or(Error::Unauthorized)?;
                if Some(owner.active_instance(&context.name)?) != instance
                    || owner.owner_namespace != principal.namespace()
                {
                    return Err(Error::Unauthorized);
                }
                s3::notification::validate_destinations(
                    dispatcher,
                    &context.name,
                    &owner.owner_namespace,
                    &cfg,
                )
                .await?;
                Effect::Notification(Box::new(cfg))
            } else if matches!(context.action, Action::Delete(_)) {
                Effect::Delete
            } else {
                let input: contracts::auto_rag::PutBucketAutoIndexReq =
                    serde_json::from_slice(request.body).map_err(|_| {
                        Error::InvalidArgument("invalid stack Auto-Index request".into())
                    })?;
                input.validate()?;
                if input.bucket != context.name
                    || (context.retains_index()
                        && input
                            != contracts::stack_rpc::mutation::MutationContext::disable_index(
                                &context.name,
                            ))
                    || serde_json::to_vec(&input).map_err(Error::backend)? != request.body
                {
                    return Err(Error::Unauthorized);
                }
                Effect::AutoIndex(Box::new(input))
            };
            let catalog = self.catalog.clone();
            let name = context.name.clone();
            tokio::task::spawn_blocking(move || {
                catalog.release_cached_admission(contracts::containers::Kind::Bucket, &name)
            })
            .await
            .map_err(Error::backend)??;
            effect
        } else {
            Effect::InspectBucket
        };
        let mut call = ServiceCall {
            evaluation: allow.into_evaluation(),
            effect,
        };
        let reply = self.pool.publish_stack_resource(&call).await?;
        let authorizer = self.authority.authorizer().clone();
        let reply = match reply {
            ServiceReply::Candidate(bucket) if matches!(call.effect, Effect::InspectBucket) => {
                if bucket.name != call.evaluation.context.name {
                    return Err(Error::Unauthorized);
                }
                let document = if call.evaluation.context.kind == Kind::BucketPolicy
                    && !matches!(call.evaluation.context.action, Action::Delete(_))
                {
                    Some(
                        std::str::from_utf8(request.body)
                            .map_err(|_| Error::Unauthorized)?
                            .to_owned(),
                    )
                } else {
                    None
                };
                let tables = self.pool.platform_tables();
                let catalog = self.catalog.clone();
                call = tokio::task::spawn_blocking(move || -> Result<ServiceCall> {
                    let port = tables.tables().clone();
                    let source = OwnerSource {
                        schema: Arc::new(ExistingPolicyTables(
                            tables.directory().ok_or(Error::FeatureNotActive)?.clone(),
                        )),
                        read: Arc::new(move |req| port.get_item(req)),
                    };
                    let c = &call.evaluation.context;
                    let guards = &call.evaluation.guards;
                    let image = match (&c.kind, &c.action) {
                        (Kind::Bucket, Action::Create) => {
                            let (token, action) = s3::bucket::Ownership.activate(
                                source,
                                &bucket,
                                principal.namespace(),
                            )?;
                            Projection::activation(&bucket, token, action, guards)?
                        }
                        // Only a committed receipt may bypass live incarnation checks.
                        (Kind::Bucket, Action::Delete(id))
                            if instance == Some(bucket.bucket_instance()?)
                                && instance.is_some_and(|live| {
                                    live.owner_generation != 0
                                        && live.revision != 0
                                        && live.id() == *id
                                }) =>
                        {
                            let actions = s3::bucket::Ownership.remove(
                                source,
                                &bucket,
                                principal.namespace(),
                            )?;
                            Projection::retirement(&bucket, &actions, guards)?
                        }
                        (Kind::BucketPolicy, _) if instance == Some(bucket.bucket_instance()?) => {
                            let write = PolicyWrite {
                                parent_id: bucket.bucket_instance_id(),
                                expected_revision: c.expected_revision,
                                document,
                            };
                            let plan = s3::bucket::PolicyPublisher {
                                authorizer: &authorizer,
                                inline_policy: None,
                                session_policy: None,
                            }
                            .actions(source, &bucket, &principal, &write)?;
                            Projection::policy(&bucket, plan, guards)?
                        }
                        _ => return Err(Error::Unauthorized),
                    };
                    if instance.is_some() {
                        catalog.release_cached_admission(
                            contracts::containers::Kind::Bucket,
                            &bucket.name,
                        )?;
                    }
                    call.effect = Effect::Bucket(Box::new(image));
                    Ok(call)
                })
                .await
                .map_err(Error::backend)??;
                let reply = self.pool.publish_stack_resource(&call).await?;
                if !matches!(reply, ServiceReply::Published(_)) {
                    return Err(Error::outcome_unknown("unexpected bucket commit reply"));
                }
                self.authority.authorizer().invalidate_cache();
                reply
            }
            ServiceReply::Recovered {
                ref incarnation,
                revision,
                binding: LiveBinding::Bucket { generation },
            } if recover => {
                let live = instance.ok_or(Error::Unauthorized)?;
                if live.id() != *incarnation || live.owner_generation != generation {
                    return Err(Error::Unauthorized);
                }
                let c = call.evaluation.context;
                tokio::task::spawn_blocking(move || -> Result<()> {
                    let store = authorizer.store();
                    let owner = store
                        .get_bucket_owner(&c.name)?
                        .ok_or(Error::Unauthorized)?;
                    if owner.owner_namespace != principal.namespace()
                        || owner.active_instance(&c.name)? != live
                    {
                        return Err(Error::Unauthorized);
                    }
                    if c.kind == Kind::BucketPolicy
                        && !store
                            .resource_policy_for(&c.name, Some(live))?
                            .is_some_and(|row| row.revision == revision)
                    {
                        return Err(Error::Unauthorized);
                    }
                    Ok(())
                })
                .await
                .map_err(Error::backend)??;
                call.evaluation
                    .guards
                    .check_deadline(self.authority.authorizer().clock())?;
                reply
            }
            ServiceReply::BucketNotEmpty
                if matches!(call.evaluation.context.action, Action::Delete(_))
                    && call.evaluation.context.kind == Kind::Bucket =>
            {
                reply
            }
            ServiceReply::Missing if recover => reply,
            ServiceReply::Published(_) if !recover => reply,
            _ => {
                return Err(Error::outcome_unknown(
                    "unexpected bucket publication reply",
                ));
            }
        };
        Ok(reply)
    }
}
