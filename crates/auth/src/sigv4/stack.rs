//! Per-attempt authorization. Evidence is never
//! reconstructed from the client header or persisted in a creation receipt.
use super::{SigV4Request, canonical::single_header_str, parse_authorization};
use crate::{Authority, authz::AuthzRequest, revocation::load_remote_epoch_raw};
use contracts::{
    authz::{Arn, Principal},
    headers::{STACK_MUTATION, amz},
    shield::{parse_quarantine_revision, quarantine_revision_key},
    stack_rpc::{
        function::Observe as FunctionRead,
        iam::Observe,
        mutation::{Action, EpochGuards, Kind, MutationContext},
    },
    table::{GetItemReq, platform_specs::shield_quarantine_spec},
};
use model::{Error, Result};

pub struct StackAllow<C = MutationContext> {
    context: C,
    session: contracts::stack_rpc::publication::SigningSession,
    caller: Principal,
    region: String,
    instance: Option<contracts::containers::BucketInstance>,
    guards: EpochGuards,
}

impl<C> StackAllow<C> {
    pub fn into_evaluation(self) -> contracts::stack_rpc::mutation::Evaluated<C> {
        contracts::stack_rpc::mutation::Evaluated {
            session: self.session,
            account: self.caller.namespace().to_owned(),
            arn: self.caller.arn().to_owned(),
            userid: self.caller.userid().to_owned(),
            region: self.region,
            context: self.context,
            guards: self.guards,
        }
    }

    pub fn caller(&self) -> &Principal {
        &self.caller
    }
    pub fn region(&self) -> &str {
        &self.region
    }
    pub fn context(&self) -> &C {
        &self.context
    }
    pub fn instance(&self) -> Option<contracts::containers::BucketInstance> {
        self.instance
    }
    pub fn guards(&self) -> &EpochGuards {
        &self.guards
    }
}

fn signed_header<'a>(request: SigV4Request<'a>) -> Result<&'a str> {
    let headers = request.headers;
    let raw = single_header_str(headers, STACK_MUTATION)?.ok_or(Error::Unauthorized)?;
    let auth =
        single_header_str(headers, http::header::AUTHORIZATION)?.ok_or(Error::Unauthorized)?;
    let parsed = parse_authorization(auth)?;
    if !parsed.signed_headers.contains(&STACK_MUTATION)
        || (headers.contains_key(amz::TARGET) && !parsed.signed_headers.contains(&amz::TARGET))
        || single_header_str(headers, amz::CONTENT_SHA256)?
            != Some(super::sha256_hex(request.body).as_str())
    {
        return Err(Error::Unauthorized);
    }
    Ok(raw)
}

/// The one deadline of a stack decision: the ceiling counted from the original
/// `start` sample, cut by every `competing` limit. Only evidence proven not to read
/// the clock lasts a full second. Any other ends with the sampled second, because
/// IAM time conditions are evaluated in whole seconds. Only that whole-second
/// ceiling is renewable: the second value is the limit it must stay strictly below.
fn evidence_deadline(start: u64, time_independent: bool, competing: u64) -> (u64, Option<u64>) {
    let ceiling = if time_independent {
        start.saturating_add(1000)
    } else {
        (start / 1000 + 1).saturating_mul(1000)
    };
    (
        ceiling.min(competing),
        (!time_independent).then_some(competing),
    )
}

fn iam_collection(kind: Kind) -> Result<&'static str> {
    match kind {
        Kind::IamRole => Ok("/auth/v1/authz/roles"),
        Kind::IamPolicy => Ok("/auth/v1/authz/policies"),
        _ => Err(Error::Unauthorized),
    }
}

fn signed_context(request: SigV4Request<'_>) -> Result<MutationContext> {
    let headers = request.headers;
    let context = MutationContext::decode(signed_header(request)?, request.body)?;
    let account = &context.target.account;
    let name = &context.name;
    // Only individual resources are supported.
    // In particular a signed collection GET must never authorize a list.
    let collection = match context.kind {
        Kind::IamRole | Kind::IamPolicy => iam_collection(context.kind)?,
        Kind::Function | Kind::FunctionCode => "/2015-03-31/functions",
        Kind::EventSourceMapping => "/2015-03-31/event-source-mappings",
        Kind::Trigger | Kind::AutoIndex => "",
        Kind::KvCluster => "/v1/kvstore/clusters",
        Kind::RdbRole | Kind::RdbDatabase => "/Execute",
        Kind::Table | Kind::Queue | Kind::Bucket | Kind::BucketPolicy => return Ok(context),
    };
    let item = match context.kind {
        Kind::IamRole | Kind::IamPolicy => format!("{collection}/{account}/{name}"),
        Kind::EventSourceMapping => match &context.action {
            Action::Update(uuid) | Action::Delete(uuid) => format!("{collection}/{uuid}"),
            Action::Recover => {
                let Some(uuid) = request
                    .path
                    .strip_prefix("/2015-03-31/event-source-mappings/")
                else {
                    return Err(Error::Unauthorized);
                };
                if !contracts::stack_rpc::function::valid_esm_uuid(uuid) {
                    return Err(Error::Unauthorized);
                }
                format!("{collection}/{uuid}")
            }
            Action::Create => collection.to_owned(),
            Action::DisableRetain(_) => return Err(Error::Unauthorized),
        },
        _ => format!("{collection}/{name}"),
    };
    let rdb = matches!(context.kind, Kind::RdbRole | Kind::RdbDatabase);
    let (method, path) = match &context.action {
        _ if rdb => ("POST", collection.to_owned()),
        Action::Update(_) if context.kind == Kind::KvCluster => ("PATCH", item),
        Action::Create if matches!(context.kind, Kind::Trigger | Kind::AutoIndex) => ("PUT", item),
        Action::Create => ("POST", collection.to_owned()),
        Action::DisableRetain(_) => ("PUT", item),
        Action::Update(_) => (
            "PUT",
            match context.kind {
                Kind::FunctionCode => format!("{item}/code"),
                Kind::Function => format!("{item}/configuration"),
                _ => item,
            },
        ),
        Action::Delete(_) => ("DELETE", item),
        Action::Recover => ("GET", item),
    };
    if request.method != method
        || request.path != path
        || request.query
            != if context.kind == Kind::Trigger {
                "notification"
            } else if context.kind == Kind::AutoIndex {
                "gamja-auto-index"
            } else {
                ""
            }
        || (!rdb
            && matches!(context.action, Action::Recover | Action::Delete(_))
            && !request.body.is_empty())
        || (rdb && request.body.is_empty())
        || headers.contains_key(http::header::COOKIE)
        || headers.contains_key("x-csrf-token")
        || headers.contains_key(amz::TARGET)
    {
        return Err(Error::Unauthorized);
    }
    Ok(context)
}

/// Service configuration supplied by the trusted gateway. This is never
/// extracted from credential scope or from the mutation header.
pub struct StackVerifier<'a> {
    pub region: &'a str,
    pub services: &'a [&'a str],
    pub max_clock_skew_secs: u64,
    pub sync_deadline_ms: u64,
}

enum Purpose<'a> {
    Publication(&'a MutationContext),
    Observe(&'a Observe),
    Function(&'a FunctionRead),
}

fn verify_read_route(request: SigV4Request<'_>, path: &str) -> Result<()> {
    if request.method != "GET"
        || !request.body.is_empty()
        || !request.query.is_empty()
        || request.path != path
        || request.headers.contains_key(http::header::COOKIE)
        || request.headers.contains_key("x-csrf-token")
        || request.headers.contains_key(amz::TARGET)
    {
        return Err(Error::Unauthorized);
    }
    Ok(())
}

impl Authority {
    /// The gateway supplies the action and ARN derived from the actual route.
    /// Capture all counters *before* resolving the signing session or its role.
    pub async fn authorize_stack<F>(
        &self,
        request: SigV4Request<'_>,
        verifier: &StackVerifier<'_>,
        check: AuthzRequest<'_>,
        resolve: impl FnOnce(&Principal, &str) -> F,
    ) -> Result<StackAllow>
    where
        F: Future<Output = Result<Option<contracts::containers::BucketInstance>>>,
    {
        let context = signed_context(request)?;
        self.verify_bound(request, verifier, check, resolve, context, |c| {
            Purpose::Publication(c)
        })
        .await
    }

    pub async fn authorize_function_read(
        &self,
        request: SigV4Request<'_>,
        verifier: &StackVerifier<'_>,
        check: AuthzRequest<'_>,
    ) -> Result<StackAllow<FunctionRead>> {
        let context = FunctionRead::decode(signed_header(request)?)?;
        verify_read_route(request, &format!("/2015-03-31/functions/{}", context.name))?;
        self.verify_bound(
            request,
            verifier,
            check,
            |_, _| async { Ok(None) },
            context,
            |c| Purpose::Function(c),
        )
        .await
    }

    pub(crate) async fn authorize_iam_read(
        &self,
        request: SigV4Request<'_>,
        verifier: &StackVerifier<'_>,
        check: AuthzRequest<'_>,
    ) -> Result<StackAllow<Observe>> {
        let context = Observe::decode(signed_header(request)?)?;
        let collection = iam_collection(context.kind)?;
        verify_read_route(
            request,
            &format!("{collection}/{}/{}", context.target.account, context.name),
        )?;
        self.verify_bound(
            request,
            verifier,
            check,
            |_, _| async { Ok(None) },
            context,
            |c| Purpose::Observe(c),
        )
        .await
    }

    async fn verify_bound<F, C>(
        &self,
        request: SigV4Request<'_>,
        verifier: &StackVerifier<'_>,
        mut check: AuthzRequest<'_>,
        resolve: impl FnOnce(&Principal, &str) -> F,
        context: C,
        purpose: fn(&C) -> Purpose<'_>,
    ) -> Result<StackAllow<C>>
    where
        F: Future<Output = Result<Option<contracts::containers::BucketInstance>>>,
    {
        let region = verifier.region;
        let (kind, account, name, service, permission, publication) = match purpose(&context) {
            Purpose::Publication(c) => (
                c.kind,
                &c.target.account,
                &c.name,
                c.service().sigv4_name(),
                c.permission()?,
                Some(c),
            ),
            Purpose::Function(c) => (
                Kind::Function,
                &c.target.account,
                &c.name,
                "lambda",
                contracts::iam_actions::lambda::GET_FUNCTION,
                None,
            ),
            Purpose::Observe(c) => (
                c.kind,
                &c.target.account,
                &c.name,
                "iam",
                c.kind.iam_read_permission()?,
                None,
            ),
        };
        if !verifier.services.contains(&service)
            || check.action != permission
            || check.bucket_instance.is_some()
            || check.tag_loader.is_some()
            || !check.resource_tags.is_empty()
            || !check.existing_object_tags.is_empty()
            || check.resource_policy_json.is_some()
            || check.resource_policy_namespace.is_some()
        {
            return Err(Error::Unauthorized);
        }
        // Avoid triggering provisioning through the ordinary auth table
        // resolver during recovery, even when a required table is missing.
        for spec in [
            contracts::table::platform_specs::auth_policies_spec(),
            contracts::table::platform_specs::auth_resource_policies_spec(),
            contracts::table::platform_specs::auth_sessions_spec(),
        ] {
            self.tables
                .resolve_readonly(&spec.name)?
                .ok_or(Error::FeatureNotActive)?;
        }
        let (policy, resource) = self.authz_store.epoch_preimages()?;
        let (rev, raw) = load_remote_epoch_raw(&self.records)?;
        let credentials = raw.map(|_| rev);
        let quarantine = self
            .tables
            .resolve_readonly(&shield_quarantine_spec().name)?
            .ok_or(Error::FeatureNotActive)?;
        let quarantine = self
            .tables
            .tables()
            .get_item(&GetItemReq {
                table_id: quarantine,
                key: quarantine_revision_key(),
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: Default::default(),
            })?
            .item
            .as_ref()
            .map(parse_quarantine_revision)
            .transpose()?;
        let start = self.authorizer.clock().now_ms();
        if start >= verifier.sync_deadline_ms {
            return Err(Error::Unauthorized);
        }
        let (access, session) = self
            .verify_sigv4_session_detailed_with_freshness(
                request,
                region,
                &[service],
                verifier.max_clock_skew_secs,
                start / 1000,
                crate::VerificationFreshness::LiveControlPlane,
            )
            .await
            .map_err(Error::from)?;
        if self
            .check_session_quarantine_live(&access, &session, start / 1000)
            .await?
        {
            return Err(contracts::QuarantineSet::denied_error());
        }
        let caller = session.authz_principal().ok_or(Error::Unauthorized)?;
        if !caller.is_authenticated() || caller.namespace() != account.as_str() {
            return Err(Error::Unauthorized);
        }
        let operator = if session.local_stack_identity() {
            if caller
                .issuer()
                .is_some_and(|iss| !matches!(iss, "local" | "sts" | ""))
            {
                return Err(Error::Unauthorized);
            }
            None
        } else {
            Some(self.stack_workload_epochs(&session).await?)
        };
        let arn = match kind {
            Kind::Bucket | Kind::BucketPolicy | Kind::Trigger | Kind::AutoIndex => {
                Arn::s3_bucket(name)
            }
            Kind::Function | Kind::FunctionCode => {
                Arn::function(region, caller.namespace(), name, None)
            }
            Kind::EventSourceMapping => match &publication.ok_or(Error::Unauthorized)?.action {
                Action::Create => Arn::function(region, caller.namespace(), name, None),
                Action::DisableRetain(_) => return Err(Error::Unauthorized),
                Action::Update(uuid) | Action::Delete(uuid) => {
                    Arn::function_event_source_mapping(region, caller.namespace(), uuid)
                }
                Action::Recover => {
                    let uuid = request
                        .path
                        .strip_prefix("/2015-03-31/event-source-mappings/")
                        .ok_or(Error::Unauthorized)?;
                    Arn::function_event_source_mapping(region, caller.namespace(), uuid)
                }
            },
            Kind::IamRole => Arn::iam_role(caller.namespace(), name),
            Kind::IamPolicy => Arn::iam_policy(caller.namespace(), name),
            Kind::Table => Arn::table(region, caller.namespace(), name),
            Kind::KvCluster => Arn::kvstore_cluster(region, caller.namespace(), name),
            Kind::RdbDatabase | Kind::RdbRole => Arn::rdb_cluster(
                region,
                caller.namespace(),
                publication
                    .ok_or(Error::Unauthorized)?
                    .dependencies
                    .get("cluster")
                    .ok_or(Error::Unauthorized)?,
            ),
            Kind::Queue => Arn::sqs_queue(region, caller.namespace(), name),
        };
        if contracts::authz::parse_arn(check.resource)?.to_gamja_arn() != arn.to_gamja_arn() {
            return Err(Error::Unauthorized);
        }
        // Resolve only after verifying the caller and exact target. IAM and the
        // returned proof must use this same admitted observation.
        check.bucket_instance = resolve(caller, &access).await?;
        match kind {
            Kind::BucketPolicy | Kind::Trigger | Kind::AutoIndex => {
                publication
                    .ok_or(Error::Unauthorized)?
                    .check_bucket_binding(check.bucket_instance.ok_or(Error::Unauthorized)?)?;
            }
            Kind::Bucket => {}
            _ if check.bucket_instance.is_some() => {
                return Err(Error::Unauthorized);
            }
            _ => {}
        }
        // Never interpret an unavailable tag source as an empty tag set:
        // a deny clause may depend on a mutable tag.
        check.tag_loader = Some(&|_| Err(Error::Unauthorized));
        check.inline_policy_json = session.inline_policy_json();
        check.session_policy_json = session.session_policy_json();
        check.email_verified = session.email_verified();
        let (mut time_independent, mut competing) = self
            .authorizer
            .authorize_stack_at(caller, &check, policy, resource, start)?;
        if matches!(kind, Kind::IamRole | Kind::IamPolicy)
            && publication.is_some_and(|c| c.action == Action::Create)
        {
            // Collection POST requires both the ordinary wildcard route permission
            // and the exact signed entity, using the same session and preimages.
            check.resource = "*";
            let (wild_time_independent, wild_competing) = self
                .authorizer
                .authorize_stack_at(caller, &check, policy, resource, start)?;
            time_independent &= wild_time_independent;
            competing = competing.min(wild_competing);
        }
        competing = competing.min(verifier.sync_deadline_ms);
        if operator.is_some() {
            competing = competing.min(
                session
                    .credential
                    .expires_at
                    .ok_or(Error::Unauthorized)?
                    .saturating_mul(1000),
            );
        } else if let Some(expires_at) = session.credential.expires_at {
            competing = competing.min(expires_at.saturating_mul(1000));
        }
        // Zero disables the skew window, as in the signature check itself. The age
        // ceiling can cross its end, which the whole-second ceiling never did.
        if verifier.max_clock_skew_secs > 0 {
            let signed = single_header_str(request.headers, amz::DATE)?
                .and_then(|raw| model::time::parse_amz_date_utc(raw).ok())
                .ok_or(Error::Unauthorized)?;
            competing = competing.min(
                signed
                    .saturating_add(verifier.max_clock_skew_secs)
                    .saturating_add(1)
                    .saturating_mul(1000),
            );
        }
        let (deadline, renewable_before) = evidence_deadline(start, time_independent, competing);
        let guards = EpochGuards::new(policy, resource, credentials, quarantine, deadline)?;
        let allow_second_boundary_reauth = publication.is_some_and(|c| {
            (matches!(kind, Kind::IamRole | Kind::IamPolicy) && c.action != Action::Recover)
                || (kind == Kind::Table
                    && c.action == Action::Create
                    && !contracts::table::is_platform_table_name(name))
        });
        let guards = match renewable_before.filter(|_| allow_second_boundary_reauth) {
            Some(limit) => guards.with_competing_deadline(limit),
            None => guards,
        };
        let guards = match operator {
            None => guards,
            Some((issuer, directory)) => guards.with_operator(issuer, directory)?,
        };
        Ok(StackAllow {
            context,
            session: contracts::stack_rpc::publication::SigningSession::verified(&access)?,
            caller: caller.clone(),
            region: region.to_owned(),
            instance: check.bucket_instance,
            guards,
        })
    }
}

impl Authority {
    async fn stack_workload_epochs(
        &self,
        session: &crate::sts::SigningSession,
    ) -> Result<(String, String)> {
        use contracts::stack_rpc::mutation::{
            DIRECTORY_CONTROL, DIRECTORY_READY, DIRECTORY_REVISION,
        };
        use contracts::table::{
            AttributeValue, KeyScalar, TableKey, platform_specs::idp_directory_spec,
        };
        let (identity, issued_revision, generation) = session.operator_identity()?;
        let active = self.active_external_auth();
        if active
            .oidc
            .as_ref()
            .is_some_and(|p| p.issuer == identity.issuer)
        {
            return Err(Error::Unauthorized);
        }
        let snapshot = self.idp_oidc.cached_or_load()?;
        let revision = snapshot
            .revision
            .as_ref()
            .filter(|r| !r.pending && r.id == issued_revision && active.matches_primary(&r.trust))
            .ok_or(Error::Unauthorized)?;
        let authorized = snapshot.issuers.iter().any(|issuer| {
            issuer.enabled
                && issuer.issuer_url == identity.issuer
                && issuer.operator_bindings.iter().any(|binding| {
                    binding.role_arn == session.role_arn()
                        && binding.subject() == identity.subject
                        && identity.aud.as_slice() == std::slice::from_ref(&binding.audience)
                })
        });
        if !authorized {
            return Err(Error::Unauthorized);
        }
        let table_id = self
            .tables
            .resolve_readonly(&idp_directory_spec().name)?
            .ok_or(Error::Unauthorized)?;
        let read = |sk: &str, attr: &str| -> Result<String> {
            let row = self
                .tables
                .tables()
                .get_item(&GetItemReq {
                    table_id,
                    key: TableKey {
                        pk: KeyScalar::String(DIRECTORY_CONTROL.into()),
                        sk: Some(KeyScalar::String(sk.into())),
                    },
                    consistent_read: true,
                    projection_expr: None,
                    expr_attr_names: Default::default(),
                })?
                .item
                .ok_or(Error::Unauthorized)?;
            match row.get(attr) {
                Some(AttributeValue::S(v)) => Ok(v.clone()),
                _ => Err(Error::Unauthorized),
            }
        };
        // Repeat the live lookup inside the revision window. This also fences
        // insertion of a previously absent match with a different sort key.
        let directory = read(DIRECTORY_REVISION, "payload")?;
        if read(DIRECTORY_READY, "v")? != "1"
            || self
                .scim_enrichment_live(identity)
                .await?
                .is_some_and(|s| !s.allows_sts_generation(generation))
        {
            return Err(Error::Unauthorized);
        }
        Ok((
            serde_json::to_string(revision).map_err(Error::backend)?,
            directory,
        ))
    }
}
