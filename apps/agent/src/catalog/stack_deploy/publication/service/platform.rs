//! Platform resource execution (KV cluster, IAM, Function, and ESM).
use super::{
    super::digest,
    Call,
    transition::{changed, publish_reply, unknown},
};
use contracts::{
    authz::Arn,
    stack_rpc::{
        function::{self as fn_rpc, CodeBinding},
        iam::Target,
        mutation::{Action, Effect, Kind, LiveBinding, ServiceReply},
    },
    table::{
        AttributeValue::{N, S},
        GetItemReq, TablePort,
        platform_specs::{
            FUNCTION_ROW_PAYLOAD_ATTR, auth_policies_spec, function_event_source_mappings_spec,
            function_functions_spec, kvstore_clusters_spec,
        },
    },
};
use model::{ChunkId, Error, Result};
use stack::engine::PhysicalId;

pub(super) fn execute(
    call: &Call<'_>,
    effect: Effect,
    prior: Option<PhysicalId>,
    allow_sb: bool,
) -> Result<ServiceReply> {
    let (c, scope, intent) = (call.ctx, call.scope, call.intent);
    let router = &call.registry.0.router;
    let resolve = |spec| Call::resolve_table(call.registry, spec);
    let binding;
    let cluster = match c.kind {
        Kind::KvCluster => {
            let table_id = resolve(kvstore_clusters_spec())?;
            binding = digest(&(scope.region, &c.target, &c.logical)).map_err(unknown)?;
            Some(kvstore::control::ClusterPublication {
                table: router.as_ref(),
                table_id,
                context: c,
                scope: binding.as_str(),
            })
        }
        _ => None,
    };
    if c.action == Action::Recover {
        let id = prior.ok_or(Error::Unauthorized)?;
        let fn_arn =
            || Arn::function(scope.region, &c.target.account, &c.name, None).to_gamja_arn();
        let load_row = |spec, key, owner_attr: Option<&str>| -> Result<_> {
            let row = router
                .get_item(&GetItemReq {
                    table_id: resolve(spec)?,
                    key,
                    consistent_read: true,
                    projection_expr: None,
                    expr_attr_names: Default::default(),
                })?
                .item
                .ok_or_else(|| Error::conflict("stack entity removed"))?;
            if owner_attr.is_some_and(|attr| row.get(attr) != Some(&S(id.0.clone()))) {
                return Err(changed());
            }
            Ok(row)
        };
        let reply = match c.kind {
            Kind::EventSourceMapping => {
                let Effect::RecoverEsm(uuid) = &effect else {
                    return Err(Error::Unauthorized);
                };
                let source_arn = c.dependencies.get("sourceArn").ok_or(Error::Unauthorized)?;
                let row = load_row(
                    function_event_source_mappings_spec(),
                    fn_rpc::key(&c.target.account, uuid),
                    None,
                )?;
                let p: serde_json::Value = match row.get(FUNCTION_ROW_PAYLOAD_ATTR) {
                    Some(S(raw)) => serde_json::from_str(raw).map_err(|_| Error::Unauthorized)?,
                    _ => return Err(Error::Unauthorized),
                };
                let fn_arn = fn_arn();
                if p["uuid"] != *uuid
                    || p["namespace"] != c.target.account
                    || p["function_name"] != c.name
                    || !p["qualifier"].is_null()
                    || p["event_source_arn"] != *source_arn
                    || p["function_arn"] != fn_arn
                {
                    return Err(changed());
                }
                ServiceReply::Recovered {
                    incarnation: id.0,
                    revision: 1,
                    binding: LiveBinding::EventSourceMapping {
                        source_arn: source_arn.clone(),
                        function_arn: fn_arn,
                    },
                }
            }
            Kind::KvCluster => {
                let revision = cluster.ok_or(Error::Unauthorized)?.recover(&id.0)?;
                ServiceReply::Recovered {
                    incarnation: id.0,
                    revision,
                    binding: LiveBinding::KvCluster {
                        arn: Arn::kvstore_cluster(scope.region, &c.target.account, &c.name)
                            .to_gamja_arn(),
                    },
                }
            }
            Kind::Function | Kind::FunctionCode => {
                let row = load_row(
                    function_functions_spec(),
                    fn_rpc::key(&c.target.account, &c.name),
                    Some("instance_id"),
                )?;
                let Some(S(revision_id)) = row.get("revision_id") else {
                    return Err(Error::Unauthorized);
                };
                let code_sha256 = match c.function_code()? {
                    CodeBinding::Pinned(digest) => Some(digest.to_owned()),
                    CodeBinding::InlineOrAbsent => None,
                    CodeBinding::Inspect => return Err(Error::Unauthorized),
                };
                ServiceReply::RecoveredFunction {
                    code_sha256,
                    incarnation: id.0,
                    arn: fn_arn(),
                    revision_id: revision_id.clone(),
                }
            }
            _ => {
                let target = Target::new(c)?;
                let row = load_row(auth_policies_spec(), target.key(), Some("stack_owner"))?;
                let Some(N(epoch)) = row.get("epoch") else {
                    return Err(Error::Unauthorized);
                };
                ServiceReply::Recovered {
                    incarnation: id.0,
                    revision: epoch.parse().map_err(|_| Error::Unauthorized)?,
                    binding: LiveBinding::Iam { arn: target.arn },
                }
            }
        };
        call.registry
            .replay(scope, call.lease, intent)
            .map_err(unknown)?
            .ok_or(Error::Unauthorized)?;
        call.check_deadline()?;
        return Ok(reply);
    }
    let (id, actions) = match (c.kind, &effect) {
        (Kind::KvCluster, Effect::KvCluster(body)) => {
            if ChunkId::from_bytes(body).0 != c.payload {
                return Err(Error::Unauthorized);
            }
            if let Some(id) = prior {
                return Ok(ServiceReply::Published(id.0));
            }
            let (id, action) = cluster.ok_or(Error::Unauthorized)?.plan(body)?;
            (id, vec![action])
        }
        (Kind::IamRole | Kind::IamPolicy, Effect::Iam(image)) => {
            image.publication(c, &scope.guards, resolve(auth_policies_spec())?)?
        }
        (Kind::Function | Kind::FunctionCode, Effect::Function(image)) => {
            (image.instance.clone(), image.publication(c, resolve)?)
        }
        (Kind::EventSourceMapping, Effect::EventSourceMapping(image)) => (
            image.uuid.clone(),
            image.publication(c, scope.region, resolve)?,
        ),
        _ => return Err(Error::Unauthorized),
    };
    let descriptor = call.descriptor(
        id,
        ChunkId::from_bytes(&contracts::stack_rpc::encode(&effect)?).0,
    );
    publish_reply(call.attempt_table(&descriptor, actions), allow_sb)
}
