//! Pre-body SPIFFE peer authorization backed by `contracts::authz::builtin::PEER_POLICIES`.

use super::{
    registry::ExtensionRbacPolicy,
    routes::{RouteRbacPolicy, RpcRoute},
};
use contracts::{
    authz::{
        AuthMethod, AuthenticatedPrincipalSpec, AuthzDoc, EffectiveSet, EffectiveSetInput, NoTrace,
        PolicyKind, Principal, PrincipalKind, RequestContext, builtin, evaluate,
    },
    iam_actions::peer as peer_actions,
};
use hyper::HeaderMap;
use model::{DatasetId, Error, Result};
use pki::{PeerPrincipal, PeerRole};
use std::{collections::BTreeMap, sync::OnceLock};

/// Authentication mode for an mTLS transport server listener (`:7000` / `:7443`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AuthMode {
    /// Universal `:7000` / `:7443` mTLS mode: require verified mTLS peer certificate carrying
    /// a valid SPIFFE `PeerPrincipal` and enforce the full path + role + scope policy.
    #[default]
    MtlsPrincipal,
}

impl AuthMode {
    pub const fn requires_bearer(self) -> bool {
        let _ = self;
        false
    }

    pub const fn enforces_role_rbac(self) -> bool {
        let _ = self;
        true
    }
}

/// Verified route-level scope extracted from HTTP headers prior to reading the body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum AuthorizedScope {
    None,
    Object { scope: String },
    Files { dataset: Option<DatasetId> },
    Catalog { role: Option<PeerRole> },
    BlockAdmin { role: Option<PeerRole> },
    Table { role: Option<PeerRole> },
}

static PEER_EFFECTIVE_SETS: OnceLock<Vec<(&'static str, EffectiveSet)>> = OnceLock::new();

fn peer_effective_sets() -> &'static [(&'static str, EffectiveSet)] {
    PEER_EFFECTIVE_SETS.get_or_init(|| {
        builtin::PEER_POLICIES
            .iter()
            .map(|spec| {
                let policy = builtin::peer_policy_for_role_name(spec.role)
                    .unwrap_or_else(|| panic!("missing builtin peer policy for {}", spec.role));
                let set = EffectiveSet::build(EffectiveSetInput {
                    identity_docs: vec![AuthzDoc {
                        doc_id: format!("builtin-peer-{}", spec.role),
                        authoring_namespace: "root".to_owned(),
                        kind: PolicyKind::Managed,
                        policy,
                    }],
                    ..Default::default()
                })
                .unwrap_or_else(|e| {
                    panic!("invalid builtin peer effective set {}: {e}", spec.role)
                });
                (spec.role, set)
            })
            .collect()
    })
}

fn effective_set_for_role(role: PeerRole) -> Option<&'static EffectiveSet> {
    let role_str = role.as_str();
    peer_effective_sets()
        .iter()
        .find(|(r, _)| *r == role_str)
        .map(|(_, set)| set)
}

fn peer_role_principal(role: PeerRole, node_id: &str) -> Result<Principal> {
    let role_str = role.as_str();
    Principal::authenticated(AuthenticatedPrincipalSpec {
        kind: PrincipalKind::Peer,
        arn: format!("arn:gamja:peer:::{role_str}/{node_id}"),
        namespace: "root".to_owned(),
        userid: format!("{role_str}/{node_id}"),
        role_name: Some(role_str.to_owned()),
        role_session_name: None,
        source_identity: None,
        issuer: None,
        sub: None,
        aud: Vec::new(),
        tags: BTreeMap::new(),
        transitive_tag_keys: Vec::new(),
        claims: BTreeMap::new(),
        auth_method: AuthMethod::PeerMtls,
        expires_at: None,
        revocation_epoch: None,
        scim_active: true,
        access_key_id: None,
        service_account_id: None,
        peer_node_id: Some(node_id.to_owned()),
    })
    .map_err(|_| Error::Unauthorized)
}

/// Enforce `PEER_POLICIES` `peer:PlatformTable{Read,Write}` authorization for `role`
/// targeting `arn:gamja:platform-table:::service/<service>/<table>`.
pub fn authorize_platform_table_peer(
    role: PeerRole,
    service: contracts::table::PlatformService,
    table_name: &str,
    is_write: bool,
) -> Result<()> {
    let action = if is_write {
        peer_actions::PLATFORM_TABLE_WRITE
    } else {
        peer_actions::PLATFORM_TABLE_READ
    };
    let resource = contracts::table::platform_table_arn(service, table_name);
    let principal = peer_role_principal(role, "platform-table")?;
    require_peer_action(&principal, role, action, &resource, None)
}

fn eval_peer_policy(
    principal: &Principal,
    role: PeerRole,
    action: &str,
    resource: &str,
    allow_console_admin: Option<bool>,
) -> bool {
    let Some(effective) = effective_set_for_role(role) else {
        return false;
    };
    let ctx = RequestContext::new(principal, action, resource, 0)
        .with_allow_console_admin(allow_console_admin);
    evaluate(effective, &ctx, &mut NoTrace).is_allow()
}

fn require_peer_action(
    principal: &Principal,
    role: PeerRole,
    action: &str,
    resource: &str,
    allow_console_admin: Option<bool>,
) -> Result<()> {
    if eval_peer_policy(principal, role, action, resource, allow_console_admin) {
        Ok(())
    } else {
        Err(Error::Unauthorized)
    }
}

fn rpc_resource(path: &str) -> String {
    format!("arn:gamja:rpc:::{path}")
}

/// Enforce `PEER_POLICIES` `peer:RpcInvoke` on `arn:gamja:rpc:::{path}` for a verified peer.
pub(crate) fn authorize_peer_rpc_invoke(peer: &PeerPrincipal, path: &str) -> Result<()> {
    let principal = peer_role_principal(peer.role, &peer.node_id)?;
    require_peer_action(
        &principal,
        peer.role,
        peer_actions::RPC_INVOKE,
        &rpc_resource(path),
        None,
    )
}

/// Enforce route authorization and header scope extraction BEFORE reading any request body.
#[cfg(test)]
pub(crate) fn authorize_route(
    path: &str,
    headers: &HeaderMap,
    enforce_role_rbac: bool,
    principal: Option<&PeerPrincipal>,
    allow_console_admin: bool,
) -> Result<AuthorizedScope> {
    let route = super::routes::lookup_by_path(path)
        .ok_or(Error::InvalidArgument("unknown RPC service path".into()))?;
    authorize_resolved_route(
        route,
        headers,
        enforce_role_rbac,
        principal,
        allow_console_admin,
    )
}

/// Enforce the declarative [`RouteRbacPolicy`] on an already-resolved [`RpcRoute`].
pub(crate) fn authorize_resolved_route(
    route: &RpcRoute,
    headers: &HeaderMap,
    enforce_role_rbac: bool,
    principal: Option<&PeerPrincipal>,
    allow_console_admin: bool,
) -> Result<AuthorizedScope> {
    let peer = if enforce_role_rbac {
        Some(principal.ok_or(Error::Unauthorized)?)
    } else {
        None
    };
    let authz = peer
        .map(|p| peer_role_principal(p.role, &p.node_id).map(|ap| (p.role, ap)))
        .transpose()?;

    match route.rbac {
        RouteRbacPolicy::Rpc => {
            if let Some((role, ref ap)) = authz {
                require_peer_action(
                    ap,
                    role,
                    peer_actions::RPC_INVOKE,
                    &rpc_resource(route.path),
                    None,
                )?;
            }
            Ok(AuthorizedScope::None)
        }
        RouteRbacPolicy::BlockAdmin => {
            let role = if let Some((role, ref ap)) = authz {
                require_peer_action(
                    ap,
                    role,
                    peer_actions::BLOCK_ADMIN,
                    &rpc_resource(route.path),
                    None,
                )?;
                Some(role)
            } else {
                None
            };
            Ok(AuthorizedScope::BlockAdmin { role })
        }
        RouteRbacPolicy::Files => {
            if let Some((role, ref ap)) = authz {
                require_peer_action(
                    ap,
                    role,
                    peer_actions::RPC_INVOKE,
                    &rpc_resource(route.path),
                    None,
                )?;
            }
            let dataset = extract_optional_dataset(headers)?;
            Ok(AuthorizedScope::Files { dataset })
        }
        RouteRbacPolicy::Catalog => {
            let role = if let Some((role, ref ap)) = authz {
                require_peer_action(
                    ap,
                    role,
                    peer_actions::RPC_INVOKE,
                    &rpc_resource(route.path),
                    None,
                )?;
                Some(role)
            } else {
                None
            };
            Ok(AuthorizedScope::Catalog { role })
        }
        RouteRbacPolicy::Table | RouteRbacPolicy::PlatformTable => {
            let role = if let Some((role, ref ap)) = authz {
                require_peer_action(
                    ap,
                    role,
                    peer_actions::RPC_INVOKE,
                    &rpc_resource(route.path),
                    None,
                )?;
                Some(role)
            } else {
                None
            };
            Ok(AuthorizedScope::Table { role })
        }
        RouteRbacPolicy::AgentAdmin => {
            if let Some((role, ref ap)) = authz {
                require_peer_action(
                    ap,
                    role,
                    peer_actions::AGENT_ADMIN,
                    &rpc_resource(route.path),
                    Some(allow_console_admin),
                )?;
            }
            Ok(AuthorizedScope::None)
        }
        RouteRbacPolicy::ObjectScope => {
            let scope = extract_object_scope(headers)?;
            if let Some((role, ref ap)) = authz {
                require_peer_action(
                    ap,
                    role,
                    peer_actions::RPC_INVOKE,
                    &rpc_resource(route.path),
                    None,
                )?;
                let scope_res = format!("arn:gamja:object-scope:::{scope}");
                require_peer_action(ap, role, peer_actions::OBJECT_SCOPE, &scope_res, None)?;
            }
            Ok(AuthorizedScope::Object { scope })
        }
    }
}

/// Enforce a dynamic [`ExtensionRbacPolicy`] BEFORE reading any request body.
pub(crate) fn authorize_extension_route(
    policy: &ExtensionRbacPolicy,
    enforce_role_rbac: bool,
    principal: Option<&PeerPrincipal>,
) -> Result<()> {
    if !enforce_role_rbac {
        return Ok(());
    }
    let peer = principal.ok_or(Error::Unauthorized)?;
    match policy {
        ExtensionRbacPolicy::AnyAuthenticatedPeer => Ok(()),
        ExtensionRbacPolicy::Roles(allowed) => {
            if allowed.contains(&peer.role) {
                Ok(())
            } else {
                Err(Error::Unauthorized)
            }
        }
    }
}

pub(crate) fn validate_object_scope(scope: &str) -> Result<()> {
    if scope.is_empty()
        || scope.len() > 64
        || !scope.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b':')
        })
    {
        return Err(Error::InvalidArgument("invalid object scope header".into()));
    }
    Ok(())
}

fn single_header<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>> {
    let mut values = headers.get_all(name).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(Error::InvalidArgument("duplicate RPC scope header".into()));
    }
    let text = first
        .to_str()
        .map_err(|_| Error::InvalidArgument("non-ASCII RPC scope header".into()))?;
    Ok(Some(text))
}

fn extract_object_scope(headers: &HeaderMap) -> Result<String> {
    match single_header(headers, contracts::headers::OBJECT_SCOPE)? {
        Some(scope) => {
            validate_object_scope(scope)?;
            Ok(scope.to_owned())
        }
        None => Ok("user".to_owned()),
    }
}

fn extract_optional_dataset(headers: &HeaderMap) -> Result<Option<DatasetId>> {
    let Some(raw) = single_header(headers, contracts::headers::DATASET)? else {
        return Ok(None);
    };
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::InvalidArgument(
            "invalid x-gamja-dataset header".into(),
        ));
    }
    let id = raw
        .parse::<u64>()
        .map_err(|_| Error::InvalidArgument("invalid x-gamja-dataset header".into()))?;
    Ok(Some(DatasetId(id)))
}

/// Check catalog mutation permission (`CREATE`/`DELETE`) via `PEER_POLICIES`.
pub(crate) fn authorize_catalog_mutation(
    role: Option<PeerRole>,
    kind: contracts::containers::Kind,
) -> Result<()> {
    let Some(role) = role else {
        return Ok(());
    };
    let principal = peer_role_principal(role, "catalog-peer")?;
    let resource = format!("arn:gamja:catalog:::{}", kind.prefix());
    require_peer_action(
        &principal,
        role,
        peer_actions::CATALOG_CREATE,
        &resource,
        None,
    )?;
    require_peer_action(
        &principal,
        role,
        peer_actions::CATALOG_DELETE,
        &resource,
        None,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::containers::Kind as ContainerKind;
    use hyper::header::HeaderValue;

    const ALL_ROLES: [PeerRole; 17] = [
        PeerRole::Agent,
        PeerRole::Controller,
        PeerRole::Console,
        PeerRole::IdVault,
        PeerRole::Autopilot,
        PeerRole::GatewayS3,
        PeerRole::GatewayNfs,
        PeerRole::GatewayTable,
        PeerRole::GatewayRegistry,
        PeerRole::GatewayWebdav,
        PeerRole::GatewaySqs,
        PeerRole::GatewayRdb,
        PeerRole::GatewayFunction,
        PeerRole::GatewayKvstore,
        PeerRole::CsiNode,
        PeerRole::CsiController,
        PeerRole::CliAdmin,
    ];

    fn principal(role: PeerRole) -> PeerPrincipal {
        PeerPrincipal {
            fingerprint: [0u8; 16],
            role,
            node_id: "node-1".into(),
        }
    }

    fn object_headers(scope: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(
            contracts::headers::OBJECT_SCOPE,
            HeaderValue::from_str(scope).unwrap(),
        );
        h
    }

    #[test]
    fn retired_routes_are_rejected_for_all_roles() {
        for role in ALL_ROLES {
            let p = principal(role);
            for path in ["/v1/state", "/v1/control", "/v1/repl/shard/replicate"] {
                let res = authorize_route(path, &HeaderMap::new(), true, Some(&p), false);
                assert!(
                    matches!(res, Err(Error::InvalidArgument(_))),
                    "{path} must be rejected for role={role:?}, got {res:?}"
                );
            }
        }
    }

    #[test]
    fn object_scope_and_catalog_mutation_parity_across_all_roles() {
        let scopes = [
            "user",
            "tenant:s3-parts",
            "protocol:registry",
            "protocol:function",
            "tenant:web-multipart-parts",
            "unknown-scope",
        ];
        for role in ALL_ROLES {
            let p = principal(role);
            for scope in scopes {
                let expected = match role {
                    PeerRole::GatewayS3 => matches!(scope, "user" | "tenant:s3-parts"),
                    PeerRole::GatewayRegistry => scope == "protocol:registry",
                    PeerRole::GatewayFunction => scope == "protocol:function",
                    PeerRole::Console => matches!(
                        scope,
                        "user" | "protocol:registry" | "tenant:web-multipart-parts"
                    ),
                    PeerRole::Agent => scope == "user",
                    _ => false,
                };
                let res =
                    authorize_route("/v1/objects", &object_headers(scope), true, Some(&p), false);
                assert_eq!(
                    res.is_ok(),
                    expected,
                    "object scope mismatch for role={role:?} scope={scope:?}"
                );
            }

            for kind in [ContainerKind::Bucket, ContainerKind::Share] {
                let expected = matches!(role, PeerRole::Console | PeerRole::Controller)
                    || (role == PeerRole::GatewayS3 && kind == ContainerKind::Bucket);
                assert_eq!(
                    authorize_catalog_mutation(Some(role), kind).is_ok(),
                    expected,
                    "catalog mutation mismatch for role={role:?} kind={kind:?}"
                );
            }
        }
    }

    /// Probe tables: one generic table per platform service plus the concrete shield tables, so
    /// any grant widening beyond `_gamja.shield.quarantine` shows up in the snapshot.
    fn platform_table_probes() -> Vec<(contracts::table::PlatformService, String)> {
        use contracts::table::PlatformService;
        let mut probes: Vec<_> = PlatformService::ALL
            .iter()
            .map(|svc| (*svc, format!("_gamja.{}.probe", svc.as_str())))
            .collect();
        probes.push((
            PlatformService::Shield,
            contracts::table::platform_specs::shield_quarantine_spec().name,
        ));
        probes.push((
            PlatformService::Shield,
            contracts::table::platform_specs::shield_events_spec().name,
        ));
        probes
    }

    fn platform_table_snapshot(role: PeerRole) -> String {
        let mut out = Vec::new();
        for (svc, table) in platform_table_probes() {
            let read = authorize_platform_table_peer(role, svc, &table, false).is_ok();
            let write = authorize_platform_table_peer(role, svc, &table, true).is_ok();
            if read || write {
                out.push(format!(
                    "{}/{table}:{}{}",
                    svc.as_str(),
                    if read { "r" } else { "" },
                    if write { "w" } else { "" }
                ));
            }
        }
        out.join(",")
    }

    /// Golden snapshot of every role's effective access to current platform services.
    #[test]
    fn platform_table_effective_sets_match_golden_snapshot() {
        let golden: [(PeerRole, &str); 17] = [
            (
                PeerRole::Agent,
                "idp/_gamja.idp.probe:rw,vault/_gamja.vault.probe:rw,auth/_gamja.auth.probe:rw,s3/_gamja.s3.probe:rw,nfs/_gamja.nfs.probe:rw,registry/_gamja.registry.probe:rw,webdav/_gamja.webdav.probe:rw,shield/_gamja.shield.probe:rw,autopilot/_gamja.autopilot.probe:rw,sqs/_gamja.sqs.probe:rw,rdb/_gamja.rdb.probe:rw,csi/_gamja.csi.probe:rw,console/_gamja.console.probe:rw,function/_gamja.function.probe:rw,kvstore/_gamja.kvstore.probe:rw,table/_gamja.table.probe:rw,branch/_gamja.branch.probe:rw,stack/_gamja.stack.probe:rw,rag/_gamja.rag.probe:rw,system/_gamja.system.probe:rw,shield/_gamja.shield.quarantine:rw,shield/_gamja.shield.events:rw",
            ),
            (
                PeerRole::Controller,
                "idp/_gamja.idp.probe:rw,vault/_gamja.vault.probe:rw,auth/_gamja.auth.probe:rw,s3/_gamja.s3.probe:rw,nfs/_gamja.nfs.probe:rw,registry/_gamja.registry.probe:rw,webdav/_gamja.webdav.probe:rw,shield/_gamja.shield.probe:rw,autopilot/_gamja.autopilot.probe:rw,sqs/_gamja.sqs.probe:rw,rdb/_gamja.rdb.probe:rw,csi/_gamja.csi.probe:rw,console/_gamja.console.probe:rw,function/_gamja.function.probe:rw,kvstore/_gamja.kvstore.probe:rw,table/_gamja.table.probe:rw,branch/_gamja.branch.probe:rw,stack/_gamja.stack.probe:rw,rag/_gamja.rag.probe:rw,system/_gamja.system.probe:rw,shield/_gamja.shield.quarantine:rw,shield/_gamja.shield.events:rw",
            ),
            (
                PeerRole::Console,
                "idp/_gamja.idp.probe:rw,auth/_gamja.auth.probe:rw,s3/_gamja.s3.probe:rw,registry/_gamja.registry.probe:r,console/_gamja.console.probe:rw,shield/_gamja.shield.quarantine:r",
            ),
            (
                PeerRole::IdVault,
                "idp/_gamja.idp.probe:rw,vault/_gamja.vault.probe:rw,auth/_gamja.auth.probe:rw,shield/_gamja.shield.quarantine:r",
            ),
            (PeerRole::Autopilot, "autopilot/_gamja.autopilot.probe:rw"),
            (
                PeerRole::GatewayS3,
                "auth/_gamja.auth.probe:r,s3/_gamja.s3.probe:rw,shield/_gamja.shield.probe:r,shield/_gamja.shield.quarantine:r,shield/_gamja.shield.events:r",
            ),
            (
                PeerRole::GatewayNfs,
                "auth/_gamja.auth.probe:r,nfs/_gamja.nfs.probe:rw,shield/_gamja.shield.probe:r,shield/_gamja.shield.quarantine:r,shield/_gamja.shield.events:r",
            ),
            (
                PeerRole::GatewayTable,
                "auth/_gamja.auth.probe:r,shield/_gamja.shield.probe:r,shield/_gamja.shield.quarantine:r,shield/_gamja.shield.events:r",
            ),
            (
                PeerRole::GatewayRegistry,
                "auth/_gamja.auth.probe:r,registry/_gamja.registry.probe:rw,shield/_gamja.shield.probe:r,shield/_gamja.shield.quarantine:r,shield/_gamja.shield.events:r",
            ),
            (
                PeerRole::GatewayWebdav,
                "auth/_gamja.auth.probe:r,webdav/_gamja.webdav.probe:rw,shield/_gamja.shield.probe:r,shield/_gamja.shield.quarantine:r,shield/_gamja.shield.events:r",
            ),
            (
                PeerRole::GatewaySqs,
                "auth/_gamja.auth.probe:r,shield/_gamja.shield.probe:r,sqs/_gamja.sqs.probe:rw,shield/_gamja.shield.quarantine:r,shield/_gamja.shield.events:r",
            ),
            (
                PeerRole::GatewayRdb,
                "auth/_gamja.auth.probe:r,shield/_gamja.shield.probe:r,rdb/_gamja.rdb.probe:rw,shield/_gamja.shield.quarantine:r,shield/_gamja.shield.events:r",
            ),
            (
                PeerRole::GatewayFunction,
                "auth/_gamja.auth.probe:r,shield/_gamja.shield.probe:r,function/_gamja.function.probe:rw,shield/_gamja.shield.quarantine:r,shield/_gamja.shield.events:r",
            ),
            (
                PeerRole::GatewayKvstore,
                "auth/_gamja.auth.probe:r,shield/_gamja.shield.probe:r,kvstore/_gamja.kvstore.probe:rw,shield/_gamja.shield.quarantine:r,shield/_gamja.shield.events:r",
            ),
            (PeerRole::CsiNode, ""),
            (PeerRole::CsiController, "csi/_gamja.csi.probe:rw"),
            (PeerRole::CliAdmin, ""),
        ];
        assert_eq!(golden.len(), ALL_ROLES.len());
        for (role, expected) in golden {
            assert_eq!(
                platform_table_snapshot(role),
                expected,
                "platform-table effective set drifted for role={role:?}"
            );
        }
    }

    #[test]
    fn console_reads_only_shield_quarantine_and_never_writes_it() {
        use contracts::table::{PlatformService, platform_specs};
        let quarantine = platform_specs::shield_quarantine_spec().name;
        assert!(
            authorize_platform_table_peer(
                PeerRole::Console,
                PlatformService::Shield,
                &quarantine,
                false
            )
            .is_ok()
        );
        assert!(matches!(
            authorize_platform_table_peer(
                PeerRole::Console,
                PlatformService::Shield,
                &quarantine,
                true
            ),
            Err(Error::Unauthorized)
        ));
        for other in [
            platform_specs::shield_events_spec().name,
            "_gamja.shield.probe".to_owned(),
            "_gamja.shield.quarantine_shadow".to_owned(),
        ] {
            for is_write in [false, true] {
                assert!(
                    authorize_platform_table_peer(
                        PeerRole::Console,
                        PlatformService::Shield,
                        &other,
                        is_write
                    )
                    .is_err(),
                    "console must not access {other} (write={is_write})"
                );
            }
        }
        for svc in [
            PlatformService::Vault,
            PlatformService::Nfs,
            PlatformService::Webdav,
            PlatformService::Autopilot,
            PlatformService::Sqs,
            PlatformService::Rdb,
            PlatformService::Csi,
            PlatformService::Function,
            PlatformService::Kvstore,
            PlatformService::Branch,
            PlatformService::System,
        ] {
            let table = format!("_gamja.{}.shield.quarantine", svc.as_str());
            assert!(
                authorize_platform_table_peer(PeerRole::Console, svc, &table, false).is_err(),
                "console must not gain read on {svc:?}"
            );
        }
    }

    #[test]
    fn id_vault_reads_only_shield_quarantine_and_never_writes_it() {
        use contracts::table::{PlatformService, platform_specs};
        let quarantine = platform_specs::shield_quarantine_spec().name;
        assert!(
            authorize_platform_table_peer(
                PeerRole::IdVault,
                PlatformService::Shield,
                &quarantine,
                false
            )
            .is_ok()
        );
        assert!(matches!(
            authorize_platform_table_peer(
                PeerRole::IdVault,
                PlatformService::Shield,
                &quarantine,
                true
            ),
            Err(Error::Unauthorized)
        ));
        for other in [
            platform_specs::shield_events_spec().name,
            "_gamja.shield.probe".to_owned(),
            "_gamja.shield.quarantine_shadow".to_owned(),
        ] {
            for is_write in [false, true] {
                assert!(
                    authorize_platform_table_peer(
                        PeerRole::IdVault,
                        PlatformService::Shield,
                        &other,
                        is_write
                    )
                    .is_err(),
                    "id-vault must not access {other} (write={is_write})"
                );
            }
        }
        for svc in [
            PlatformService::S3,
            PlatformService::Nfs,
            PlatformService::Registry,
            PlatformService::Webdav,
            PlatformService::Autopilot,
            PlatformService::Sqs,
            PlatformService::Rdb,
            PlatformService::Csi,
            PlatformService::Console,
            PlatformService::Function,
            PlatformService::Kvstore,
            PlatformService::Branch,
            PlatformService::System,
        ] {
            let table = format!("_gamja.{}.shield.quarantine", svc.as_str());
            assert!(
                authorize_platform_table_peer(PeerRole::IdVault, svc, &table, false).is_err(),
                "id-vault must not gain read on {svc:?}"
            );
        }
    }
}
