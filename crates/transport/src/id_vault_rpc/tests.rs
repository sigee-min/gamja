use super::*;
use crate::rpc::http_json::decode_domain_error;
use model::ErrorKind;
use parking_lot::Mutex;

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
    PeerRole::CsiNode,
    PeerRole::CsiController,
    PeerRole::CliAdmin,
    PeerRole::Edge,
];

fn peer(role: PeerRole) -> PeerPrincipal {
    PeerPrincipal {
        fingerprint: [7u8; 16],
        role,
        node_id: "node-1".into(),
    }
}

#[test]
fn route_role_table_matches_peer_policies_for_every_role() {
    let mut paths = std::collections::HashSet::new();
    for rpc in IdVaultRpc::ALL {
        assert!(rpc.path().starts_with(PATH_PREFIX) && is_rpc_path(rpc.path()));
        assert!(paths.insert(rpc.path()), "duplicate path {}", rpc.path());
        assert_eq!(IdVaultRpc::from_path(rpc.path()), Some(rpc));
        assert!(!rpc.peer_roles().is_empty());
        for role in ALL_ROLES {
            let policy_allows = authorize(rpc.path(), Some(&peer(role))).is_ok();
            assert_eq!(
                policy_allows,
                rpc.peer_roles().contains(&role),
                "{rpc:?}: PEER_POLICIES and the route-role table disagree for {role}"
            );
        }
    }
    assert_eq!(
        admitted_peer_roles(),
        vec![
            PeerRole::GatewayFunction,
            PeerRole::Agent,
            PeerRole::GatewayRegistry,
            PeerRole::GatewayWebdav
        ]
    );
}

#[test]
fn non_allowed_roles_and_anonymous_peers_are_denied_on_every_route() {
    for rpc in IdVaultRpc::ALL {
        assert!(matches!(
            authorize(rpc.path(), None),
            Err(Error::Unauthorized)
        ));
        for role in ALL_ROLES
            .into_iter()
            .filter(|role| !rpc.peer_roles().contains(role))
        {
            assert!(
                matches!(
                    authorize(rpc.path(), Some(&peer(role))),
                    Err(Error::Unauthorized)
                ),
                "{rpc:?} must deny {role}"
            );
        }
        let role = rpc.peer_roles()[0];
        let ok = authorize(rpc.path(), Some(&peer(role))).unwrap();
        assert_eq!(ok.rpc(), rpc);
        assert_eq!(ok.caller().role, role);
    }
    let unknown = format!("{PATH_PREFIX}sts/unknown");
    assert!(is_rpc_path(&unknown));
    assert!(matches!(
        authorize(&unknown, Some(&peer(PeerRole::GatewayFunction))),
        Err(Error::NotFound)
    ));
    assert!(!is_rpc_path("/v1/sys/seal-status"));
}

#[test]
fn web_identity_never_accepts_a_wire_caller_or_logs_the_token() {
    let request = AssumeRoleWithWebIdentityRequest {
        token: "secret-jwt".into(),
        role_arn: "arn:gamja:iam::root:role/reader".into(),
        role_session_name: "gw-registry".into(),
        duration_seconds: None,
    };
    assert!(!format!("{request:?}").contains("secret-jwt"));
    let mut body = serde_json::to_value(request).unwrap();
    assert_eq!(body["token"], "secret-jwt");
    body["caller"] = serde_json::json!("gateway-webdav");
    assert!(serde_json::from_value::<AssumeRoleWithWebIdentityRequest>(body).is_err());
}

#[test]
fn only_service_peer_roles_have_a_service_principal() {
    for role in ALL_ROLES {
        let expected = match role {
            PeerRole::GatewayFunction => Some(LAMBDA_SERVICE_PRINCIPAL),
            PeerRole::Agent => Some(BEDROCK_SERVICE_PRINCIPAL),
            _ => None,
        };
        assert_eq!(service_principal(role), expected);
    }
}

#[derive(Default)]
struct Recorder {
    assumed: Mutex<Vec<(String, &'static str, AssumeRoleAsServiceRequest)>>,
    revoked: Mutex<Vec<String>>,
}

impl IdVaultRpcHandler for Recorder {
    async fn assume_role_as_service(
        &self,
        caller: &PeerPrincipal,
        service_principal: &'static str,
        request: AssumeRoleAsServiceRequest,
    ) -> Result<ServiceStsCredentials> {
        if request.role_arn.is_empty() {
            return Err(Error::Unauthorized);
        }
        self.assumed
            .lock()
            .push((caller.node_id.clone(), service_principal, request.clone()));
        Ok(sample_credentials())
    }

    async fn revoke_sts_credential(
        &self,
        _caller: &PeerPrincipal,
        request: RevokeStsCredentialRequest,
    ) -> Result<()> {
        self.revoked.lock().push(request.access_key_id);
        Ok(())
    }

    async fn resolve_service_secret(
        &self,
        _caller: &PeerPrincipal,
        _request: ResolveServiceSecretRequest,
    ) -> Result<ResolvedServiceSecret> {
        Ok(ResolvedServiceSecret {
            value: zeroize::Zeroizing::new(b"test-key".to_vec()),
        })
    }

    async fn import_auto_rag_secret(
        &self,
        _caller: &PeerPrincipal,
        _request: ImportAutoRagSecretRequest,
    ) -> Result<ImportedAutoRagSecret> {
        Ok(ImportedAutoRagSecret {
            secret_arn: "secret-arn".into(),
            role_arn: "role-arn".into(),
        })
    }
}

#[tokio::test]
async fn agent_rpc_dtos_round_trip_with_redacted_debug() {
    let handler = Recorder::default();
    let request = ImportAutoRagSecretRequest {
        account_id: "root".into(),
        policy_id: "docs".into(),
        api_key: "test-key".into(),
    };
    assert!(!format!("{request:?}").contains("test-key"));
    let rpc = authorize(
        IdVaultRpc::ImportAutoRagSecret.path(),
        Some(&peer(PeerRole::Agent)),
    )
    .unwrap();
    let (status, body) = dispatch(&handler, &rpc, &serde_json::to_vec(&request).unwrap()).await;
    assert_eq!(status, 200);
    let imported: ImportedAutoRagSecret = serde_json::from_slice(&body).unwrap();
    assert_eq!(imported.secret_arn, "secret-arn");
    let request = ResolveServiceSecretRequest {
        account_id: "root".into(),
        role_arn: imported.role_arn,
        secret_arn: imported.secret_arn,
        service: Service::AutoRag,
    };
    let rpc = authorize(
        IdVaultRpc::ResolveServiceSecret.path(),
        Some(&peer(PeerRole::Agent)),
    )
    .unwrap();
    let (status, body) = dispatch(&handler, &rpc, &serde_json::to_vec(&request).unwrap()).await;
    assert_eq!(status, 200);
    let resolved: ResolvedServiceSecret = serde_json::from_slice(&body).unwrap();
    assert_eq!(resolved.value.as_slice(), b"test-key");
    assert!(!format!("{resolved:?}").contains("test-key"));
}

fn sample_credentials() -> ServiceStsCredentials {
    ServiceStsCredentials {
        access_key_id: "ASIAEXAMPLE".into(),
        secret_access_key: "secret".into(),
        session_token: "token".into(),
        expiration: 4_000_000_000,
        principal: "arn:gamja:sts::root:assumed-role/exec/function-f".into(),
        assumed_role_id: "AROAEXAMPLE:function-f".into(),
        assumed_role_arn: "arn:gamja:sts::root:assumed-role/exec/function-f".into(),
    }
}

fn assume_request() -> AssumeRoleAsServiceRequest {
    AssumeRoleAsServiceRequest {
        role_arn: "arn:gamja:iam::root:role/exec".into(),
        role_session_name: "function-f".into(),
        duration_seconds: 3600,
        policy: None,
        tags: Vec::new(),
    }
}

fn authorized(rpc: IdVaultRpc) -> AuthorizedIdVaultRpc {
    authorize(rpc.path(), Some(&peer(PeerRole::GatewayFunction))).unwrap()
}

#[tokio::test]
async fn dispatch_round_trips_and_derives_the_service_principal_from_the_peer() {
    let handler = Recorder::default();
    let body = serde_json::to_vec(&assume_request()).unwrap();
    let (status, reply) = dispatch(
        &handler,
        &authorized(IdVaultRpc::AssumeRoleAsService),
        &body,
    )
    .await;
    assert_eq!(status, 200);
    let creds: ServiceStsCredentials = serde_json::from_slice(&reply).unwrap();
    assert_eq!(creds, sample_credentials());
    assert_eq!(creds.secret_access_key.expose_secret(), "secret");
    assert!(!format!("{creds:?}").contains("secret\""));
    let assumed = handler.assumed.lock().clone();
    assert_eq!(
        assumed,
        vec![("node-1".into(), LAMBDA_SERVICE_PRINCIPAL, assume_request())]
    );

    let body = serde_json::to_vec(&RevokeStsCredentialRequest {
        access_key_id: "ASIAEXAMPLE".into(),
    })
    .unwrap();
    let (status, _) = dispatch(
        &handler,
        &authorized(IdVaultRpc::RevokeStsCredential),
        &body,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(handler.revoked.lock().clone(), vec!["ASIAEXAMPLE"]);
}

#[tokio::test]
async fn dispatch_fails_closed_on_malformed_oversized_and_denied_requests() {
    let handler = Recorder::default();
    let assume = authorized(IdVaultRpc::AssumeRoleAsService);
    for body in [
        b"not json".to_vec(),
        br#"{"role_arn":"r","role_session_name":"s","duration_seconds":1,"principal":"x"}"#
            .to_vec(),
        vec![b' '; MAX_REQUEST_BYTES + 1],
    ] {
        let (status, reply) = dispatch(&handler, &assume, &body).await;
        assert_eq!(status, 400);
        assert_eq!(
            decode_domain_error(status, &reply).kind(),
            ErrorKind::InvalidArgument
        );
    }
    let mut denied = assume_request();
    denied.role_arn.clear();
    let body = serde_json::to_vec(&denied).unwrap();
    let (status, reply) = dispatch(&handler, &assume, &body).await;
    assert_eq!(
        decode_domain_error(status, &reply).kind(),
        ErrorKind::Unauthorized
    );
    assert!(handler.assumed.lock().is_empty());
}
