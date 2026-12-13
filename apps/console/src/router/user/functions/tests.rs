use super::*;
use crate::{
    console_http::{ConsoleHttpHandler, MockIdp, oidc_trust, upsert_role},
    router::{RouterConfig, UserRouterParams, start_user_router},
    shared::tests::test_tables,
    test_mtls,
    user_ops::fixture_user_ops,
};
use auth::{Authority, sigv4::SigV4Request, sts::IssueUserStsRequest};
use bytes::Bytes;
use contracts::iam_actions::{lambda, s3};
use function::aws::{LambdaHttpRequest, LambdaHttpResponse, classify_request};
use gateway_kit::security::SecuritySyncTracker;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::{body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use std::{cell::OnceCell, convert::Infallible, sync::Arc, time::Duration};
use streaming::net::accept_resilient;
use tokio::net::TcpListener;
use transport::{
    AgentEndpoint, AgentPool,
    http_client::{HttpClient, HttpClientConfig, TlsMode},
};

const REGION: &str = "us-west-2";
const ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
const NOTIFICATIONS: &str = concat!(
    "<NotificationConfiguration><CloudFunctionConfiguration><Id>photos</Id>",
    "<CloudFunction>arn:aws:lambda:us-west-2:root:function:demo</CloudFunction>",
    "<Event>s3:ObjectCreated:*</Event></CloudFunctionConfiguration></NotificationConfiguration>"
);

struct Case {
    route: &'static str,
    input: Value,
    method: Method,
    uri: &'static str,
    action: &'static str,
    body: Option<Value>,
    output: Value,
}

fn cases() -> Vec<Case> {
    let list = json!({"function":"demo"});
    let get = json!({"function":"demo","started_ms":123,"request_id":"demo-1"});
    let create = json!({"EventSourceArn":"arn:aws:sqs:us-west-2:root:jobs","FunctionName":"demo"});
    let trigger = json!({"uuid":"mapping-1"});
    let mapping = |state| {
        json!({
            "UUID":"mapping-1","EventSourceArn":create["EventSourceArn"],
            "FunctionArn":"arn:aws:lambda:us-west-2:root:function:demo",
            "BatchSize":10,"MaximumBatchingWindowInSeconds":0,"State":state,
            "StateTransitionReason":"user","LastProcessingResult":"OK","LastModified":123.0,
            "EventSourceMappingArn":"arn:aws:lambda:us-west-2:root:event-source-mapping:mapping-1"
        })
    };
    let item = "/2015-03-31/event-source-mappings/mapping-1";
    vec![
        Case {
            route: "list",
            input: json!({"marker":"a-b","max_items":3}),
            method: Method::GET,
            uri: "/2015-03-31/functions?Marker=a-b&MaxItems=3",
            action: lambda::LIST_FUNCTIONS,
            body: None,
            output: json!({"Functions":[],"NextMarker":"more"}),
        },
        Case {
            route: "invocations/list",
            input: list.clone(),
            method: Method::POST,
            uri: "/",
            action: lambda::LIST_INVOCATIONS,
            body: Some(list.clone()),
            output: json!({"invocations":[]}),
        },
        Case {
            route: "invocations/get",
            input: get.clone(),
            method: Method::POST,
            uri: "/",
            action: lambda::GET_INVOCATION,
            body: Some(get),
            output: json!({"request_id":"demo-1",
            "function_name":"demo","started_ms":123,"status":"Succeeded","attempts":1,
            "duration_ms":10,"source":"Sync","payload_digest":"digest"}),
        },
        Case {
            route: "dead-letters/list",
            input: list.clone(),
            method: Method::POST,
            uri: "/",
            action: lambda::LIST_DEAD_LETTERS,
            body: Some(list.clone()),
            output: json!({"dead_letters":[]}),
        },
        Case {
            route: "dead-letters/redrive",
            input: list.clone(),
            method: Method::POST,
            uri: "/",
            action: lambda::REDRIVE_DEAD_LETTERS,
            body: Some(list),
            output: json!({"redriven_count":2}),
        },
        Case {
            route: "triggers/list",
            input: json!({"function_name":"demo","max_items":2}),
            method: Method::GET,
            uri: "/2015-03-31/event-source-mappings?MaxItems=2&FunctionName=demo",
            action: lambda::LIST_EVENT_SOURCE_MAPPINGS,
            body: None,
            output: json!({"EventSourceMappings":[]}),
        },
        Case {
            route: "triggers/create",
            input: create.clone(),
            method: Method::POST,
            uri: EVENT_SOURCE_MAPPINGS_PREFIX,
            action: lambda::CREATE_EVENT_SOURCE_MAPPING,
            body: Some(create.clone()),
            output: mapping("Creating"),
        },
        Case {
            route: "triggers/enable",
            input: trigger.clone(),
            method: Method::PUT,
            uri: item,
            action: lambda::UPDATE_EVENT_SOURCE_MAPPING,
            body: Some(json!({"Enabled":true})),
            output: mapping("Enabled"),
        },
        Case {
            route: "triggers/disable",
            input: trigger.clone(),
            method: Method::PUT,
            uri: item,
            action: lambda::UPDATE_EVENT_SOURCE_MAPPING,
            body: Some(json!({"Enabled":false})),
            output: mapping("Disabled"),
        },
        Case {
            route: "triggers/delete",
            input: trigger,
            method: Method::DELETE,
            uri: item,
            action: lambda::DELETE_EVENT_SOURCE_MAPPING,
            body: None,
            output: mapping("Deleting"),
        },
        Case {
            route: "triggers/s3",
            input: json!({"bucket":"photos"}),
            method: Method::GET,
            uri: "/photos?notification=",
            action: s3::GET_BUCKET_NOTIFICATION,
            body: None,
            output: json!([{"id":"photos",
            "function_arn":"arn:gamja:function:us-west-2:root:function:demo","events":["s3:ObjectCreated:*"]}]),
        },
    ]
}

struct Gateway<'a> {
    auth: &'a Authority,
    role: &'a str,
    case: &'a Case,
    credentials: OnceCell<(String, auth::sts::SigningCredential)>,
}

impl Gateway<'_> {
    async fn exchange(
        &self,
        browser: &HttpClient,
        request: HttpRequest,
        acceptor: &tokio_rustls::TlsAcceptor,
        lambda: &TcpListener,
        s3: &TcpListener,
    ) -> HttpResponse {
        let is_s3 = self.case.action == s3::GET_BUCKET_NOTIFICATION;
        let serve = async {
            loop {
                let (socket, _) = tokio::select! {
                    pair = accept_resilient(lambda) => {
                        assert!(!is_s3);
                        pair
                    },
                    pair = accept_resilient(s3) => {
                        assert!(is_s3);
                        pair
                    },
                };
                let stream = acceptor.accept(socket).await.unwrap();
                http1::Builder::new()
                    .keep_alive(false)
                    .serve_connection(TokioIo::new(stream), service_fn(|req| self.respond(req)))
                    .await
                    .unwrap();
            }
        };
        tokio::select! {
            response = browser.send(request) => response.unwrap(),
            _ = serve => unreachable!(),
        }
    }

    async fn respond(&self, req: Request<Incoming>) -> Result<Response<Full<Bytes>>, Infallible> {
        let case = self.case;
        let (parts, body) = req.into_parts();
        assert_eq!(parts.method, case.method);
        assert_eq!(parts.uri, case.uri);
        assert!(!parts.headers.contains_key("cookie"));
        assert!(!parts.headers.contains_key("x-csrf-token"));
        let body = body.collect().await.unwrap().to_bytes();
        match &case.body {
            Some(value) => assert_eq!(&serde_json::from_slice::<Value>(&body).unwrap(), value),
            None => assert!(body.is_empty()),
        }
        let is_s3 = case.action == s3::GET_BUCKET_NOTIFICATION;
        let (service, scope) = if is_s3 {
            ("s3", UserStsScope::S3)
        } else {
            ("lambda", UserStsScope::FunctionConsole)
        };
        let wire = LambdaHttpRequest {
            request_id: ID.into(),
            method: parts.method,
            path: parts.uri.path().into(),
            query: parts.uri.query().unwrap_or_default().into(),
            headers: parts.headers,
            body,
        };
        let (key, session) = self
            .auth
            .verify_sigv4_session(
                SigV4Request {
                    method: wire.method.as_str(),
                    path: &wire.path,
                    query: &wire.query,
                    headers: &wire.headers,
                    body: &wire.body,
                },
                REGION,
                &[service],
            )
            .await
            .unwrap();
        assert_eq!(session.role_arn(), self.role);
        assert_eq!(session.session_policy_json(), Some(scope.policy_json()));
        assert!(session.inline_policy_json().is_none());
        let resource = if is_s3 {
            assert!(!wire.headers.contains_key(amz::TARGET));
            "arn:aws:s3:::photos".into()
        } else {
            let route = classify_request(&wire, REGION, "root")
                .unwrap_or_else(|e| panic!("{}: {e:?}", case.route));
            assert_eq!(route.authorization().action, case.action);
            route.authorization().resource_arn.clone()
        };
        let allowed = session.allows(case.action, &resource).unwrap();
        assert!(
            self.credentials.set((key, session.credential)).is_ok(),
            "duplicate gateway call for {}",
            case.route
        );
        if is_s3 {
            let (status, xml) = if allowed {
                (StatusCode::OK, NOTIFICATIONS)
            } else {
                (
                    StatusCode::FORBIDDEN,
                    "<Error><Code>AccessDenied</Code><Message>private</Message></Error>",
                )
            };
            return Ok(Response::builder()
                .status(status)
                .header(amz::REQUEST_ID, ID)
                .header("content-type", "application/xml")
                .body(Full::new(Bytes::from_static(xml.as_bytes())))
                .unwrap());
        }
        let reply = if allowed {
            LambdaHttpResponse::json(StatusCode::OK, &case.output).unwrap()
        } else {
            LambdaHttpResponse::error(&function::FunctionError::AccessDenied("private".into()), ID)
        };
        let mut response = Response::new(Full::new(reply.body));
        *response.status_mut() = reply.status;
        *response.headers_mut() = reply.headers;
        Ok(response)
    }
}

#[tokio::test]
async fn cookie_routes_sign_once_and_return_gateway_results() {
    for (name, allowed) in [("operator", true), ("restricted", false)] {
        let idp = MockIdp::start("alice", &["users"], "console").await;
        let mut config = idp.config("console");
        config.limits.max_credentials = 2;
        let password = zeroize::Zeroizing::new("Admin-Test-Pass-1234!".to_owned());
        config.providers.bootstrap_admin_password = Some(password.clone());
        let public_origin = config.network.public_origin.origin().ascii_serialization();
        let trust = oidc_trust(&config.providers.oidc.as_ref().unwrap().issuer, "users");
        let auth = Authority::new(test_tables(), config).await.unwrap();
        let action = if allowed { "*" } else { s3::GET_OBJECT };
        let policy = json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":action,"Resource":"*"}]});
        let role = upsert_role(&auth, name, &trust, &policy.to_string());
        auth.sync_authz_epoch().unwrap();
        let session = idp.login(&auth).await;
        let admin = auth
            .local_login(std::net::Ipv4Addr::LOCALHOST.into(), "admin", password)
            .await
            .unwrap();
        let unrelated = || IssueUserStsRequest {
            cookie: &admin.cookie,
            csrf: &admin.csrf_token,
            duration_seconds: 900,
            scope: UserStsScope::S3,
            role_session_name: None,
        };
        // Leave exactly one free slot and keep a different principal's key live.
        let other = auth.issue_user_sts(unrelated()).await.unwrap().credentials;
        let lambda = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let s3 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tls = test_mtls::get();
        let acceptor = pki::tls::server_http11_mtls(&tls.srv_cert, &tls.srv_key, &tls.ca).unwrap();
        let pool = AgentPool::direct(
            AgentEndpoint::direct("127.0.0.1:7000".parse().unwrap()),
            tls.pool_cfg(),
        )
        .unwrap();
        let mut ops = fixture_user_ops(auth.clone(), pool).unwrap();
        ops.endpoints.function = Some(format!("https://{}", lambda.local_addr().unwrap()));
        ops.endpoints.s3 = Some(format!("https://{}", s3.local_addr().unwrap()));
        ops.function_http = HttpClient::new(HttpClientConfig {
            tls: TlsMode::Custom(
                pki::tls::client(&tls.ca, &tls.cli_cert, &tls.cli_key)
                    .unwrap()
                    .http_config,
            ),
            https_only: true,
            ..Default::default()
        })
        .unwrap();
        let server = start_user_router(UserRouterParams {
            bind: "127.0.0.1:0".parse().unwrap(),
            authority: auth.clone(),
            console_http: Arc::new(ConsoleHttpHandler {
                authority: auth.clone(),
                containers: None,
                user_catalog: None,
                user_objects: None,
                user_files: None,
                user_usage: None,
                uploads: None,
                user_registry: None,
            }),
            user_ops: Arc::new(ops),
            cfg: RouterConfig {
                public_origin: public_origin.clone(),
                security_sync: Arc::new(SecuritySyncTracker::new(model::time::now_ms(), 120_000)),
            },
            function_region: REGION.into(),
            drain_timeout: Duration::from_secs(1),
            tls: None,
        })
        .await
        .unwrap();
        let browser = HttpClient::new(Default::default()).unwrap();
        for (input, target) in [(json!({}), "*"), (json!({"function":"demo"}), "demo")] {
            let request = HttpRequest::post(format!(
                "http://{}/console/api/user/functions/dead-letters/permission",
                server.local_addr()
            ))
            .header("origin", &public_origin)
            .unwrap()
            .header("cookie", &format!("gamja_session={}", session.cookie))
            .unwrap()
            .header("x-csrf-token", &session.csrf_token)
            .unwrap()
            .json(&input)
            .unwrap();
            let response = browser.send(request).await.unwrap();
            assert_eq!(response.status, 200);
            assert_eq!(
                response.json::<Value>().unwrap(),
                json!({
                    "resource": format!("arn:gamja:function:{REGION}:root:function:{target}"),
                    "action": lambda::REDRIVE_DEAD_LETTERS,
                    "allowed": allowed
                })
            );
        }
        for case in cases() {
            let gateway = Gateway {
                auth: &auth,
                role: &role,
                case: &case,
                credentials: OnceCell::new(),
            };
            let request = HttpRequest::post(format!(
                "http://{}/console/api/user/functions/{}",
                server.local_addr(),
                case.route
            ))
            .header("origin", &public_origin)
            .unwrap()
            .header("cookie", &format!("gamja_session={}", session.cookie))
            .unwrap()
            .header("x-csrf-token", &session.csrf_token)
            .unwrap()
            .json(&case.input)
            .unwrap()
            .timeout(Duration::from_secs(3));
            // Close the gateway connection before TLS completes on both services.
            // Repeated 502s require the previous call to have returned its slot.
            let listener = if case.action == s3::GET_BUCKET_NOTIFICATION {
                &s3
            } else {
                &lambda
            };
            for _ in 0..2 {
                let failed = tokio::select! {
                    response = browser.send(request.clone()) => response.unwrap(),
                    _ = async { loop { drop(accept_resilient(listener).await); } } => unreachable!(),
                };
                assert_eq!(failed.status, 502, "{}", case.route);
            }
            if case.action == lambda::CREATE_EVENT_SOURCE_MAPPING {
                // A valid local admin session has no external role to narrow for Function STS.
                let local = request
                    .clone()
                    .header("cookie", &format!("gamja_session={}", admin.cookie))
                    .unwrap()
                    .header("x-csrf-token", &admin.csrf_token)
                    .unwrap();
                let denied = gateway
                    .exchange(&browser, local, &acceptor, &lambda, &s3)
                    .await;
                assert_eq!(denied.status, 401);
                assert!(gateway.credentials.get().is_none());
            }
            let mut missing_csrf = request.clone();
            missing_csrf.headers.remove("x-csrf-token");
            let rejected = gateway
                .exchange(&browser, missing_csrf, &acceptor, &lambda, &s3)
                .await;
            assert!(matches!(rejected.status.as_u16(), 401 | 403));
            assert!(gateway.credentials.get().is_none());
            let response = gateway
                .exchange(&browser, request, &acceptor, &lambda, &s3)
                .await;
            let (key, credential) = gateway.credentials.get().unwrap_or_else(|| {
                panic!("{} did not reach gateway: {}", case.route, response.status)
            });
            assert!(auth.signing_session(key).await.unwrap().is_none());
            for secret in [
                key.as_str(),
                credential.session_token.as_deref().unwrap(),
                credential.secret_key.expose_secret(),
                session.cookie.as_str(),
                session.csrf_token.as_str(),
            ] {
                assert!(!response.text().unwrap().contains(secret));
                assert!(
                    !response
                        .headers
                        .values()
                        .any(|v| v.to_str().unwrap().contains(secret))
                );
            }
            if allowed {
                assert_eq!(response.status, 200, "{}", case.route);
                assert_eq!(
                    response.json::<Value>().unwrap(),
                    case.output,
                    "{}",
                    case.route
                );
            } else {
                assert_eq!(response.status, 403, "{}", case.route);
                let code = if case.action == s3::GET_BUCKET_NOTIFICATION {
                    "AccessDenied"
                } else {
                    "AccessDeniedException"
                };
                assert_eq!(
                    response.json::<Value>().unwrap(),
                    json!({"error":"Gateway rejected the request","code":code,"request_id":ID}),
                    "{}",
                    case.route
                );
            }
        }
        let survivor = auth
            .signing_session(&other.access_key_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(survivor.credential.principal, other.principal);
        auth.issue_user_sts(unrelated()).await.unwrap();
        drop(browser);
        server.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn dropped_function_lease_reclaims_only_its_own_key() {
    let idp = MockIdp::start("alice", &["users"], "console").await;
    let tables = test_tables();
    let config = idp.config("console");
    let trust = oidc_trust(&config.providers.oidc.as_ref().unwrap().issuer, "users");
    let auth = Authority::new(tables.clone(), config).await.unwrap();
    let policy = json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]});
    upsert_role(&auth, "operator", &trust, &policy.to_string());
    auth.sync_authz_epoch().unwrap();
    let session = idp.login(&auth).await;
    let issue = || {
        auth.lease_function_sts(
            &session.cookie,
            &session.csrf_token,
            UserStsScope::FunctionConsole,
        )
    };
    let first = issue().await.unwrap();
    let second = issue().await.unwrap();
    let first_key = first.credentials().access_key_id.clone();
    let second_key = second.credentials().access_key_id.clone();
    assert_ne!(first_key, second_key);
    first.finish().await.unwrap();
    assert!(auth.signing_session(&first_key).await.unwrap().is_none());
    assert!(auth.signing_session(&second_key).await.unwrap().is_some());

    drop(second);
    // Quiesce waits for the permit held by the detached cleanup task.
    auth.quiesce(Duration::from_secs(3)).await.unwrap();
    let reopened = Authority::new(tables, idp.config("console")).await.unwrap();
    assert!(
        reopened
            .signing_session(&second_key)
            .await
            .unwrap()
            .is_none()
    );
}
