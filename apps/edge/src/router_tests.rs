use super::*;

fn req<'a>(method: &'a str, path: &'a str) -> RequestMeta<'a> {
    RequestMeta {
        method,
        path,
        ..RequestMeta::default()
    }
}

fn sigv4_header(service: &str) -> String {
    format!(
        "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/20261209/us-east-1/{service}/aws4_request, SignedHeaders=host, Signature=deadbeef"
    )
}

#[test]
fn role_parse_rejects_combined_mode() {
    assert_eq!(EdgeRole::parse("control"), Some(EdgeRole::Control));
    assert_eq!(EdgeRole::parse("data"), Some(EdgeRole::Data));
    assert_eq!(EdgeRole::parse("both"), None);
    assert_eq!(EdgeRole::parse("all"), None);
    assert_eq!(EdgeRole::parse(""), None);
}

#[test]
fn control_role_mounts_only_control_services_and_denies_data() {
    let cfg = RouterConfig {
        kvstore_enabled: true,
        rdb_mgmt_enabled: true,
        ..RouterConfig::unified_default()
    };

    assert_eq!(
        route(EdgeRole::Control, &cfg, &req("GET", "/")),
        RouteTarget::Redirect {
            status: 302,
            location: "/console/",
        }
    );
    for p in [
        "/console",
        "/console/",
        "/console/api/snapshot",
        "/console/api/cluster/snapshot",
        "/console/api/admin/users",
        "/console/api/ops/nodes",
        "/console/api/autopilot/status",
        "/console/api/events/stream",
        "/console/api/hooks",
        "/console/api/tables/list",
        "/console/api/placement/preview",
        "/console/api/operations",
        "/auth/v1/authz/roles",
        "/auth/scim/v2/Users",
        "/auth/admin/disable",
        "/auth/status",
        "/auth/session",
        "/auth/local/login",
        "/auth/logout",
        "/auth/oidc/callback",
        "/auth/saml/acs",
    ] {
        assert_eq!(
            route(EdgeRole::Control, &cfg, &req("GET", p)),
            RouteTarget::Proxy(UpstreamService::ConsoleAdmin),
            "control path {p}"
        );
    }

    for p in [
        "/v1/sys/health",
        "/v1/idp/jwks/rotate",
        "/v1/idp/tenants",
        "/v1/idp/users/alice",
        "/v1/idp/groups/devs",
        "/v1/idp/clients/app1",
        "/v1/idp/settings/email",
        "/v1/idp/simulate-token",
    ] {
        assert_eq!(
            route(EdgeRole::Control, &cfg, &req("POST", p)),
            RouteTarget::Proxy(UpstreamService::IdVault),
            "id-vault control path {p}"
        );
    }

    let iam_auth = sigv4_header("iam");
    assert_eq!(
        route(
            EdgeRole::Control,
            &cfg,
            &RequestMeta {
                method: "POST",
                path: "/",
                authorization: Some(&iam_auth),
                ..RequestMeta::default()
            }
        ),
        RouteTarget::Proxy(UpstreamService::IdVault)
    );

    assert_eq!(
        route(EdgeRole::Control, &cfg, &req("GET", "/v1/kvstore/clusters")),
        RouteTarget::Proxy(UpstreamService::GwKvstore)
    );
    assert_eq!(
        route(
            EdgeRole::Control,
            &cfg,
            &RequestMeta {
                method: "POST",
                path: "/",
                query: Some("Action=CreateCacheCluster&Version=2015-02-02"),
                ..RequestMeta::default()
            }
        ),
        RouteTarget::Proxy(UpstreamService::GwKvstore)
    );
    let rds_auth = sigv4_header("rds");
    assert_eq!(
        route(
            EdgeRole::Control,
            &cfg,
            &RequestMeta {
                method: "POST",
                path: "/",
                authorization: Some(&rds_auth),
                ..RequestMeta::default()
            }
        ),
        RouteTarget::Proxy(UpstreamService::GwRdbMgmt)
    );

    for svc in [
        "s3",
        "ecr",
        "sqs",
        "lambda",
        "rds-data",
        "dynamodb",
        "kms",
        "secretsmanager",
        "sts",
        "pki",
        "ssh",
    ] {
        let auth = sigv4_header(svc);
        let res = route(
            EdgeRole::Control,
            &cfg,
            &RequestMeta {
                method: "POST",
                path: "/",
                authorization: Some(&auth),
                ..RequestMeta::default()
            },
        );
        assert!(
            matches!(res, RouteTarget::Deny { status: 404, .. }),
            "control must deny sigv4 {svc} on `/`, got {res:?}"
        );
    }
    for p in [
        "/v2/",
        "/dav/file.txt",
        "/Execute",
        "/v1/secret/data/app",
        "/v1/pki/issue/web",
        "/v1/ssh/sign/ops",
        "/console/api/user/profile",
        "/my-bucket/object.bin",
    ] {
        let res = route(EdgeRole::Control, &cfg, &req("GET", p));
        assert!(
            matches!(res, RouteTarget::Deny { status: 404, .. }),
            "control must deny data path {p}, got {res:?}"
        );
    }
}

#[test]
fn unified_console_denial_routing_preserves_s3_precedence() {
    use crate::proxy::request_meta;
    use contracts::headers::CONSOLE_SESSION_COOKIE;
    use contracts::table::denial::MAX_REQUEST_ID_LEN;
    use http::header::{AUTHORIZATION, COOKIE, HOST};
    use pingora_http::RequestHeader;

    let cfg = RouterConfig::unified_default();
    let console = RouteTarget::Proxy(UpstreamService::ConsoleUser);
    let s3 = RouteTarget::Proxy(UpstreamService::GwS3);
    let session = format!("{CONSOLE_SESSION_COOKIE}=session");
    let mixed = format!("other=abc;  {CONSOLE_SESSION_COOKIE} = session ; theme=dark");
    let forged = format!("{CONSOLE_SESSION_COOKIE}=forged");
    let lookalikes = format!(
        "{CONSOLE_SESSION_COOKIE}_extra=one; {}=two; other={CONSOLE_SESSION_COOKIE}; {CONSOLE_SESSION_COOKIE}",
        CONSOLE_SESSION_COOKIE.to_ascii_uppercase()
    );
    let signature = sigv4_header("s3");
    let check = |uri: &str, cookies: &[&str], auth: Option<&str>, present, expected| {
        let mut req = RequestHeader::build("GET", uri.as_bytes(), None).unwrap();
        req.insert_header(HOST, "localhost").unwrap();
        for &cookie in cookies {
            req.append_header(COOKIE, cookie).unwrap();
        }
        if let Some(auth) = auth {
            req.append_header(AUTHORIZATION, auth).unwrap();
        }
        let meta = request_meta(&req);
        assert_eq!(meta.console_session_present, present, "{uri}");
        assert_eq!(route(EdgeRole::Data, &cfg, &meta), expected, "{uri}");
    };

    for path in ["/auth/v1/denials", "/auth/v1/denials/01JEXAMPLE"] {
        check(path, &[&session], None, true, console);
        check(path, &["first=1", &mixed], None, true, console);
        check(path, &[&forged], None, true, console);
        check(path, &[], None, false, s3);
        check(path, &[&lookalikes], None, false, s3);
        check(path, &[&session], Some(&signature), true, s3);

        for query in [
            "X-Amz-Signature=deadbeef",
            "X-Amz-Credential=AKIAEXAMPLE",
            "X-Amz-%53ignature=deadbeef",
            "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAEXAMPLE%2F20261209%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Signature=deadbeef",
        ] {
            check(&format!("{path}?{query}"), &[&session], None, true, s3);
        }
    }

    let oversized_id = "a".repeat(MAX_REQUEST_ID_LEN + 1);
    for path in [
        "/auth/v1/denials/reports/latest.json",
        "/auth/v1/denials/",
        &format!("/auth/v1/denials/{oversized_id}"),
        "/auth/v1/denials-other/report",
    ] {
        check(path, &[&session], None, true, s3);
    }
    check("/my-bucket/report", &[&session], None, true, s3);
    check(
        "/console/api/user/profile",
        &[&session],
        None,
        true,
        console,
    );
}

#[test]
fn data_role_routes_all_data_services_and_denies_control() {
    let cfg = RouterConfig {
        admin_console_host: Some("admin.gamja.local".into()),
        kvstore_host: Some("kvstore.gamja.local".into()),
        console_host: Some("console.gamja.local".into()),
        s3_host: Some("s3.gamja.local".into()),
        registry_host: Some("registry.gamja.local".into()),
        webdav_host: Some("dav.gamja.local".into()),
        table_host: Some("table.gamja.local".into()),
        sqs_host: Some("sqs.gamja.local".into()),
        function_host: Some("fn.gamja.local".into()),
        rdb_data_host: Some("rdb.gamja.local".into()),
        id_vault_host: Some("id.gamja.local".into()),
        unified_root_redirect: true,
        ..RouterConfig::default()
    };

    assert_eq!(
        route(
            EdgeRole::Data,
            &cfg,
            &RequestMeta {
                host: Some("shared.gamja.local"),
                path: "/auth/v1/denials/report",
                method: "GET",
                ..RequestMeta::default()
            }
        ),
        RouteTarget::Proxy(UpstreamService::GwS3)
    );

    for path in ["/auth/v1/denials", "/auth/v1/denials/01JEXAMPLE"] {
        let query = RequestMeta {
            path,
            method: "GET",
            ..RequestMeta::default()
        };
        assert_eq!(
            route(
                EdgeRole::Data,
                &cfg,
                &RequestMeta {
                    host: Some("console.gamja.local"),
                    ..query
                }
            ),
            RouteTarget::Proxy(UpstreamService::ConsoleUser)
        );
        assert_eq!(
            route(
                EdgeRole::Control,
                &cfg,
                &RequestMeta {
                    host: Some("admin.gamja.local"),
                    ..query
                }
            ),
            RouteTarget::Proxy(UpstreamService::ConsoleAdmin)
        );
    }

    assert_eq!(
        route(
            EdgeRole::Data,
            &cfg,
            &RequestMeta {
                host: Some("my-bucket.s3.gamja.local:8443"),
                method: "GET",
                path: "/key.txt",
                ..RequestMeta::default()
            }
        ),
        RouteTarget::Proxy(UpstreamService::GwS3)
    );
    assert_eq!(
        route(
            EdgeRole::Data,
            &cfg,
            &RequestMeta {
                host: Some("registry.gamja.local"),
                method: "GET",
                path: "/v2/",
                ..RequestMeta::default()
            }
        ),
        RouteTarget::Proxy(UpstreamService::GwRegistry)
    );
    assert_eq!(
        route(
            EdgeRole::Data,
            &cfg,
            &RequestMeta {
                host: Some("fn.gamja.local"),
                method: "POST",
                path: "/2015-03-31/functions/demo/invocations",
                ..RequestMeta::default()
            }
        ),
        RouteTarget::Proxy(UpstreamService::GwFunction)
    );

    for (svc, expected) in [
        ("s3", UpstreamService::GwS3),
        ("ecr", UpstreamService::GwRegistry),
        ("sqs", UpstreamService::GwSqs),
        ("lambda", UpstreamService::GwFunction),
        ("rds-data", UpstreamService::GwRdb),
        ("dynamodb", UpstreamService::GwTable),
        ("gamjavector", UpstreamService::GwTable),
        ("kms", UpstreamService::IdVault),
        ("secretsmanager", UpstreamService::IdVault),
        ("sts", UpstreamService::IdVault),
    ] {
        let auth = sigv4_header(svc);
        assert_eq!(
            route(
                EdgeRole::Data,
                &cfg,
                &RequestMeta {
                    method: "POST",
                    path: "/",
                    authorization: Some(&auth),
                    ..RequestMeta::default()
                }
            ),
            RouteTarget::Proxy(expected),
            "sigv4 {svc}"
        );
    }

    for (target, expected) in [
        (
            "AmazonEC2ContainerRegistry_V20150921.GetAuthorizationToken",
            UpstreamService::GwRegistry,
        ),
        ("AmazonSQS.SendMessage", UpstreamService::GwSqs),
        ("TrentService.Encrypt", UpstreamService::IdVault),
        ("secretsmanager.GetSecretValue", UpstreamService::IdVault),
        ("DynamoDB_20120810.GetItem", UpstreamService::GwTable),
        ("GamjaVector_20250101.Query", UpstreamService::GwTable),
    ] {
        assert_eq!(
            route(
                EdgeRole::Data,
                &cfg,
                &RequestMeta {
                    method: "POST",
                    path: "/",
                    amz_target: Some(target),
                    ..RequestMeta::default()
                }
            ),
            RouteTarget::Proxy(expected),
            "amz-target {target}"
        );
    }

    assert_eq!(
        route(
            EdgeRole::Data,
            &cfg,
            &req("GET", "/v2/repo/manifests/latest")
        ),
        RouteTarget::Proxy(UpstreamService::GwRegistry)
    );
    assert_eq!(
        route(EdgeRole::Data, &cfg, &req("PROPFIND", "/dav/docs/")),
        RouteTarget::Proxy(UpstreamService::GwWebdav)
    );
    assert_eq!(
        route(EdgeRole::Data, &cfg, &req("POST", "/Execute")),
        RouteTarget::Proxy(UpstreamService::GwRdb)
    );
    for (m, p) in [
        ("POST", "/sts"),
        ("GET", "/verify-email"),
        ("GET", "/.well-known/openid-configuration"),
        ("POST", "/oauth/token"),
        ("POST", "/oauth2/token"),
        ("GET", "/v1/secret/data/db"),
        ("POST", "/v1/auth/kubernetes/login"),
        ("POST", "/v1/auth/jwt/login"),
        ("POST", "/v1/pki/issue/web"),
        ("POST", "/v1/ssh/sign/ops"),
        ("POST", "/v1/idp/email/send-verification"),
        ("POST", "/v1/idp/email/verify"),
    ] {
        assert_eq!(
            route(EdgeRole::Data, &cfg, &req(m, p)),
            RouteTarget::Proxy(UpstreamService::IdVault),
            "id-vault data {m} {p}"
        );
    }

    for p in [
        "/console",
        "/console/api/user/profile",
        "/auth/status",
        "/auth/v1/static-keys",
        "/auth/dav/credentials",
        "/auth/revoke",
        "/auth/v1/authz/capabilities",
    ] {
        assert_eq!(
            route(EdgeRole::Data, &cfg, &req("GET", p)),
            RouteTarget::Proxy(UpstreamService::ConsoleUser),
            "user console {p}"
        );
    }

    assert_eq!(
        route(
            EdgeRole::Data,
            &cfg,
            &req("GET", "/public-bucket/index.html")
        ),
        RouteTarget::Proxy(UpstreamService::GwS3)
    );

    for svc in ["iam", "rds", "kvstore", "elasticache"] {
        let auth = sigv4_header(svc);
        let res = route(
            EdgeRole::Data,
            &cfg,
            &RequestMeta {
                method: "POST",
                path: "/",
                authorization: Some(&auth),
                ..RequestMeta::default()
            },
        );
        assert!(matches!(res, RouteTarget::Deny { status: 404, .. }));
    }
    for p in [
        "/console/api/admin/users",
        "/console/api/ops/nodes",
        "/console/api/autopilot/status",
        "/console/api/events/stream",
        "/console/api/snapshot",
        "/console/api/cluster/snapshot",
        "/auth/v1/authz/roles",
        "/auth/scim/v2/Users",
        "/auth/admin/disable",
        "/v1/sys/seal-status",
        "/v1/idp/tenants",
        "/v1/idp/jwks/rotate",
        "/v1/kvstore/clusters",
        "/v1/rdb/instances",
    ] {
        let res = route(EdgeRole::Data, &cfg, &req("GET", p));
        assert!(matches!(res, RouteTarget::Deny { status: 404, .. }));
    }
}

#[test]
fn id_vault_native_auth_scopes_and_cross_role_regression_matrix() {
    let cfg = RouterConfig {
        admin_console_host: Some("admin.gamja.local".into()),
        kvstore_host: Some("kvstore.gamja.local".into()),
        s3_host: Some("s3.gamja.local".into()),
        id_vault_host: Some("id.gamja.local".into()),
        kvstore_enabled: true,
        rdb_mgmt_enabled: true,
        ..RouterConfig::unified_default()
    };

    // Signed native PKI & SSH routes on data role must be accepted with matching scopes.
    let pki_auth = sigv4_header("pki");
    let ssh_auth = sigv4_header("ssh");
    let sm_auth = sigv4_header("secretsmanager");
    let iam_auth = sigv4_header("iam");
    let s3_auth = sigv4_header("s3");

    assert_eq!(
        route(
            EdgeRole::Data,
            &cfg,
            &RequestMeta {
                method: "POST",
                path: "/v1/pki/issue/web",
                authorization: Some(&pki_auth),
                ..RequestMeta::default()
            }
        ),
        RouteTarget::Proxy(UpstreamService::IdVault)
    );
    assert_eq!(
        route(
            EdgeRole::Data,
            &cfg,
            &RequestMeta {
                method: "POST",
                path: "/v1/ssh/sign/ops",
                authorization: Some(&ssh_auth),
                ..RequestMeta::default()
            }
        ),
        RouteTarget::Proxy(UpstreamService::IdVault)
    );
    // An `s3` scope on a native PKI path is a path-style S3 object request (S3 precedence,
    // #647): it never reaches id-vault. PKI/SSH scope on a non-native path -> 404.
    assert_eq!(
        route(
            EdgeRole::Data,
            &cfg,
            &RequestMeta {
                method: "POST",
                path: "/v1/pki/issue/web",
                authorization: Some(&s3_auth),
                ..RequestMeta::default()
            }
        ),
        RouteTarget::Proxy(UpstreamService::GwS3)
    );
    assert!(matches!(
        route(
            EdgeRole::Data,
            &cfg,
            &RequestMeta {
                method: "POST",
                path: "/",
                authorization: Some(&pki_auth),
                ..RequestMeta::default()
            }
        ),
        RouteTarget::Deny { status: 404, .. }
    ));

    // Control-plane IdVault `/v1/sys/*` accepts iam, sts, kms, secretsmanager scopes.
    for svc in ["iam", "sts", "kms", "secretsmanager"] {
        let auth = sigv4_header(svc);
        assert_eq!(
            route(
                EdgeRole::Control,
                &cfg,
                &RequestMeta {
                    method: "GET",
                    path: "/v1/sys/seal-status",
                    authorization: Some(&auth),
                    ..RequestMeta::default()
                }
            ),
            RouteTarget::Proxy(UpstreamService::IdVault),
            "control /v1/sys/seal-status with {svc}"
        );
    }

    // Cross-role smuggling: control role with `iam` scope MUST NOT forward data paths,
    // data hosts, or x-amz-target to IdVault.
    for (method, path, host, target) in [
        ("GET", "/v1/secret/data/prod", None, None),
        ("POST", "/v1/pki/issue/web", None, None),
        ("POST", "/v1/ssh/sign/ops", None, None),
        ("POST", "/sts", None, None),
        ("POST", "/", Some("s3.gamja.local"), None),
        ("POST", "/", Some("id.gamja.local"), None),
        ("POST", "/", None, Some("secretsmanager.GetSecretValue")),
        ("POST", "/console/api/admin/users", None, None),
    ] {
        let res = route(
            EdgeRole::Control,
            &cfg,
            &RequestMeta {
                host,
                method,
                path,
                authorization: Some(&iam_auth),
                amz_target: target,
                ..RequestMeta::default()
            },
        );
        assert!(
            matches!(res, RouteTarget::Deny { status: 404, .. }),
            "control role must deny ({method} {path} host={host:?} target={target:?}), got {res:?}"
        );
    }

    // Conflicting signals on data role must fail closed (404).
    assert!(matches!(
        route(
            EdgeRole::Data,
            &cfg,
            &RequestMeta {
                host: Some("s3.gamja.local"),
                method: "POST",
                path: "/",
                authorization: Some(&sm_auth),
                ..RequestMeta::default()
            }
        ),
        RouteTarget::Deny { status: 404, .. }
    ));
    assert!(matches!(
        route(
            EdgeRole::Data,
            &cfg,
            &RequestMeta {
                method: "POST",
                path: "/",
                authorization: Some(&s3_auth),
                amz_target: Some("secretsmanager.GetSecretValue"),
                ..RequestMeta::default()
            }
        ),
        RouteTarget::Deny { status: 404, .. }
    ));
    assert!(matches!(
        route(
            EdgeRole::Data,
            &cfg,
            &RequestMeta {
                host: Some("admin.gamja.local"),
                method: "GET",
                path: "/bucket/key",
                ..RequestMeta::default()
            }
        ),
        RouteTarget::Deny { status: 404, .. }
    ));
}

#[test]
fn presign_query_decoding_matches_verifier() {
    let cfg = RouterConfig::unified_default();

    // Mixed raw `/` and percent-encoded `%2F` separators + percent-encoded key/value.
    let mixed_query = "%58-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIA%2F20261209/us-east-1%2Fs3/aws4_request";
    assert_eq!(
        route(
            EdgeRole::Data,
            &cfg,
            &RequestMeta {
                method: "GET",
                path: "/bucket/obj",
                query: Some(mixed_query),
                ..RequestMeta::default()
            }
        ),
        RouteTarget::Proxy(UpstreamService::GwS3)
    );

    // Percent-encoded IAM presign on data role must still be recognized and denied 404!
    let encoded_iam = "X-Amz-Algorithm=AWS4-HMAC-SHA256&%58-Amz-Credential=AKIA%2f20261209%2fus-east-1%2fiam%2faws4_request";
    assert!(matches!(
        route(
            EdgeRole::Data,
            &cfg,
            &RequestMeta {
                method: "GET",
                path: "/bucket/obj",
                query: Some(encoded_iam),
                ..RequestMeta::default()
            }
        ),
        RouteTarget::Deny { status: 404, .. }
    ));
}

#[test]
fn zero_nfs_surface_in_upstream_services() {
    let all = [
        UpstreamService::ConsoleAdmin,
        UpstreamService::ConsoleUser,
        UpstreamService::IdVault,
        UpstreamService::GwS3,
        UpstreamService::GwRegistry,
        UpstreamService::GwWebdav,
        UpstreamService::GwTable,
        UpstreamService::GwSqs,
        UpstreamService::GwFunction,
        UpstreamService::GwRdb,
        UpstreamService::GwKvstore,
        UpstreamService::GwRdbMgmt,
    ];
    for svc in all {
        assert!(!svc.as_str().contains("nfs"));
    }
}

#[test]
fn kvstore_control_routing_host_sigv4_disabled_and_conflicts() {
    let cfg = RouterConfig {
        admin_console_host: Some("admin.gamja.local".into()),
        kvstore_host: Some("kvstore.gamja.local".into()),
        kvstore_enabled: true,
        ..RouterConfig::unified_default()
    };

    let kv_auth = sigv4_header("kvstore");
    let ec_auth = sigv4_header("elasticache");
    let iam_auth = sigv4_header("iam");
    let s3_auth = sigv4_header("s3");

    // Dedicated kvstore_host routes to GwKvstore on Control role (plain or matching SigV4).
    for auth in [None, Some(kv_auth.as_str()), Some(ec_auth.as_str())] {
        assert_eq!(
            route(
                EdgeRole::Control,
                &cfg,
                &RequestMeta {
                    method: "POST",
                    host: Some("kvstore.gamja.local"),
                    path: "/",
                    authorization: auth,
                    ..RequestMeta::default()
                }
            ),
            RouteTarget::Proxy(UpstreamService::GwKvstore)
        );
    }

    // Matching SigV4 services on shared host route to GwKvstore on Control role.
    for auth in [kv_auth.as_str(), ec_auth.as_str()] {
        assert_eq!(
            route(
                EdgeRole::Control,
                &cfg,
                &RequestMeta {
                    method: "POST",
                    path: "/",
                    authorization: Some(auth),
                    ..RequestMeta::default()
                }
            ),
            RouteTarget::Proxy(UpstreamService::GwKvstore)
        );
    }

    // Data role denies kvstore_host fail-closed.
    assert!(matches!(
        route(
            EdgeRole::Data,
            &cfg,
            &RequestMeta {
                method: "GET",
                host: Some("kvstore.gamja.local"),
                path: "/v1/kvstore/clusters",
                ..RequestMeta::default()
            }
        ),
        RouteTarget::Deny { status: 404, .. }
    ));

    // Conflicting control paths or SigV4 services on kvstore routes are denied even when enabled.
    let enabled_with_rdb = RouterConfig {
        rdb_mgmt_enabled: true,
        ..cfg.clone()
    };
    for conflicting in [
        RequestMeta {
            method: "GET",
            host: Some("kvstore.gamja.local"),
            path: "/v1/sys/seal-status",
            ..RequestMeta::default()
        },
        RequestMeta {
            method: "GET",
            path: "/v1/sys/seal-status",
            query: Some("Action=DescribeCacheClusters&Version=2015-02-02"),
            ..RequestMeta::default()
        },
        RequestMeta {
            method: "GET",
            host: Some("kvstore.gamja.local"),
            path: "/console/",
            ..RequestMeta::default()
        },
        RequestMeta {
            method: "GET",
            host: Some("kvstore.gamja.local"),
            path: "/v1/rdb/clusters",
            ..RequestMeta::default()
        },
        RequestMeta {
            method: "GET",
            path: "/console/api/admin/users",
            query: Some("Action=DescribeCacheClusters&Version=2015-02-02"),
            ..RequestMeta::default()
        },
        RequestMeta {
            method: "GET",
            path: "/v1/rdb/clusters",
            query: Some("Action=DescribeCacheClusters&Version=2015-02-02"),
            ..RequestMeta::default()
        },
    ] {
        assert!(
            matches!(
                route(EdgeRole::Control, &enabled_with_rdb, &conflicting),
                RouteTarget::Deny { status: 404, .. }
            ),
            "conflicting kvstore signal must be denied: {conflicting:?}"
        );
    }
    for conflicting in [iam_auth.as_str(), s3_auth.as_str()] {
        assert!(matches!(
            route(
                EdgeRole::Control,
                &cfg,
                &RequestMeta {
                    method: "GET",
                    path: "/v1/kvstore/clusters",
                    authorization: Some(conflicting),
                    ..RequestMeta::default()
                }
            ),
            RouteTarget::Deny { status: 404, .. }
        ));
    }

    // With kvstore_enabled=false, every kvstore signal is denied fail-closed on Control
    // (including dedicated host at root/non-root and conflicting service classifications).
    let disabled = RouterConfig {
        kvstore_enabled: false,
        rdb_mgmt_enabled: true,
        ..cfg
    };
    for meta in [
        RequestMeta {
            method: "GET",
            host: Some("kvstore.gamja.local"),
            path: "/",
            ..RequestMeta::default()
        },
        RequestMeta {
            method: "GET",
            host: Some("kvstore.gamja.local"),
            path: "/v1/kvstore/clusters",
            ..RequestMeta::default()
        },
        RequestMeta {
            method: "GET",
            host: Some("kvstore.gamja.local"),
            path: "/console/",
            ..RequestMeta::default()
        },
        RequestMeta {
            method: "GET",
            host: Some("kvstore.gamja.local"),
            path: "/console/api/admin/users",
            ..RequestMeta::default()
        },
        RequestMeta {
            method: "GET",
            host: Some("kvstore.gamja.local"),
            path: "/v1/rdb/clusters",
            ..RequestMeta::default()
        },
        RequestMeta {
            method: "POST",
            host: Some("kvstore.gamja.local"),
            path: "/",
            authorization: Some(&iam_auth),
            ..RequestMeta::default()
        },
        RequestMeta {
            method: "GET",
            path: "/v1/kvstore/clusters",
            ..RequestMeta::default()
        },
        RequestMeta {
            method: "GET",
            path: "/v1/kvstore/clusters",
            authorization: Some(&iam_auth),
            ..RequestMeta::default()
        },
        RequestMeta {
            method: "POST",
            path: "/",
            authorization: Some(&ec_auth),
            ..RequestMeta::default()
        },
        RequestMeta {
            method: "POST",
            path: "/",
            query: Some("Action=DescribeCacheClusters&Version=2015-02-02"),
            ..RequestMeta::default()
        },
        RequestMeta {
            method: "POST",
            path: "/",
            query: Some("Action=DescribeCacheClusters&Version=2015-02-02"),
            authorization: Some(&iam_auth),
            ..RequestMeta::default()
        },
        RequestMeta {
            method: "GET",
            path: "/console/",
            query: Some("Action=DescribeCacheClusters&Version=2015-02-02"),
            ..RequestMeta::default()
        },
    ] {
        assert!(
            matches!(
                route(EdgeRole::Control, &disabled, &meta),
                RouteTarget::Deny { status: 404, .. }
            ),
            "kvstore_enabled=false must deny {meta:?}"
        );
    }
}

#[test]
fn decode_once_for_root_and_denial_and_skip_for_header_scope() {
    use matchers::DECODED_PAIRS;
    let cfg = RouterConfig::default();
    let query = (0..1000)
        .map(|i| format!("prefix=key%2F{i}"))
        .collect::<Vec<_>>()
        .join("&");
    let check = |meta: RequestMeta<'_>, expected, count| {
        DECODED_PAIRS.set(0);
        assert_eq!(route(EdgeRole::Data, &cfg, &meta), expected);
        assert_eq!(DECODED_PAIRS.get(), count);
    };
    let root = RequestMeta {
        host: Some("localhost"),
        query: Some(&query),
        ..req("GET", "/")
    };
    let redirect = RouteTarget::Redirect {
        status: 302,
        location: "/console/",
    };
    check(root, redirect, 1000);
    let denial = RequestMeta {
        path: "/auth/v1/denials",
        console_session_present: true,
        ..root
    };
    check(
        denial,
        RouteTarget::Proxy(UpstreamService::ConsoleUser),
        1000,
    );
    let s3 = RouteTarget::Proxy(UpstreamService::GwS3);
    for marker in ["%58-Amz-Credential=bad", "X-Amz-%53ignature="] {
        check(
            RequestMeta {
                query: Some(marker),
                ..denial
            },
            s3,
            1,
        );
        check(
            RequestMeta {
                query: Some(marker),
                ..root
            },
            redirect,
            1,
        );
    }
    let signed = "%58-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-%43redential=a/d/r/iam/aws4_request";
    let header = sigv4_header("s3");
    check(
        RequestMeta {
            authorization: Some(&header),
            query: Some(signed),
            ..root
        },
        s3,
        0,
    );
    let last_invalid = format!("{signed}&X-Amz-Credential=bad");
    check(
        RequestMeta {
            query: Some(&last_invalid),
            ..root
        },
        redirect,
        3,
    );
}

#[test]
fn only_selected_console_gets_stream_deadline() {
    for (service, path) in [
        (UpstreamService::ConsoleAdmin, "/console/api/events/stream"),
        (
            UpstreamService::ConsoleUser,
            "/console/api/user/events/stream",
        ),
    ] {
        assert!(is_sse_request(service, "GET", path));
        assert!(!is_sse_request(service, "POST", path));
        assert!(!is_sse_request(UpstreamService::GwS3, "GET", path));
        assert!(!is_sse_request(service, "GET", &format!("{path}/extra")));
    }
}

#[test]
fn branch_requires_exact_signed_data_route() {
    let cfg = RouterConfig::unified_default();
    let scope = sigv4_header(ServiceId::Branch.sigv4_name());
    let wrong = sigv4_header("kms");
    let path = format!(
        "/branch/v1/{}",
        contracts::request_id::Ulid::try_new().unwrap()
    );
    let mut request = req("POST", &path);
    let denied = |role, request: &RequestMeta<'_>| {
        assert!(matches!(
            route(role, &cfg, request),
            RouteTarget::Deny { .. }
        ))
    };
    denied(EdgeRole::Data, &request);
    request.authorization = Some(&wrong);
    denied(EdgeRole::Data, &request);
    request.authorization = Some(&scope);
    denied(EdgeRole::Control, &request);
    assert_eq!(
        route(EdgeRole::Data, &cfg, &request),
        RouteTarget::Proxy(UpstreamService::ConsoleUser)
    );
    request.query = Some("scope=main");
    denied(EdgeRole::Data, &request);
    request.query = None;
    request.path = "/branch/v1/not-a-nonce";
    denied(EdgeRole::Data, &request);
}

#[test]
fn stack_requires_matching_signed_data_route() {
    let cfg = RouterConfig::unified_default();
    let scope = sigv4_header(ServiceId::Stack.sigv4_name());
    let other = sigv4_header("kms");
    let mut request = req("POST", contracts::public_api::STACK_PATH);
    let denied = |role, request: &RequestMeta<'_>| {
        assert!(matches!(
            route(role, &cfg, request),
            RouteTarget::Deny { .. }
        ))
    };
    denied(EdgeRole::Data, &request);
    request.authorization = Some(&other);
    denied(EdgeRole::Data, &request);
    request.authorization = Some(&scope);
    denied(EdgeRole::Control, &request);
    assert_eq!(
        route(EdgeRole::Data, &cfg, &request),
        RouteTarget::Proxy(UpstreamService::IdVault)
    );
    request.amz_target = Some("TrentService.Encrypt");
    denied(EdgeRole::Data, &request);
    request.amz_target = None;
    request.path = "/stack/v1/unregistered";
    denied(EdgeRole::Data, &request);
}

#[test]
fn stack_iam_routes_only_exact_console_operations() {
    let cfg = RouterConfig::unified_default();
    let plain = sigv4_header("iam");
    let signed = plain.replace(
        "SignedHeaders=host,",
        "SignedHeaders=host;x-gamja-stack-mutation,",
    );
    for collection in ["policies", "roles"] {
        let base = format!("/auth/v1/authz/{collection}");
        for (method, suffix, ok) in [
            ("POST", "", true),
            ("GET", "", false),
            ("PUT", "/root/orders", true),
            ("GET", "/root/orders", true),
            ("DELETE", "/root/orders", true),
            ("POST", "/root/orders", false),
            ("PUT", "/root/orders/extra", false),
        ] {
            let path = format!("{base}{suffix}");
            let mut request = RequestMeta {
                authorization: Some(&signed),
                ..req(method, &path)
            };
            let control = route(EdgeRole::Control, &cfg, &request);
            if ok {
                assert_eq!(control, RouteTarget::Proxy(UpstreamService::ConsoleAdmin));
            } else {
                assert!(matches!(control, RouteTarget::Deny { .. }));
            }
            assert!(matches!(
                route(EdgeRole::Data, &cfg, &request),
                RouteTarget::Deny { .. }
            ));
            request.authorization = Some(&plain);
            assert!(matches!(
                route(EdgeRole::Control, &cfg, &request),
                RouteTarget::Deny { .. }
            ));
        }
    }
}

#[test]
fn sigv4_scope_parsing_matches_canonical_rules_for_valid_and_malformed_inputs() {
    assert_eq!(
        extract_sigv4_service(
            Some(
                "AWS4-HMAC-SHA256 Credential=AKIA/20261209/eu-west-1/s3/aws4_request, SignedHeaders=host, Signature=deadbeef"
            ),
            None
        )
        .as_deref(),
        Some("s3")
    );
    assert_eq!(
        extract_sigv4_service(
            None,
            Some(
                "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIA%2F20261209%2Feu-west-1%2Fdynamodb%2Faws4_request"
            )
        )
        .as_deref(),
        Some("dynamodb")
    );

    for bad_scope in [
        "AKIA/20261209/s3/aws4_request", // missing region (4 components)
        "AKIA/20261209/us-east-1/s3/aws4_request/more", // 6 components
        "AKIA/20261209//s3/aws4_request", // empty region
        "AKIA//us-east-1/s3/aws4_request", // empty date
        "/20261209/us-east-1/s3/aws4_request", // empty access key
        "AKIA/20261209/us-east-1//aws4_request", // empty service
        "AKIA/20261209/us-east-1/s3/not_aws4", // wrong terminator
    ] {
        let header = format!(
            "AWS4-HMAC-SHA256 Credential={bad_scope}, SignedHeaders=host, Signature=deadbeef"
        );
        assert_eq!(
            extract_sigv4_service(Some(&header), None),
            None,
            "header scope {bad_scope:?} must be rejected"
        );
        let query = format!("X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential={bad_scope}");
        assert_eq!(
            extract_sigv4_service(None, Some(&query)),
            None,
            "presigned scope {bad_scope:?} must be rejected"
        );
    }

    for bad_header in [
        "AWS4-HMAC-SHA256X Credential=AKIA/20261209/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=ab",
        "AWS4-HMAC-SHA256 Credential=AKIA/20261209/us-east-1/s3/aws4_request",
        "AWS4-HMAC-SHA256 Credential=AKIA/20261209/us-east-1/s3/aws4_request, Credential=AKIA/20261209/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=ab",
    ] {
        assert_eq!(
            extract_sigv4_service(Some(bad_header), None),
            None,
            "malformed header {bad_header:?} must be rejected"
        );
    }
}
