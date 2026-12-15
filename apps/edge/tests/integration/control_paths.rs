//! #647: `gamja-edge control-paths` is the deploy SSOT for the data-host -> `--role control`
//! split; every printed rule must agree with the data-role router predicate.

use gamja_edge::router::{
    EdgeRole, RequestMeta, RouteTarget, RouterConfig, render_control_paths, route,
};

fn data_denies(path: &str) -> bool {
    let cfg = RouterConfig::unified_default();
    let req = RequestMeta {
        method: "GET",
        path,
        ..Default::default()
    };
    matches!(route(EdgeRole::Data, &cfg, &req), RouteTarget::Deny { .. })
}

#[test]
fn rendered_control_paths_match_the_data_role_router() {
    let rendered = render_control_paths();
    assert!(rendered.contains("include under /console/api/admin\n"));
    assert!(rendered.contains("include under /scim\n"));
    assert!(rendered.contains("exclude exact /auth/v1/authz/capabilities\n"));
    // Internal-only id-vault management is never in the public forward set.
    assert!(!rendered.contains("/v1/sys"), "{rendered}");
    assert!(!rendered.contains("/v1/idp/"), "{rendered}");
    for line in rendered.lines() {
        let fields: Vec<&str> = line.split(' ').collect();
        let [verb, kind, path] = fields[..] else {
            panic!("malformed control-paths line: {line}");
        };
        let mut probes = vec![path.to_owned()];
        match kind {
            "under" => probes.push(format!("{path}/x")),
            "exact" => {}
            other => panic!("unknown rule kind {other}"),
        }
        for probe in probes {
            assert_eq!(
                data_denies(&probe),
                verb == "include",
                "{line} probe {probe}"
            );
        }
    }
}

#[test]
fn user_console_and_streaming_paths_stay_on_the_data_role() {
    for path in [
        "/console/",
        "/console/user/",
        "/console/api/user/objects",
        "/auth/local/login",
        "/v2/",
        "/dav/x",
        "/bucket/key",
    ] {
        assert!(!data_denies(path), "{path} must stay on --role data");
    }
}

#[test]
fn internal_id_vault_management_is_rejected_on_the_public_data_role() {
    for path in [
        "/v1/sys/init",
        "/v1/sys/seal",
        "/v1/idp/tenants",
        "/v1/idp/users/u1",
        "/v1/idp/groups",
        "/v1/idp/clients",
        "/v1/idp/settings/email",
        "/v1/idp/jwks/rotate",
        "/v1/idp/simulate-token",
    ] {
        assert!(data_denies(path), "{path} must be denied on --role data");
    }
}

#[test]
fn s3_requests_win_over_overlapping_control_paths() {
    use gamja_edge::router::UpstreamService;
    let s3 = "AWS4-HMAC-SHA256 Credential=AKIA/20261209/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=ab";
    let iam = "AWS4-HMAC-SHA256 Credential=AKIA/20261209/us-east-1/iam/aws4_request, SignedHeaders=host, Signature=ab";
    let presigned = "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIA%2F20261209%2Fus-east-1%2Fs3%2Faws4_request";
    let unified = RouterConfig::unified_default();
    let dedicated = RouterConfig {
        s3_host: Some("s3.gamja.local".into()),
        ..RouterConfig::unified_default()
    };
    let gw_s3 = RouteTarget::Proxy(UpstreamService::GwS3);
    for path in [
        "/console/api/admin/obj",
        "/v1/sys/init",
        "/scim/v2/Users",
        "/v1/secret/data/k",
    ] {
        let signed = RequestMeta {
            method: "PUT",
            path,
            authorization: Some(s3),
            ..Default::default()
        };
        assert_eq!(
            route(EdgeRole::Data, &unified, &signed),
            gw_s3,
            "signed {path}"
        );
        let pre = RequestMeta {
            method: "GET",
            path,
            query: Some(presigned),
            ..Default::default()
        };
        assert_eq!(
            route(EdgeRole::Data, &unified, &pre),
            gw_s3,
            "presigned {path}"
        );
        for host in ["s3.gamja.local", "bucket.s3.gamja.local:443"] {
            let anon = RequestMeta {
                host: Some(host),
                method: "GET",
                path,
                ..Default::default()
            };
            assert_eq!(
                route(EdgeRole::Data, &dedicated, &anon),
                gw_s3,
                "{host} {path}"
            );
            let wrong = RequestMeta {
                authorization: Some(iam),
                ..anon
            };
            assert!(
                matches!(
                    route(EdgeRole::Data, &dedicated, &wrong),
                    RouteTarget::Deny { .. }
                ),
                "{host} {path} iam"
            );
        }
        // Without an S3 signal the same path never leaves the control route table.
        let target = route(
            EdgeRole::Data,
            &unified,
            &RequestMeta {
                method: "GET",
                path,
                ..Default::default()
            },
        );
        assert_ne!(target, gw_s3, "unsigned {path}");
    }
    // An S3 signature never smuggles a request onto another dedicated host or AMZ target.
    let dedicated_registry = RouterConfig {
        registry_host: Some("registry.gamja.local".into()),
        ..RouterConfig::unified_default()
    };
    let cross = RequestMeta {
        host: Some("registry.gamja.local"),
        method: "PUT",
        path: "/console/api/admin/obj",
        authorization: Some(s3),
        ..Default::default()
    };
    assert!(matches!(
        route(EdgeRole::Data, &dedicated_registry, &cross),
        RouteTarget::Deny { .. }
    ));
    let targeted = RequestMeta {
        method: "POST",
        path: "/",
        authorization: Some(s3),
        amz_target: Some("AmazonSQS.SendMessage"),
        ..Default::default()
    };
    assert!(matches!(
        route(EdgeRole::Data, &unified, &targeted),
        RouteTarget::Deny { .. }
    ));
}
