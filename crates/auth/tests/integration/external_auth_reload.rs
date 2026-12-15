use crate::common;
use auth::{Authority, ExternalAuthState, OidcConfig, ScimConfig, parse_saml_idp_metadata_xml};
use common::{loopback_cfg, mem_tables, secret};
use contracts::ops::WorkloadOidcIssuerConfig;
use model::Result;

const CERT: &str = "MIIC5jCCAc6gAwIBAgIUCntG2JQrVu62BmHaufSz13RgYtIwDQYJKoZIhvcNAQELBQAwEzERMA8GA1UEAwwIbW9jay1pZHAwHhcNMjYxMTI3MTcxOTAzWhcNMjcxMTI3MTcxOTAzWjATMREwDwYDVQQDDAhtb2NrLWlkcDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBANIHwL5pXVLjMrz4GxAz8ty1sstuXF1HQb5Cbm3pCLUA41ztLhIz78ZcsjZhfzWnaawQhTFmKSQYk1ts84F+lc0TRuiXyTSQtr8xpSKlNWFEgrrpQJLu0/S3lxZkbAVUEcJd9PYRNeD83zsGYGw7p9BQ/INFFE0RUFmMYcA+4FZ4jK9LsKUmN17RadSFL1hhK5cH+zII9LMXFmLKLUMVR9OZNwBpCTC3UbK7o7AYz13etU1/Bkl+CGCDqEAPuRtwIsi6OZrCf4gR9amtzLLaVUPTzN/vR39bD9nFzFH+X7A8IrR9kFTJRK/zEDq0S11DFKeefeYFuzKwrBClWB/J1lkCAwEAAaMyMDAwHQYDVR0OBBYEFDEfON5PLk+a9Md8J/Ayey9/lqMSMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBAIF7cc5R+x9kqnH8XrDK9exg7ZVE/MHIHPX/jPJYOQPQipMwC1vHakqk2pjMBTJRwBOt4rpBuSB4vETDjNL1p55HYBXQfCcF88hj+EwfLIn7V6HlB2jBYw3OuxsLfOpKC2oErG4z8YaNp5rbm/+PAfEV/b7HNn+3EFN9SfLDOByqUJ67lHHby6VuLzug7JxIEbzSUloKdOlUvaPTl67KfvycvcdJHKrY25KMfJPIxmWC/PlZUM+wMqQ+uxukrEquNQmfFuQtuvp6TqNWPgbw0qbr8PX3G29w3zCZ6o7WnQ+eQQPCoOeg9P1rJfKn/eylfAJ0kuaMrVeLXLdu1nafS5M=";
const P256: &str = "MIIBWzCCAQCgAwIBAgIUaBBHKLdeHyuvKVFssAdZbt9suDswCgYIKoZIzj0EAwIwEzERMA8GA1UEAwwIcml2ZXItNDIwHhcNMjYxMjEyMTAzMDQyWhcNMjcwMTExMTAzMDQyWjATMREwDwYDVQQDDAhyaXZlci00MjBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABG7szfELW2AzyZMN8E3yWhASvYBwbs3V5p0C0i6B8zykZWIjdm12JpZCqRgkGcotGnjozdKurFXhV98dlZGuwy6jMjAwMB0GA1UdDgQWBBRo0qwoAROaA9YOw0Lc2MRHc51AgDAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0kAMEYCIQDhmFDfpo9aRbjlmsL1IyZK6St2kMC/jUrIeKcoDg6MKQIhAIaqvpnfcHyCsX4ir1mBEp4k63hIO5B9Fhj435NSJ3tY";

const P384: &str = "MIIBjzCCARWgAwIBAgIUWVI5fglsW7WA1kBVoyK5EvIh1ZAwCgYIKoZIzj0EAwIwDzENMAsGA1UEAwwEdGVzdDAeFw0yNjEyMTIxNzMyNDNaFw0yNzAxMTExNzMyNDNaMA8xDTALBgNVBAMMBHRlc3QwdjAQBgcqhkjOPQIBBgUrgQQAIgNiAAT7HiPv9AvYwzqYgRbXknoYeBiu2TY+CkXpCu7LdTnr+MORwnrKFonMrPfSjtjWpUXcD7Yp1+7XdvGBqU9u7JnNhjGjA3FfBTEhl9kMtA+Rvxvare3Qro+RjzAamNEKsbGjMjAwMB0GA1UdDgQWBBSaAn4kOAwWoMSJZnn+BoEKXYanVzAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA2gAMGUCMCdkVr53evW6ZK5DgH0CM6IHq8NPek0iwaAGrAHcwTA0DR3H1G6lqf2wjXoGs5GRawIxAK4MJl4/VCcE65hfCjo+ownt2W7E7bl46wd/TQtxN/RlgQYRbIK+YIQ3Vl9B9D3kdw==";

const LOCAL_SSO: &str = r#"<SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="http://127.0.0.1:9443/sso"/>"#;

fn metadata(entity_id: &str, keys: &str, services: &str) -> String {
    format!(
        r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{entity_id}">
  <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    {keys}
    {services}
  </IDPSSODescriptor>
</EntityDescriptor>"#
    )
}

fn descriptor(usage: &str, cert: &str) -> String {
    format!(
        r#"<KeyDescriptor {usage}><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>{cert}</X509Certificate></X509Data></KeyInfo></KeyDescriptor>"#
    )
}

#[test]
fn metadata_pins_one_certificate_at_the_highest_signing_priority() -> Result<()> {
    let signing = descriptor(r#"use="signing""#, CERT);
    let encryption = descriptor(r#"use="encryption""#, P256);
    let unspecified = descriptor("", P256);
    let duplicate = descriptor(
        r#"use="signing""#,
        &format!("{}\n {}", &CERT[..64], &CERT[64..]),
    );
    for (keys, expected) in [
        (format!("{encryption}{signing}"), CERT),
        (format!("{signing}{encryption}"), CERT),
        (format!("{unspecified}{signing}"), CERT),
        (format!("{signing}{duplicate}"), CERT),
        (format!("{unspecified}{unspecified}"), P256),
    ] {
        let xml = metadata("https://river-42.example.org/saml", &keys, LOCAL_SSO);
        let cfg = parse_saml_idp_metadata_xml(&xml, None, true)?;
        assert_eq!(cfg.core.entity_id, "https://river-42.example.org/saml");
        assert_eq!(
            cfg.idp_certificate_pem
                .lines()
                .filter(|line| !line.starts_with('-'))
                .collect::<String>(),
            expected
        );
    }
    Ok(())
}

#[test]
fn metadata_requires_complete_certificates_with_supported_signing_keys()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use model::binary::der::read_der_tlv;

    let import = |cert: &str| {
        let keys = descriptor(r#"use="signing""#, cert);
        parse_saml_idp_metadata_xml(
            &metadata("https://idp.example.com/saml", &keys, LOCAL_SSO),
            None,
            true,
        )
    };
    import(P256)?;
    assert!(import(P384).is_err());

    let der = STANDARD.decode(P256)?;
    // Change only the named curve to an unsupported OID, keeping the point length.
    let curve = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
    let start = der
        .windows(curve.len())
        .position(|w| w == curve)
        .ok_or("missing P-256 OID")?;
    let mut wrong_curve = der.clone();
    wrong_curve[start + curve.len() - 1] = 0x08;
    assert!(import(&STANDARD.encode(wrong_curve)).is_err());

    let mut trailing = der.clone();
    trailing.push(0);
    assert!(import(&STANDARD.encode(trailing)).is_err());

    // Keep the complete TBSCertificate and adjust the outer SEQUENCE length.
    let (_, body) = read_der_tlv(&der, 0x30)?;
    let (signature_fields, _) = read_der_tlv(body, 0x30)?;
    let tbs_len = body.len() - signature_fields.len();
    let mut incomplete = vec![0x30, 0x82];
    incomplete.extend_from_slice(&u16::try_from(tbs_len)?.to_be_bytes());
    incomplete.extend_from_slice(&body[..tbs_len]);
    assert!(import(&STANDARD.encode(incomplete)).is_err());
    Ok(())
}

#[test]
fn metadata_rejects_missing_malformed_or_ambiguous_signing_material() {
    let signing = descriptor(r#"use="signing""#, CERT);
    let unspecified = descriptor("", P256);
    let second = descriptor(r#"use="signing""#, P256);
    for (case, keys) in [
        (
            "foreign key info",
            signing.replace("http://www.w3.org/2000/09/xmldsig#", "urn:other"),
        ),
        (
            "qualified use",
            descriptor(r#"xmlns:x="urn:other" x:use="signing""#, CERT),
        ),
        (
            "nested certificate content",
            descriptor("", &format!("<Value>{CERT}</Value>")),
        ),
        ("encryption only", descriptor(r#"use="encryption""#, CERT)),
        (
            "outside descriptor",
            format!("<X509Certificate>{CERT}</X509Certificate>"),
        ),
        ("nested", format!("<Extensions>{signing}</Extensions>")),
        (
            "unsupported use",
            format!("{signing}{}", descriptor(r#"use="other""#, CERT)),
        ),
        (
            "duplicate use",
            descriptor(r#"use="signing" use="encryption""#, CERT),
        ),
        (
            "missing key",
            format!(r#"{unspecified}<KeyDescriptor use="signing"/>"#),
        ),
        (
            "invalid base64",
            format!("{signing}{}", descriptor(r#"use="signing""#, "!")),
        ),
        (
            "invalid DER",
            format!("{unspecified}{}", descriptor(r#"use="signing""#, "MAA=")),
        ),
        ("distinct signing", format!("{signing}{second}")),
        (
            "distinct unspecified",
            format!("{unspecified}{}", descriptor("", CERT)),
        ),
        (
            "same descriptor",
            signing.replace(
                "</X509Data>",
                &format!("<X509Certificate>{P256}</X509Certificate></X509Data>"),
            ),
        ),
    ] {
        assert!(
            parse_saml_idp_metadata_xml(
                &metadata("https://idp.example.com/saml", &keys, LOCAL_SSO),
                None,
                true
            )
            .is_err(),
            "{case}"
        );
    }
}

#[tokio::test]
async fn authority_live_external_auth_reload_and_saml_xml_validation() -> Result<()> {
    let authority = Authority::new(
        mem_tables(),
        loopback_cfg("http://127.0.0.1:39000", Some("reload-test-pass-123")),
    )
    .await?;
    assert!(
        authority.active_external_auth().oidc.is_none()
            && authority.active_external_auth().saml.is_none()
            && !authority.active_external_auth().scim.enabled
            && authority.list_workload_oidc_issuers().await?.is_empty()
    );

    let saml_xml = metadata(
        "https://idp.example.com/saml",
        &descriptor(r#"use="signing""#, CERT),
        LOCAL_SSO,
    );
    let saml_cfg = parse_saml_idp_metadata_xml(&saml_xml, Some("urn:gamja:sp".into()), true)?;
    assert_eq!(
        (
            saml_cfg.core.entity_id.as_str(),
            saml_cfg.core.sso_url.as_str()
        ),
        ("https://idp.example.com/saml", "http://127.0.0.1:9443/sso")
    );

    let wl = WorkloadOidcIssuerConfig {
        operator_bindings: vec![],
        name: "k8s-dev".into(),
        issuer_url: "http://127.0.0.1:9445".into(),
        audiences: vec!["sts.gamja.internal".into()],
        allowed_algorithms: Vec::new(),
        jwks_uri_override: Some("http://127.0.0.1:9445/openid/v1/jwks".into()),
        enabled: true,
    };
    let mut oidc = OidcConfig::new("http://127.0.0.1:9444", "gamja-console");
    oidc.client_secret = Some(secret("secret-val-12345"));
    authority
        .reload_external_auth(ExternalAuthState {
            oidc: Some(oidc),
            saml: Some(saml_cfg),
            scim: ScimConfig {
                enabled: true,
                static_bearer_token: Some(secret("scim_live_token_abc")),
                ..ScimConfig::new()
            },
        })
        .await?;
    let saved_wl = authority
        .replace_workload_oidc_issuers(vec![wl.clone()])
        .await?;

    let active = authority.active_external_auth();
    assert!(
        active.oidc.is_some()
            && active.saml.is_some()
            && active.scim.enabled
            && saved_wl.len() == 1
            && saved_wl[0].name == "k8s-dev"
    );

    // Invalid workload issuer replacement fails closed without clobbering _gamja.idp.oidc.
    let mut dup = wl.clone();
    dup.name = "K8S-DEV".into();
    assert!(
        authority
            .replace_workload_oidc_issuers(vec![wl, dup])
            .await
            .is_err()
    );
    assert_eq!(authority.list_workload_oidc_issuers().await?.len(), 1);

    let disc = authority.test_oidc_discovery("not a url").await;
    assert!(!disc.ok && disc.error.is_some());
    Ok(())
}

const REDIRECT: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";

#[test]
fn redirect_requires_exact_binding_and_valid_first_location() {
    for binding in [
        "",
        "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
        "HTTP-Redirect",
        &format!("x{REDIRECT}"),
        &format!("{REDIRECT}/"),
    ] {
        let xml = metadata(
            "urn:quartz:directory",
            &descriptor(r#"use="signing""#, CERT),
            &format!(
                r#"<SingleSignOnService Binding="{binding}" Location="https://quartz.example/sso"/>"#
            ),
        );
        let err = parse_saml_idp_metadata_xml(&xml, None, false).unwrap_err();
        assert!(err.to_string().contains("HTTP-Redirect binding"));
    }
    for location in [
        "",
        "relative",
        "https:quartz.example",
        "https://quartz.example/?bad=%GG",
        "https://quartz.example/#fragment",
        "https://quartz.example/?%53AMLRequest=bad",
    ] {
        let xml = metadata(
            "urn:quartz:directory",
            &descriptor(r#"use="signing""#, CERT),
            &format!(
                r#"<SingleSignOnService Binding="{REDIRECT}" Location="{location}"/>
        <SingleSignOnService Binding="{REDIRECT}" Location="https://quartz.example/other"/>"#
            ),
        );
        assert!(parse_saml_idp_metadata_xml(&xml, None, false).is_err());
    }
}

#[tokio::test]
async fn redirect_round_trips_after_reload_and_rejects_reserved_names()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let xml = metadata(
        "urn:quartz:directory",
        &descriptor(r#"use="signing""#, CERT),
        &format!(
            r#"<SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://quartz.example/post"/>
    <SingleSignOnService Binding="{REDIRECT}" Location="https://quartz.example/start?tenant=a%2Bb&amp;zone=n"/>
    <SingleSignOnService Binding="{REDIRECT}" Location="https://quartz.example/later"/>"#
        ),
    );
    let cfg = parse_saml_idp_metadata_xml(&xml, Some("urn:quartz:雪&ice".into()), false)?;
    let mut wire = serde_json::to_value(&cfg).unwrap();
    assert_eq!(wire["request_binding"], REDIRECT);
    wire["request_binding"] = "HTTP-POST".into();
    assert!(serde_json::from_value::<auth::SamlConfig>(wire.clone()).is_err());
    wire.as_object_mut().unwrap().remove("request_binding");
    let direct: auth::SamlConfig = serde_json::from_value(wire).unwrap();
    assert_eq!(direct, cfg);
    let authority = Authority::new(
        mem_tables(),
        loopback_cfg("http://127.0.0.1:39000", Some("reload-test-pass-123")),
    )
    .await?;
    let mut next = (*authority.active_external_auth()).clone();
    next.saml = Some(cfg.clone());
    authority.reload_external_auth(next.clone()).await?;
    assert_eq!(authority.redacted_snapshot().saml.unwrap().core, cfg.core);
    for key in [
        "SAMLRequest",
        "SAMLResponse",
        "RelayState",
        "SigAlg",
        "Signature",
        "SAMLEncoding",
        "%52elayState",
    ] {
        next.saml.as_mut().unwrap().core.sso_url =
            format!("https://quartz.example/start?tenant=a&{key}=x");
        assert!(authority.reload_external_auth(next.clone()).await.is_err());
    }
    let start = authority.saml_start().await?;
    let url = url::Url::parse(&start.authorization_url).unwrap();
    let query = url
        .query()
        .unwrap()
        .strip_prefix("tenant=a%2Bb&zone=n&")
        .unwrap();
    let fields: Vec<_> = url.query_pairs().skip(2).collect();
    assert_eq!(fields.len(), 2);
    assert_eq!(fields[0].0, "SAMLRequest");
    assert_eq!(fields[1].0, "RelayState");
    let state = &fields[1].1;
    assert!(!state.is_empty());
    let request = common::decode_redirect_request(&fields[0].1);
    let instant = request
        .split_once("IssueInstant=\"")
        .unwrap()
        .1
        .split('"')
        .next()
        .unwrap();
    assert_eq!(
        request,
        format!(
            r#"<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_{state}" Version="2.0" IssueInstant="{instant}" Destination="https://quartz.example/start?tenant=a%2Bb&amp;zone=n" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" AssertionConsumerServiceURL="http://127.0.0.1:39000/auth/saml/acs"><saml:Issuer>urn:quartz:雪&amp;ice</saml:Issuer></samlp:AuthnRequest>"#
        )
    );
    verify_redirect_signature_fixture(query, &fields[0].1, state)?;
    Ok(())
}

// The SP advertises unsigned requests. A test signer covers only the binding
// query bytes, independently reconstructed from the decoded fields.
fn verify_redirect_signature_fixture(
    query: &str,
    request: &str,
    state: &str,
) -> std::result::Result<(), &'static str> {
    use model::encoding::uri_encode;
    use ring::{
        rand::SystemRandom,
        signature::{self, KeyPair},
    };
    let rng = SystemRandom::new();
    let alg = &signature::ECDSA_P256_SHA256_FIXED_SIGNING;
    let pkcs8 = signature::EcdsaKeyPair::generate_pkcs8(alg, &rng)
        .map_err(|_| "failed to generate test signing key")?;
    let key = signature::EcdsaKeyPair::from_pkcs8(alg, pkcs8.as_ref(), &rng)
        .map_err(|_| "failed to load generated test signing key")?;
    let sig_alg = uri_encode(b"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256");
    let signed = format!("{query}&SigAlg={sig_alg}");
    let signature = key
        .sign(&rng, signed.as_bytes())
        .map_err(|_| "failed to sign redirect query")?;
    let verifier =
        signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, key.public_key());
    let canonical = format!(
        "SAMLRequest={}&RelayState={}&SigAlg={sig_alg}",
        uri_encode(request.as_bytes()),
        uri_encode(state.as_bytes())
    );
    verifier
        .verify(canonical.as_bytes(), signature.as_ref())
        .map_err(|_| "failed to verify reconstructed redirect query")?;
    assert!(
        verifier
            .verify(
                canonical.replace("RelayState=", "RelayState=x").as_bytes(),
                signature.as_ref()
            )
            .is_err()
    );
    Ok(())
}
