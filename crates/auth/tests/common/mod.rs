#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::disallowed_methods,
    clippy::disallowed_types,
    clippy::too_many_arguments,
    clippy::type_complexity
)]
use auth::{
    Authority, Config, PlatformTableClient, SamlConfig,
    authz::{ActorAuthority, UpsertNamespaceInput, UpsertRoleInput},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use contracts::test_support::MemTable;
use model::Result;
use ring::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, net::SocketAddr, sync::Arc};

pub fn mem_tables() -> PlatformTableClient {
    PlatformTableClient::from_unified(Arc::new(MemTable::new()))
}

pub struct Http {
    pub cli: transport::http_client::HttpClient,
    pub base: String,
    pub origin: String,
}
impl Http {
    pub fn new(addr: SocketAddr, origin: &str) -> Self {
        Self {
            cli: transport::http_client::HttpClient::new(Default::default()).unwrap(),
            base: format!("http://{addr}"),
            origin: origin.into(),
        }
    }
    pub fn get(&self, p: &str, ck: Option<&str>) -> transport::http_client::HttpRequest {
        let mut r = transport::http_client::HttpRequest::get(format!("{}{p}", self.base));
        if let Some(c) = ck {
            r = r.header("cookie", &format!("gamja_session={c}")).unwrap();
        }
        r
    }
    pub fn post_raw(
        &self,
        p: &str,
        s: Option<(&str, &str)>,
    ) -> transport::http_client::HttpRequest {
        let mut r = transport::http_client::HttpRequest::post(format!("{}{p}", self.base))
            .header("origin", &self.origin)
            .unwrap();
        if let Some((ck, csrf)) = s {
            r = r.header("cookie", &format!("gamja_session={ck}")).unwrap();
            if !csrf.is_empty() {
                r = r.header("x-csrf-token", csrf).unwrap();
            }
        }
        r
    }
    pub fn post(
        &self,
        p: &str,
        s: Option<(&str, &str)>,
        b: Value,
    ) -> transport::http_client::HttpRequest {
        self.post_raw(p, s).json(&b).unwrap()
    }
    pub async fn send(
        &self,
        req: transport::http_client::HttpRequest,
    ) -> transport::http_client::HttpResponse {
        self.cli.send(req).await.unwrap()
    }
    pub async fn get_st(&self, p: &str, ck: Option<&str>) -> u16 {
        self.send(self.get(p, ck)).await.status.as_u16()
    }
    pub async fn get_json(&self, p: &str, ck: Option<&str>) -> Value {
        self.send(self.get(p, ck)).await.json().unwrap()
    }
    pub async fn post_st(&self, p: &str, s: Option<(&str, &str)>, b: Value) -> u16 {
        self.send(self.post(p, s, b)).await.status.as_u16()
    }
    pub async fn post_json(&self, p: &str, s: Option<(&str, &str)>, b: Value) -> Value {
        self.send(self.post(p, s, b)).await.json().unwrap()
    }
}

pub fn form_body(pairs: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs.iter().copied())
        .finish()
}

pub fn now_secs() -> u64 {
    model::time::now_secs()
}
pub fn secret(v: &str) -> zeroize::Zeroizing<String> {
    zeroize::Zeroizing::new(v.into())
}
pub fn free_addr() -> (SocketAddr, String) {
    let a = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    (a, format!("http://{a}"))
}
pub fn loopback_cfg(origin: &str, pw: Option<&str>) -> Config {
    let mut cfg = Config::new(origin).unwrap();
    cfg.network.allow_insecure_loopback = true;
    cfg.providers.bootstrap_admin_password = pw.map(secret);
    cfg
}
pub fn seed_role(
    auth: &Authority,
    ns: &str,
    name: &str,
    trust_json: &str,
    policy_json: &str,
    allow_console_admin: bool,
) {
    let actor = ActorAuthority::root();
    if auth.authz_store().get_namespace(ns).unwrap().is_none() {
        auth.authz_store()
            .upsert_namespace(
                &actor,
                UpsertNamespaceInput {
                    namespace: ns.into(),
                    display_name: None,
                    description: None,
                    boundary_policy_json: None,
                },
            )
            .unwrap();
    }
    auth.authz_store()
        .upsert_role(
            &actor,
            UpsertRoleInput {
                namespace: ns.into(),
                name: name.into(),
                description: None,
                trust_policy_json: trust_json.into(),
                attached_policies: vec![],
                inline_policy_json: Some(policy_json.into()),
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin,
                enabled: true,
            },
        )
        .unwrap();
}

pub fn seed_default_storage_role(auth: &Authority, issuer: &str, allow_console_admin: bool) {
    let trust = json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": "*",
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {
                "StringEquals": {
                    "gamja:issuer": issuer,
                    "gamja:claim/groups": ["operators"]
                }
            }
        }]
    })
    .to_string();
    let mut statements = vec![
        json!({"Effect": "Allow", "Action": "s3:*", "Resource": "arn:aws:s3:::data/*"}),
        json!({"Effect": "Deny", "Action": "s3:DeleteObject", "Resource": "*"}),
    ];
    if allow_console_admin {
        statements
            .push(json!({"Effect": "Allow", "Action": "iam:DeleteAccessKey", "Resource": "*"}));
    }
    let policy = json!({
        "Version": "2012-10-17",
        "Statement": statements
    })
    .to_string();
    seed_role(
        auth,
        "123456789012",
        "storage",
        &trust,
        &policy,
        allow_console_admin,
    );
}
pub async fn start_oidc(auth: &Authority) -> (auth::LoginStart, BTreeMap<String, String>) {
    let l = auth.oidc_start().await.unwrap();
    let f = url::Url::parse(&l.authorization_url)
        .unwrap()
        .query_pairs()
        .into_owned()
        .collect();
    (l, f)
}

fn tlv(tag: u8, p: &[u8]) -> Vec<u8> {
    let mut o = vec![tag];
    let n = p.len();
    if n < 0x80 {
        o.push(n as u8);
    } else if n < 0x100 {
        o.extend_from_slice(&[0x81, n as u8]);
    } else {
        o.extend_from_slice(&[0x82, (n >> 8) as u8, n as u8]);
    }
    o.extend_from_slice(p);
    o
}
pub fn iso_offset(off: i64) -> String {
    let now = now_secs() as i64 + off;
    let days = now / 86400 + 719468;
    let (era, day) = (days / 146097, days % 146097);
    let yr = (day - day / 1460 + day / 36524 - day / 146096) / 365;
    let doy = day - (365 * yr + yr / 4 - yr / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = (
        doy - (153 * mp + 2) / 5 + 1,
        mp + if mp < 10 { 3 } else { -9 },
    );
    let (y, s) = (yr + era * 400 + i64::from(m <= 2), now.rem_euclid(86400));
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        s / 3600,
        s / 60 % 60,
        s % 60
    )
}

pub fn decode_redirect_request(value: &str) -> String {
    use std::io::Read;
    let bytes = STANDARD.decode(value).unwrap();
    let mut xml = String::new();
    flate2::read::DeflateDecoder::new(bytes.as_slice())
        .read_to_string(&mut xml)
        .unwrap();
    xml
}

pub struct TestSaml {
    pub keypair: EcdsaKeyPair,
    pub cert_pem: String,
}
impl TestSaml {
    pub fn new() -> Self {
        let rng = SystemRandom::new();
        let p8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, p8.as_ref(), &rng).unwrap();
        let sa = tlv(
            0x30,
            &[
                tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]),
                tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]),
            ]
            .concat(),
        );
        let spki = tlv(
            0x30,
            &[
                sa,
                tlv(0x03, &[&[0u8][..], kp.public_key().as_ref()].concat()),
            ]
            .concat(),
        );
        let alg = tlv(
            0x30,
            &tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02]),
        );
        let cn = tlv(
            0x30,
            &tlv(
                0x31,
                &tlv(
                    0x30,
                    &[tlv(0x06, &[0x55, 0x04, 0x03]), tlv(0x0C, b"saml-idp")].concat(),
                ),
            ),
        );
        let val = tlv(
            0x30,
            &[tlv(0x17, b"250101000000Z"), tlv(0x17, b"350101000000Z")].concat(),
        );
        let tbs = tlv(
            0x30,
            &[
                tlv(0xA0, &tlv(0x02, &[2])),
                tlv(0x02, &[1]),
                alg.clone(),
                cn.clone(),
                val,
                cn,
                spki,
            ]
            .concat(),
        );
        let cert = tlv(0x30, &[tbs, alg, tlv(0x03, &[0, 0])].concat());
        Self {
            keypair: kp,
            cert_pem: format!(
                "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
                STANDARD.encode(cert)
            ),
        }
    }
    pub fn saml_config(&self, issuer: &str, sp_entity_id: Option<String>) -> SamlConfig {
        let mut core = auth::SamlCore::new(issuer, "https://idp.corp.local/sso");
        core.sp_entity_id = sp_entity_id;
        core.label = Some("Corp SAML".into());
        SamlConfig {
            core,
            idp_certificate_pem: self.cert_pem.clone(),
            clock_skew_secs: 60,
        }
    }
    pub fn sign_element(&self, c14n: &str, id: &str) -> String {
        let dig = STANDARD.encode(Sha256::digest(c14n.as_bytes()));
        let si = format!(
            "<ds:SignedInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"></ds:CanonicalizationMethod><ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256\"></ds:SignatureMethod><ds:Reference URI=\"#{id}\"><ds:Transforms><ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"></ds:Transform><ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"></ds:Transform></ds:Transforms><ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"></ds:DigestMethod><ds:DigestValue>{dig}</ds:DigestValue></ds:Reference></ds:SignedInfo>"
        );
        let sig = STANDARD.encode(
            self.keypair
                .sign(&SystemRandom::new(), si.as_bytes())
                .unwrap()
                .as_ref(),
        );
        format!(
            "<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">{si}<ds:SignatureValue>{sig}</ds:SignatureValue></ds:Signature>"
        )
    }
    pub fn c14n_assertion(
        id: &str,
        iss: &str,
        sub: &str,
        sc: &str,
        aud: &str,
        grps: &[&str],
    ) -> String {
        let (ii, nb, na) = (iso_offset(0), iso_offset(-30), iso_offset(300));
        let gv: String = grps
            .iter()
            .map(|g| format!("<saml:AttributeValue>{g}</saml:AttributeValue>"))
            .collect();
        format!(
            "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"{id}\" IssueInstant=\"{ii}\" Version=\"2.0\"><saml:Issuer>{iss}</saml:Issuer><saml:Subject><saml:NameID>{sub}</saml:NameID>{sc}</saml:Subject><saml:Conditions NotBefore=\"{nb}\" NotOnOrAfter=\"{na}\"><saml:AudienceRestriction><saml:Audience>{aud}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AttributeStatement><saml:Attribute Name=\"groups\">{gv}</saml:Attribute><saml:Attribute Name=\"email\"><saml:AttributeValue>{sub}</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion>"
        )
    }
    pub fn wrap_response(rid: &str, irt: &str, acs: &str, iss: &str, body: &str) -> String {
        format!(
            "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" Destination=\"{acs}\" ID=\"{rid}\" InResponseTo=\"{irt}\" IssueInstant=\"{}\" Version=\"2.0\"><saml:Issuer xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\">{iss}</saml:Issuer><samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"></samlp:StatusCode></samlp:Status>{body}</samlp:Response>",
            iso_offset(0)
        )
    }
    pub fn valid_sc(req: &str, acs: &str) -> String {
        format!(
            "<saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\"><saml:SubjectConfirmationData InResponseTo=\"{req}\" NotOnOrAfter=\"{}\" Recipient=\"{acs}\"></saml:SubjectConfirmationData></saml:SubjectConfirmation>",
            iso_offset(300)
        )
    }
    pub fn signed_assertion(
        &self,
        id: &str,
        iss: &str,
        sub: &str,
        sc: &str,
        aud: &str,
        grps: &[&str],
    ) -> String {
        let c = Self::c14n_assertion(id, iss, sub, sc, aud, grps);
        let sig = self.sign_element(&c, id);
        c.replacen(
            &format!("<saml:Issuer>{iss}</saml:Issuer>"),
            &format!("<saml:Issuer>{iss}</saml:Issuer>{sig}"),
            1,
        )
    }
    pub fn signed_response(
        &self,
        id: &str,
        req: &str,
        iss: &str,
        acs: &str,
        aud: &str,
        sub: &str,
        grps: &[&str],
    ) -> String {
        let a = self.signed_assertion(id, iss, sub, &Self::valid_sc(req, acs), aud, grps);
        Self::wrap_response(&format!("_resp_{id}"), req, acs, iss, &a)
    }
    pub async fn saml_login(
        &self,
        auth: &Authority,
        iss: &str,
        acs: &str,
        aud: &str,
        sub: &str,
        grps: &[&str],
    ) -> String {
        let st = auth.saml_start().await.unwrap();
        let req = url::Url::parse(&st.authorization_url)
            .unwrap()
            .query_pairs()
            .find(|(k, _)| k == "SAMLRequest")
            .map(|(_, v)| {
                let xml = decode_redirect_request(&v);
                let p = xml.find("ID=\"").unwrap() + 4;
                xml[p..p + xml[p..].find('"').unwrap()].to_owned()
            })
            .unwrap();
        let xml = self.signed_response(&format!("_a_{sub}"), &req, iss, acs, aud, sub, grps);
        auth.saml_acs(&STANDARD.encode(xml.as_bytes()), None, &st.pending_cookie)
            .await
            .unwrap()
            .cookie
    }
    pub async fn submit_xml(
        auth: &Authority,
        build: impl FnOnce(&str) -> String,
    ) -> Result<auth::ConsoleSession> {
        let st = auth.saml_start().await.unwrap();
        let rs = url::Url::parse(&st.authorization_url)
            .unwrap()
            .query_pairs()
            .find(|(k, _)| k == "RelayState")
            .unwrap()
            .1
            .into_owned();
        let xml = build(&format!("_{rs}"));
        auth.saml_acs(
            &STANDARD.encode(xml.as_bytes()),
            Some(&rs),
            &st.pending_cookie,
        )
        .await
    }
}
