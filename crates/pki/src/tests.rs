#![allow(clippy::disallowed_methods)]
use super::*;
use rustls::pki_types::{ServerName, UnixTime};
use std::{
    net::{IpAddr, Ipv4Addr},
    process::Command,
};

#[test]
fn spiffe_uri_and_join_token_validation() -> Result<()> {
    for role in [
        PeerRole::Agent,
        PeerRole::Controller,
        PeerRole::Console,
        PeerRole::GatewayS3,
        PeerRole::GatewayNfs,
        PeerRole::GatewayTable,
        PeerRole::GatewayRegistry,
        PeerRole::GatewayWebdav,
        PeerRole::GatewaySqs,
        PeerRole::GatewayRdb,
        PeerRole::GatewayFunction,
        PeerRole::IdVault,
        PeerRole::Autopilot,
        PeerRole::CsiNode,
        PeerRole::CsiController,
        PeerRole::CliAdmin,
        PeerRole::Edge,
    ] {
        let uri = role.spiffe_uri("node-01.zone_a")?;
        assert_eq!(parse_spiffe_uri(&uri)?, (role, "node-01.zone_a".to_owned()));
    }
    for bad in [
        "spiffe://other.local/role/agent/id/n1",
        "spiffe://gamja.local/role/unknown/id/n1",
        "spiffe://gamja.local/role/agent/id/",
        "spiffe://gamja.local/role/agent/id/a/b",
        "spiffe://gamja.local/role/agent/id/n1?x=1",
        "spiffe://gamja.local/role/agent/id/bad id",
        "https://gamja.local/role/agent/id/n1",
    ] {
        assert!(parse_spiffe_uri(bad).is_err());
    }
    let hex32 = "11".repeat(16);
    let hex64 = "33".repeat(32);
    for bad in [
        String::new(),
        format!("gjt2.{hex32}.{}.{hex64}", "22".repeat(16)),
        format!("gjt1.{}.{}.{hex64}", "00".repeat(16), "22".repeat(16)),
        "gjt1.abcd.2222.3333".into(),
        format!("gjt1.{hex32}.{}.{hex64}.extra", "22".repeat(16)),
    ] {
        assert!(JoinToken::parse(&bad).is_err());
    }
    Ok(())
}

#[test]
fn embedded_p256_ca_signs_valid_x509v3_certs_for_webpki_rustls_and_openssl() -> Result<()> {
    let now = now_secs();
    let (ca_mat, ca) = CaAuthority::generate("cluster-test-01", now)?;
    assert_eq!(
        cert_pem_sha256_pin(ca_mat.cert_pem.as_bytes())?,
        ca.sha256_pin()
    );

    let tok = JoinToken::generate(ca.sha256_pin())?;
    let parsed = JoinToken::parse(&tok.encode())?;
    assert_eq!(
        (parsed.token_id, parsed.ca_sha256_pin),
        (tok.token_id, ca.sha256_pin())
    );
    assert!(
        verify_join_secret(&tok.secret_hash(), &parsed.secret)
            && !verify_join_secret(&tok.secret_hash(), &[0xff; 16])
    );

    let sh = tok.secret_hash();
    let kp = generate_keypair_and_pop(|pk| enroll_pop_message(&tok.token_id, &sh, pk))?;
    let pop = enroll_pop_message(&tok.token_id, &sh, &kp.pubkey_sec1);
    verify_pop(&kp.pubkey_sec1, &pop, &kp.pop_signature)?;
    let mut bad = pop;
    bad[0] ^= 0xff;
    assert!(matches!(
        verify_pop(&kp.pubkey_sec1, &bad, &kp.pop_signature),
        Err(Error::Unauthorized)
    ));

    let dns = ["gamja-agent-1.local".to_owned(), "localhost".to_owned()];
    let ips = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
    let leaf = ca.sign_leaf(&LeafCertSpec {
        serial: 2,
        role: PeerRole::Agent,
        node_id: "agent-01",
        dns_names: &dns,
        ip_addrs: &ips,
        pubkey_sec1: &kp.pubkey_sec1,
        ttl_secs: LEAF_CERT_TTL_SECS,
        now_unix_secs: now,
    })?;
    let p = extract_peer_principal(&leaf.cert_der)?;
    assert_eq!(
        (p.role, p.node_id.as_str(), p.fingerprint),
        (PeerRole::Agent, "agent-01", leaf.fingerprint)
    );
    assert_eq!(
        cert_not_after_unix_secs(&leaf.cert_der)?,
        now + LEAF_CERT_TTL_SECS
    );

    let ca_der = CertificateDer::from(ca.cert_der().to_vec());
    let anchor = webpki::anchor_from_trusted_cert(&ca_der).unwrap();
    let leaf_der = CertificateDer::from(leaf.cert_der.clone());
    let ee = webpki::EndEntityCert::try_from(&leaf_der).unwrap();
    let t = UnixTime::since_unix_epoch(std::time::Duration::from_secs(now));
    for ku in [
        webpki::KeyUsage::server_auth(),
        webpki::KeyUsage::client_auth(),
    ] {
        ee.verify_for_usage(
            webpki::ALL_VERIFICATION_ALGS,
            std::slice::from_ref(&anchor),
            &[],
            t,
            ku,
            None,
            None,
        )
        .unwrap();
    }
    for name in ["gamja-agent-1.local", "127.0.0.1"] {
        ee.verify_is_valid_for_subject_name(&ServerName::try_from(name).unwrap())
            .unwrap();
    }
    let _ = crate::tls::server(
        leaf.cert_pem.as_bytes(),
        kp.key_pem.as_bytes(),
        ca.cert_pem().as_bytes(),
    )?;
    let _ = crate::tls::client(
        ca.cert_pem().as_bytes(),
        leaf.cert_pem.as_bytes(),
        kp.key_pem.as_bytes(),
    )?;

    if Command::new("openssl").arg("version").output().is_ok() {
        let d = tempfile::tempdir()?;
        let (cap, lp, kp_p) = (
            d.path().join("ca.crt"),
            d.path().join("leaf.crt"),
            d.path().join("leaf.key"),
        );
        std::fs::write(&cap, ca.cert_pem())?;
        std::fs::write(&lp, &leaf.cert_pem)?;
        std::fs::write(&kp_p, kp.key_pem.as_str())?;
        assert!(
            Command::new("openssl")
                .args(["verify", "-CAfile"])
                .arg(&cap)
                .arg(&lp)
                .output()?
                .status
                .success()
        );
        let x509 = Command::new("openssl")
            .args(["x509", "-in"])
            .arg(&lp)
            .args(["-noout", "-text"])
            .output()?;
        let text = String::from_utf8_lossy(&x509.stdout);
        assert!(
            x509.status.success()
                && text.contains("DNS:gamja-agent-1.local")
                && text.contains("IP Address:127.0.0.1")
                && text.contains("URI:spiffe://gamja.local/role/agent/id/agent-01")
        );
        assert!(
            Command::new("openssl")
                .args(["pkey", "-in"])
                .arg(&kp_p)
                .args(["-noout", "-check"])
                .output()?
                .status
                .success()
        );
    }
    Ok(())
}

#[test]
fn gateway_roles_receive_server_auth_eku_and_sans_while_edge_is_client_only() -> Result<()> {
    let now = now_secs();
    let (_, ca) = CaAuthority::generate("cluster-eku-test", now)?;
    let ca_der = CertificateDer::from(ca.cert_der().to_vec());
    let anchor = webpki::anchor_from_trusted_cert(&ca_der).unwrap();
    let t = UnixTime::since_unix_epoch(std::time::Duration::from_secs(now));

    let gateway_roles = [
        (PeerRole::Console, "console"),
        (PeerRole::GatewayS3, "gw-s3"),
        (PeerRole::GatewayTable, "gw-table"),
        (PeerRole::GatewayRegistry, "gw-registry"),
        (PeerRole::GatewayWebdav, "gw-webdav"),
        (PeerRole::GatewaySqs, "gw-sqs"),
        (PeerRole::GatewayRdb, "gw-rdb"),
        (PeerRole::GatewayFunction, "gw-function"),
        (PeerRole::IdVault, "id-vault"),
    ];

    for (idx, (role, service)) in gateway_roles.into_iter().enumerate() {
        assert!(role.needs_server_auth(), "{role:?} must need serverAuth");
        let kp = generate_keypair_and_pop(|pk| pk.to_vec())?;
        let short_dns = format!("release-{service}");
        let fqdn_dns = format!("release-{service}.gamja.svc.cluster.local");
        let dns = [short_dns.clone(), fqdn_dns.clone()];
        let ips = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
        let leaf = ca.sign_leaf(&LeafCertSpec {
            serial: 10 + idx as u64,
            role,
            node_id: &format!("release-{service}-0"),
            dns_names: &dns,
            ip_addrs: &ips,
            pubkey_sec1: &kp.pubkey_sec1,
            ttl_secs: LEAF_CERT_TTL_SECS,
            now_unix_secs: now,
        })?;
        let leaf_der = CertificateDer::from(leaf.cert_der.clone());
        let ee = webpki::EndEntityCert::try_from(&leaf_der).unwrap();
        for ku in [
            webpki::KeyUsage::server_auth(),
            webpki::KeyUsage::client_auth(),
        ] {
            ee.verify_for_usage(
                webpki::ALL_VERIFICATION_ALGS,
                std::slice::from_ref(&anchor),
                &[],
                t,
                ku,
                None,
                None,
            )
            .unwrap();
        }
        for name in [short_dns.as_str(), fqdn_dns.as_str(), "127.0.0.1"] {
            ee.verify_is_valid_for_subject_name(&ServerName::try_from(name).unwrap())
                .unwrap();
        }
        assert!(
            ee.verify_is_valid_for_subject_name(
                &ServerName::try_from("wrong.example.com").unwrap()
            )
            .is_err()
        );
    }

    // PeerRole::Edge is client-only (clientAuth EKU, no serverAuth EKU).
    assert!(!PeerRole::Edge.needs_server_auth());
    let edge_kp = generate_keypair_and_pop(|pk| pk.to_vec())?;
    let edge_leaf = ca.sign_leaf(&LeafCertSpec {
        serial: 99,
        role: PeerRole::Edge,
        node_id: "release-edge-0",
        dns_names: &[],
        ip_addrs: &[],
        pubkey_sec1: &edge_kp.pubkey_sec1,
        ttl_secs: LEAF_CERT_TTL_SECS,
        now_unix_secs: now,
    })?;
    let p = extract_peer_principal(&edge_leaf.cert_der)?;
    assert_eq!(
        (p.role, p.node_id.as_str()),
        (PeerRole::Edge, "release-edge-0")
    );
    let edge_der = CertificateDer::from(edge_leaf.cert_der.clone());
    let edge_ee = webpki::EndEntityCert::try_from(&edge_der).unwrap();
    edge_ee
        .verify_for_usage(
            webpki::ALL_VERIFICATION_ALGS,
            std::slice::from_ref(&anchor),
            &[],
            t,
            webpki::KeyUsage::client_auth(),
            None,
            None,
        )
        .unwrap();
    assert!(
        edge_ee
            .verify_for_usage(
                webpki::ALL_VERIFICATION_ALGS,
                std::slice::from_ref(&anchor),
                &[],
                t,
                webpki::KeyUsage::server_auth(),
                None,
                None,
            )
            .is_err()
    );
    Ok(())
}

#[test]
fn leaf_cert_identity_extracts_serial_issuer_dn_aki_and_principal() -> Result<()> {
    let now = now_secs();
    let (ca_a_mat, ca_a) = CaAuthority::generate("cluster-a", now)?;
    let (ca_b_mat, ca_b) = CaAuthority::generate("cluster-b", now)?;
    let ca_a_dn = cert_subject_dn_der(ca_a_mat.cert_pem.as_bytes())?;
    let ca_b_dn = cert_subject_dn_der(ca_b_mat.cert_pem.as_bytes())?;
    assert_ne!(ca_a_dn, ca_b_dn);

    let kp = generate_keypair_and_pop(|pk| pk.to_vec())?;
    // High-bit-set serial exercises DER positive-integer leading 0x00 padding.
    let serial = (1u64 << 63) | 42;
    let leaf_a = ca_a.sign_leaf(&LeafCertSpec {
        serial,
        role: PeerRole::CliAdmin,
        node_id: "ops-1",
        dns_names: &[],
        ip_addrs: &[],
        pubkey_sec1: &kp.pubkey_sec1,
        ttl_secs: LEAF_CERT_TTL_SECS,
        now_unix_secs: now,
    })?;
    let id_der = extract_leaf_cert_identity(&leaf_a.cert_der)?;
    let id_pem = leaf_cert_identity(leaf_a.cert_pem.as_bytes())?;
    assert_eq!(id_der, id_pem);
    assert_eq!(id_der.serial, serial);
    assert_eq!(id_der.issuer_dn_der, ca_a_dn);
    assert_eq!(id_der.aki, Some(ca_a.ski()));
    assert_eq!(id_der.principal.role, PeerRole::CliAdmin);
    assert_eq!(id_der.principal.node_id, "ops-1");
    assert_eq!(id_der.principal.fingerprint, leaf_a.fingerprint);
    assert_ne!(id_der.issuer_dn_der, ca_b_dn);
    assert_ne!(id_der.aki, Some(ca_b.ski()));
    Ok(())
}
