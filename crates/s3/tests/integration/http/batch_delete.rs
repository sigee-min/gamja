use super::*;

fn delete_xml(entries: &[(&str, Option<&str>)], quiet: bool) -> Vec<u8> {
    let mut xml = String::from("<Delete>");
    if quiet {
        xml.push_str("<Quiet>true</Quiet>");
    }
    for (key, version_id) in entries {
        xml.push_str("<Object><Key>");
        xml.push_str(&model::encoding::xml_escape(key));
        xml.push_str("</Key>");
        if let Some(vid) = version_id {
            xml.push_str("<VersionId>");
            xml.push_str(&model::encoding::xml_escape(vid));
            xml.push_str("</VersionId>");
        }
        xml.push_str("</Object>");
    }
    xml.push_str("</Delete>");
    xml.into_bytes()
}

struct PrefixDeleteProvider;

#[async_trait::async_trait]
impl s3::CredentialProvider for PrefixDeleteProvider {
    async fn lookup(&self, access: &str) -> Result<Option<s3::SigningCredential>> {
        if access != ACCESS {
            return Ok(None);
        }
        Ok(Some(s3::SigningCredential {
            secret_key: SECRET.into(),
            session_token: None,
            expires_at: None,
            principal: "user:batch-tester".into(),
        }))
    }

    async fn authorize(&self, ak: &str, _: Option<&str>, act: &str, res: &str) -> Result<bool> {
        if ak != ACCESS {
            return Ok(false);
        }
        let Ok(s3) = contracts::authz::parse_s3_arn(res) else {
            return Ok(false);
        };
        let private = s3.key.as_deref().is_some_and(|k| k.starts_with("private/"));
        Ok(s3.bucket == "test-bucket" && !(act == "s3:DeleteObject" && private))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_delete_objects_xml_quiet_validation_and_per_key_iam() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(MemoryStore::default());
    let srv = Running::start(store, dir.path()).await;

    // Seed objects and run batch delete including missing key and unsupported version_id.
    assert_eq!(srv.put("/test-bucket/a.txt", b"alpha").await, 200);
    assert_eq!(srv.put("/test-bucket/b.txt", b"beta").await, 200);
    let xml = delete_xml(
        &[
            ("a.txt", None),
            ("missing.txt", None),
            ("b.txt", Some("v1")),
        ],
        false,
    );
    let res = srv.call("POST", "/test-bucket?delete", &xml, &[]).await;
    assert_eq!(res.status, 200);
    let body = res.text();
    assert!(
        body.contains("<Deleted><Key>a.txt</Key></Deleted>"),
        "{body}"
    );
    assert!(
        body.contains("<Deleted><Key>missing.txt</Key></Deleted>"),
        "{body}"
    );
    assert!(
        body.contains("<Key>b.txt</Key>")
            && body.contains("<VersionId>v1</VersionId>")
            && body.contains("<Code>NotImplemented</Code>"),
        "{body}"
    );
    assert_eq!(srv.get("/test-bucket/a.txt").await.status, 404);
    assert_eq!(srv.get("/test-bucket/b.txt").await.status, 200);

    // Quiet mode omits <Deleted> while still emitting <Error>.
    let quiet_xml = delete_xml(&[("b.txt", None), ("c.txt", Some("v2"))], true);
    let quiet_res = srv
        .call("POST", "/test-bucket?delete", &quiet_xml, &[])
        .await;
    assert_eq!(quiet_res.status, 200);
    let quiet_body = quiet_res.text();
    assert!(!quiet_body.contains("<Deleted>"), "{quiet_body}");
    assert!(
        quiet_body.contains("<Key>c.txt</Key>")
            && quiet_body.contains("<Code>NotImplemented</Code>"),
        "{quiet_body}"
    );
    assert_eq!(srv.get("/test-bucket/b.txt").await.status, 404);

    // Validation: 0 objects and > 1000 objects both return 400 MalformedXML.
    let empty_res = srv
        .call("POST", "/test-bucket?delete", b"<Delete></Delete>", &[])
        .await;
    assert_eq!(empty_res.status, 400);
    assert!(empty_res.text().contains("MalformedXML"));

    let keys: Vec<String> = (0..1001).map(|i| format!("k-{i}")).collect();
    let entries: Vec<(&str, Option<&str>)> = keys.iter().map(|k| (k.as_str(), None)).collect();
    let over_xml = delete_xml(&entries, false);
    let over_res = srv
        .call("POST", "/test-bucket?delete", &over_xml, &[])
        .await;
    assert_eq!(over_res.status, 400);
    assert!(over_res.text().contains("MalformedXML"));
    srv.stop().await;

    // Provider-backed per-key IAM deny returns AccessDenied only for denied keys over HTTP.
    let mut cfg = Config::new(
        memory_persistent_state(),
        StaticDirectory::new([("test-bucket", DatasetId(1))]),
    );
    cfg.security.credential_provider = Some(Arc::new(PrefixDeleteProvider));
    let srv = Running::serve_config(Arc::new(MemoryStore::default()), cfg).await;
    assert_eq!(srv.put("/test-bucket/public/one", b"1").await, 200);
    assert_eq!(srv.put("/test-bucket/private/two", b"2").await, 200);
    let iam_xml = delete_xml(&[("public/one", None), ("private/two", None)], false);
    let iam_res = srv.call("POST", "/test-bucket?delete", &iam_xml, &[]).await;
    assert_eq!(iam_res.status, 200);
    let iam_body = iam_res.text();
    assert!(
        iam_body.contains("<Deleted><Key>public/one</Key></Deleted>"),
        "{iam_body}"
    );
    assert!(
        iam_body.contains("<Key>private/two</Key>")
            && iam_body.contains("<Code>AccessDenied</Code>")
            && iam_body.contains("<Message>Access Denied</Message>"),
        "{iam_body}"
    );
    assert_eq!(srv.get("/test-bucket/public/one").await.status, 404);
    assert_eq!(srv.get("/test-bucket/private/two").await.status, 200);
    srv.stop().await;
}
