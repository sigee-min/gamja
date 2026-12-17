use super::*;
use contracts::security_shield::QuarantinedPrincipal;

#[tokio::test]
async fn s3_gateway_propagates_principal_without_in_memory_outbox_emission() -> Result<()> {
    let h = Harness::start(&["demo"], Duration::ZERO, |_| {}).await?;
    let body = b"# Gamja Durable S3 Event Outbox\n\nZero in-memory gw-s3 emitters.";
    assert_eq!(
        h.call(
            "PUT",
            "/demo/docs/guide.md",
            "",
            body,
            &[("content-type", "text/markdown")]
        )
        .await
        .status,
        200
    );
    assert_eq!(
        h.call(
            "PUT",
            "/demo/docs/copy.md",
            "",
            b"",
            &[(contracts::headers::amz::COPY_SOURCE, "/demo/docs/guide.md")]
        )
        .await
        .status,
        200
    );

    let init = h
        .call("POST", "/demo/docs/multi.md", "uploads=", b"", &[])
        .await;
    assert_eq!(init.status, 200);
    let uid = xml_tag(init.text().unwrap(), "UploadId").to_owned();
    let part = h
        .call(
            "PUT",
            "/demo/docs/multi.md",
            &format!("partNumber=1&uploadId={uid}"),
            b"Multipart chunk.",
            &[],
        )
        .await;
    assert_eq!(part.status, 200);
    let etag = part.headers["etag"].to_str().unwrap().to_owned();
    let xml = format!(
        "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{etag}</ETag></Part></CompleteMultipartUpload>"
    );
    assert_eq!(
        h.call(
            "POST",
            "/demo/docs/multi.md",
            &format!("uploadId={uid}"),
            xml.as_bytes(),
            &[]
        )
        .await
        .status,
        200
    );
    assert_eq!(h.del_status("/demo/docs/guide.md").await, 204);

    // Verified caller principal must propagate via x-gamja-principal over mTLS :7000 on every write/delete.
    let seen_principals = h.objects.recorded();
    assert!(seen_principals.len() >= 4);
    assert!(
        seen_principals
            .iter()
            .all(|p| p.as_deref() == Some(h.principal.as_str())),
        "expected every :7000 object op to carry verified principal {}, got {seen_principals:?}",
        h.principal
    );
    // Hard-cut #1472: gw-s3 must NEVER emit in-memory Auto-RAG RPC events on the request path;
    // gamja-agent owns durable commit-time outbox emission and delivery.
    assert!(
        h.outbox.events().is_empty(),
        "gw-s3 must not emit in-memory outbox events: {:?}",
        h.outbox.events()
    );
    h.shutdown().await
}

#[tokio::test]
async fn gateway_quarantine_sync_blocks_writes_403() -> Result<()> {
    let h = Harness::start(&["demo"], Duration::ZERO, |_| {}).await?;
    h.put_ok("/demo/docs/pre.txt", b"allowed").await;

    let q_item = QuarantinedPrincipal {
        target: contracts::security_shield::QuarantineTarget {
            principal_id: h.principal.clone(),
            reason: "ransomware".into(),
            worm_lock_id: Some("worm-1".into()),
        },
        incident_id: "inc-gw-1".into(),
        quarantined_at_ms: 1_700_000_200,
        quarantined_by: "gamja-shield".into(),
    };
    h.set_quarantine(&q_item)?;
    h.gw.sync_quarantine_now()?;
    assert!(
        h.gw.is_quarantined(&h.principal)
            && h.put_status("/demo/docs/blocked.txt", b"no").await == 403
    );
    assert!(
        h.gw.unquarantine_principal(&h.principal).is_some()
            && h.put_status("/demo/docs/restored.txt", b"ok").await == 200
    );
    h.shutdown().await
}
