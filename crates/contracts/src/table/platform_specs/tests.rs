use super::PlatformService;

#[test]
fn service_order_names_and_wire_tags_match_persisted_contract() {
    let expected = [
        (PlatformService::Idp, "idp", 0),
        (PlatformService::Vault, "vault", 1),
        (PlatformService::Auth, "auth", 2),
        (PlatformService::S3, "s3", 3),
        (PlatformService::Nfs, "nfs", 4),
        (PlatformService::Registry, "registry", 5),
        (PlatformService::Webdav, "webdav", 6),
        (PlatformService::Shield, "shield", 8),
        (PlatformService::Autopilot, "autopilot", 9),
        (PlatformService::Sqs, "sqs", 10),
        (PlatformService::Rdb, "rdb", 11),
        (PlatformService::Csi, "csi", 13),
        (PlatformService::Console, "console", 14),
        (PlatformService::Function, "function", 15),
        (PlatformService::Kvstore, "kvstore", 16),
        (PlatformService::Table, "table", 17),
        (PlatformService::Branch, "branch", 18),
        (PlatformService::Stack, "stack", 19),
        (PlatformService::Rag, "rag", 20),
        (PlatformService::System, "system", 12),
    ];
    assert_eq!(
        PlatformService::ALL,
        expected.map(|(service, _, _)| service)
    );
    for (service, name, tag) in expected {
        assert_eq!(service.as_str(), name);
        assert_eq!(PlatformService::parse(name).unwrap(), service);
        assert_eq!(serde_json::to_value(service).unwrap(), name);
        assert_eq!(service.to_tag(), tag);
        assert_eq!(PlatformService::from_tag(tag).unwrap(), service);
    }
    assert!(PlatformService::from_tag(7).is_err());
    for name in ["autorag", "", "System", "unknown"] {
        assert!(PlatformService::parse(name).is_err());
    }
    for tag in 21..=u8::MAX {
        assert!(PlatformService::from_tag(tag).is_err());
    }
}
