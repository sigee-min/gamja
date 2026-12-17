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

#[test]
fn history_class_and_fork_target_rules_follow_typed_service_contract() {
    use super::super::{
        TableHistoryClass, TableId, TableOwnership, require_branchable_table_target,
    };
    use super::{
        KVSTORE_DATA_TABLE, STACK_REGISTRY_TABLE, TX_DECISIONS_TABLE, autopilot_leases_spec,
        branch_stacks_spec, idp_directory_spec, kvstore_data_spec, stack_registry_spec,
        tx_decisions_spec,
    };

    for non_branchable in [
        PlatformService::Autopilot,
        PlatformService::Table,
        PlatformService::Branch,
        PlatformService::Stack,
    ] {
        assert_eq!(
            non_branchable.history_class(),
            TableHistoryClass::NonBranchable
        );
    }

    for branchable in [
        PlatformService::Kvstore,
        PlatformService::Idp,
        PlatformService::Auth,
        PlatformService::S3,
        PlatformService::System,
    ] {
        assert_eq!(branchable.history_class(), TableHistoryClass::Branchable);
    }
    assert_eq!(
        TableOwnership::User.history_class(),
        TableHistoryClass::Branchable
    );

    let stack_schema = stack_registry_spec()
        .to_table_schema(TableId(1), 1)
        .unwrap();
    assert!(!stack_schema.is_branchable());
    assert!(stack_schema.require_branchable().is_err());
    assert!(require_branchable_table_target(Some(&stack_schema), STACK_REGISTRY_TABLE).is_err());
    assert!(require_branchable_table_target(None, STACK_REGISTRY_TABLE).is_err());

    for spec in [
        tx_decisions_spec(),
        autopilot_leases_spec(),
        branch_stacks_spec(),
    ] {
        let schema = spec.to_table_schema(TableId(2), 1).unwrap();
        assert!(!schema.is_branchable());
        assert!(schema.require_branchable().is_err());
        assert!(require_branchable_table_target(None, &spec.name).is_err());
    }
    assert!(require_branchable_table_target(None, TX_DECISIONS_TABLE).is_err());

    let kv_schema = kvstore_data_spec().to_table_schema(TableId(3), 1).unwrap();
    assert!(kv_schema.is_branchable());
    assert!(kv_schema.require_branchable().is_ok());
    assert!(require_branchable_table_target(Some(&kv_schema), KVSTORE_DATA_TABLE).is_ok());
    assert!(require_branchable_table_target(None, KVSTORE_DATA_TABLE).is_ok());

    let idp_schema = idp_directory_spec().to_table_schema(TableId(4), 1).unwrap();
    assert!(idp_schema.is_branchable());
    assert!(idp_schema.require_branchable().is_ok());

    assert!(require_branchable_table_target(None, "orders").is_ok());
}
