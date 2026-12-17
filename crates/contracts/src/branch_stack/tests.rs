use super::*;
use crate::{
    authz::parse_arn,
    iam_actions::{ACTION_CATALOG, branch as branch_act, is_known_service, lookup_action},
};

#[test]
fn stack_and_request_ids_share_canonical_wire_vectors() {
    for (timestamp, entropy, expected) in [
        (0, [0; 10], "00000000000000000000000000"),
        (1 << 48, [0; 10], "00000000000000000000000000"),
        (
            0xABCD_018B_CDEF_1234,
            [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
            "01HF6YY4HM000G40R40M30E209",
        ),
        (u64::MAX, [255; 10], "7ZZZZZZZZZZZZZZZZZZZZZZZZZ"),
    ] {
        let request = crate::RequestId::from_ulid(
            Ulid::mint(timestamp, |buf| {
                buf.copy_from_slice(&entropy);
                Ok(())
            })
            .unwrap(),
        );
        assert_eq!(request.to_ascii_bytes().as_slice(), expected.as_bytes());
        assert_eq!(encode_ulid_bytes(timestamp, &entropy), expected);
        assert_eq!(request.to_string(), expected);
    }
}

#[test]
fn ulid_format_and_member_branch_id_are_valid() {
    let id = generate_stack_ulid(1_700_000_000_123).unwrap();
    assert_eq!(id.len(), 26);
    assert!(id.bytes().all(|b| b.is_ascii_alphanumeric()));

    let bid = stack_member_branch_id(&id, MemberService::S3, 0).unwrap();
    assert!(bid.as_str().starts_with(&format!("stk/{id}/s3/00")));
    let bid2 = stack_member_branch_id(&id, MemberService::Vector, 12).unwrap();
    assert_eq!(bid2.as_str(), format!("stk/{id}/vector/12"));
}

#[test]
fn branch_arn_builder_and_validator_roundtrip() {
    let arn_str = stack_arn("us-east-1", "root", "release-v1");
    assert_eq!(arn_str, "arn:gamja:branch:us-east-1:root:stack/release-v1");
    let parsed = parse_arn(&arn_str).unwrap();
    assert_eq!(parsed.canonical_service(), "branch");
    assert_eq!(parsed.region, "us-east-1");
    assert_eq!(parsed.account, "root");
    assert_eq!(parsed.resource, "stack/release-v1");

    let wildcard = stack_arn("us-east-1", "root", "*");
    assert!(parse_arn(&wildcard).is_ok());

    assert!(parse_arn("arn:gamja:branch:us-east-1:root:bad/release-v1").is_err());
    assert!(parse_arn("arn:gamja:branch:us-east-1:root:stack/").is_err());
    assert!(parse_arn("arn:gamja:branch:us-east-1:root:stack/a//b").is_err());
    assert!(parse_arn("arn:gamja:branch:us-east-1:root:stack/..").is_err());
    assert!(validate_stack_name("a/b").is_err());
}

#[test]
fn branch_iam_catalog_replaces_legacy_storage_branch_manage() {
    assert!(is_known_service("branch"));
    for action in [
        branch_act::CREATE_BRANCH,
        branch_act::GET_BRANCH,
        branch_act::LIST_BRANCHES,
        branch_act::DELETE_BRANCH,
        branch_act::DIFF_BRANCH,
        branch_act::MERGE_BRANCH,
        branch_act::ROLLBACK_BRANCH,
    ] {
        assert!(
            lookup_action(action).is_some(),
            "missing action {action} in ACTION_CATALOG"
        );
    }
    let legacy = format!("{}:{}", "storage", "BranchManage");
    assert!(
        lookup_action(&legacy).is_none(),
        "legacy {legacy} must not exist in ACTION_CATALOG"
    );
    assert!(
        !ACTION_CATALOG
            .iter()
            .any(|spec| spec.name.eq_ignore_ascii_case(&legacy))
    );
}

#[test]
fn create_req_validation_and_permissions() {
    let ctx = StackAuthContext::new(
        "alice",
        crate::branch::BranchOwner::parse("v1 https://issuer.test root sub alice").unwrap(),
        "us-east-1",
    );
    let req = CreateStackReq {
        name: "exp-1".into(),
        members: vec![
            MemberSpec::new(MemberService::S3, "photos"),
            MemberSpec::new(MemberService::Table, "orders"),
            MemberSpec::new(MemberService::Vector, "embeddings"),
        ],
        as_of: AsOfPoint::Latest,
        creation_token: Some(generate_creation_token().unwrap()),
    };
    req.validate().unwrap();

    let perms = required_create_permissions(&ctx, &req);
    assert_eq!(perms.len(), 4);
    assert_eq!(perms[0].action, branch_act::CREATE_BRANCH);
    assert_eq!(
        perms[0].resource_arn,
        "arn:gamja:branch:us-east-1:root:stack/exp-1"
    );
    assert_eq!(perms[1].action, s3::GET_OBJECT);
    assert_eq!(perms[1].resource_arn, "arn:gamja:s3:::photos/*");
    assert_eq!(perms[2].action, dynamodb::GET_ITEM);
    assert_eq!(
        perms[2].resource_arn,
        "arn:gamja:table:us-east-1:root:table/orders"
    );
    assert_eq!(perms[3].action, gamjavector::QUERY);
    assert_eq!(
        perms[3].resource_arn,
        "arn:gamja:table:us-east-1:root:table/embeddings"
    );

    // Generation as_of is rejected (shard-local).
    let bad_gen = CreateStackReq {
        as_of: AsOfPoint::Generation(7),
        ..req.clone()
    };
    assert!(matches!(
        bad_gen.validate(),
        Err(StackBranchError::InvalidArgument(_))
    ));

    // Platform table members are rejected.
    let bad_platform = CreateStackReq {
        members: vec![MemberSpec::new(
            MemberService::Table,
            "_gamja.branch.stacks",
        )],
        ..req.clone()
    };
    assert!(matches!(
        bad_platform.validate(),
        Err(StackBranchError::InvalidArgument(_))
    ));

    // Duplicate members are rejected.
    let dup = CreateStackReq {
        members: vec![
            MemberSpec::new(MemberService::S3, "photos"),
            MemberSpec::new(MemberService::S3, "photos"),
        ],
        ..req.clone()
    };
    assert!(matches!(
        dup.validate(),
        Err(StackBranchError::InvalidArgument(_))
    ));

    // Invalid creation tokens are rejected.
    for bad_token in [
        "",
        "has space",
        "a/b",
        &"x".repeat(MAX_CREATION_TOKEN_LEN + 1),
    ] {
        let bad = CreateStackReq {
            creation_token: Some(bad_token.to_owned()),
            ..req.clone()
        };
        assert!(matches!(
            bad.validate(),
            Err(StackBranchError::InvalidArgument(_))
        ));
    }

    // DeleteStackReq supports both direct name delete and conditional expected_stack_id delete.
    DeleteStackReq::by_name("exp-1").validate().unwrap();
    DeleteStackReq::expected("exp-1", "01JSTACKBRANCH000000000001")
        .validate()
        .unwrap();
    for bad_id in ["", "bad space", "a/b", &"x".repeat(MAX_STACK_NAME_LEN + 1)] {
        assert!(matches!(
            DeleteStackReq::expected("exp-1", bad_id).validate(),
            Err(StackBranchError::InvalidArgument(_))
        ));
    }
    let from_name_only: DeleteStackReq = serde_json::from_str(r#"{"name":"exp-1"}"#).unwrap();
    assert_eq!(from_name_only, DeleteStackReq::by_name("exp-1"));
    let from_expected: DeleteStackReq =
        serde_json::from_str(r#"{"name":"exp-1","expected_stack_id":"id-1"}"#).unwrap();
    assert_eq!(from_expected, DeleteStackReq::expected("exp-1", "id-1"));
}

#[test]
fn stack_ids_consume_validated_storage_and_reject_bad_segments() {
    for (service, index) in [(MemberService::S3, 1), (MemberService::Vector, 123)] {
        let raw = format!("stk/demo/{}/{index:02}", service.as_str());
        let ptr = raw.as_ptr();
        let id = BranchId::try_from(raw).unwrap();
        assert_eq!(ptr, id.as_bytes().as_ptr());
        assert_eq!(stack_member_branch_id("demo", service, index).unwrap(), id);
    }
    assert_eq!(
        stack_anchor_branch_id("demo").unwrap().as_str(),
        "stk/demo/_anchor"
    );
    for bad in ["", "..", "a//b", "a b", &"a".repeat(128)] {
        assert!(stack_member_branch_id(bad, MemberService::S3, 0).is_err());
        assert!(stack_anchor_branch_id(bad).is_err());
    }
}

#[test]
fn public_reads_never_accept_authority_or_promote_strategy() {
    use serde_json::{from_slice, json, to_value, to_vec};
    let scope = json!({"name":"test","members":[{"service":"table","resource":"orders"}]});
    let keys = json!({"DiffBranch":[scope,{"member":0,"cursor":null,"limit":null}]});
    let request = from_slice::<BranchRequest>(&to_vec(&keys).unwrap()).unwrap();
    assert_eq!(to_value(request).unwrap(), keys);
    for forged in [
        json!({"PreviewBranch":[scope,{"Promote":{"strategy":"prefer_branch"}}]}),
        json!({"PreviewBranch":[scope,{"Merge":{"strategy":"prefer_main","merge_id":"x","caller":"other"}}]}),
        json!({"DiffBranch":[scope,{"member":0,"detail":true,"authorized":true}]}),
    ] {
        assert!(from_slice::<BranchRequest>(&to_vec(&forged).unwrap()).is_err());
    }
}

#[test]
fn diff_image_roundtrips_binary_and_numeric_types_without_logging_rows() {
    use crate::branch::{DiffImage, SqlValue::*};
    let row = DiffImage::Rdb(vec![
        ("id".into(), Int8(i64::MAX)),
        ("value".into(), Numeric("9007199254740993.123456789".into())),
        ("raw".into(), Bytea(vec![0, 255])),
        (
            "ratio".into(),
            Array((1..100).map(|i| Float8(1.0 / f64::from(i))).collect()),
        ),
        ("private".into(), Text("hidden value".into())),
    ]);
    assert!(!format!("{row:?}").contains("hidden value"));
    assert_eq!(
        DiffImage::Rdb(vec![("v".into(), Float8(f64::NAN))]).bounded(),
        DiffImage::Unavailable
    );
    assert_eq!(
        serde_json::from_slice::<DiffImage>(&serde_json::to_vec(&row).unwrap()).unwrap(),
        row
    );
}

#[test]
fn shard_cut_requires_explicit_latest_flag() {
    let proof = StackCutProof {
        sampling_epoch: 1,
        leadership_term: 2,
        approval_order: 3,
        approval_sequences: [4, 5],
        store_generation: 6,
    };
    for latest in [false, true] {
        let cut = StackShardCut {
            latest,
            proof: latest.then_some(proof),
            shard_id: 0,
            anchored: true,
            base_generation: 6,
            base_timestamp_ms: 7,
        };
        let mut value = serde_json::to_value(&cut).unwrap();
        assert_eq!(
            serde_json::from_value::<StackShardCut>(value.clone()).unwrap(),
            cut
        );
        value.as_object_mut().unwrap().remove("latest").unwrap();
        assert!(serde_json::from_value::<StackShardCut>(value).is_err());
    }
}
