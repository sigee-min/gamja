use super::*;
use crate::{
    authz::parse_arn,
    iam_actions::{ACTION_CATALOG, branch as branch_act, is_known_service, lookup_action},
};
use std::path::{Path, PathBuf};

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
    let ctx = StackAuthContext::new("alice", "root", "us-east-1");
    let req = CreateStackReq {
        name: "exp-1".into(),
        members: vec![
            MemberSpec::new(MemberService::S3, "photos"),
            MemberSpec::new(MemberService::Table, "orders"),
            MemberSpec::new(MemberService::Vector, "embeddings"),
        ],
        as_of: AsOfPoint::Latest,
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
        ..req
    };
    assert!(matches!(
        dup.validate(),
        Err(StackBranchError::InvalidArgument(_))
    ));
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if let Some(name) = path.file_name().and_then(|n| n.to_str())
                && matches!(name, "target" | ".git" | "node_modules")
            {
                continue;
            }
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

/// AC #5 guard:
/// 1. Legacy `storage:BranchManage` must not appear anywhere in workspace Rust sources.
/// 2. Legacy `arn:gamja:storage:::branch` must not appear anywhere in workspace Rust sources.
/// 3. Non-test `arn:gamja:branch:` literals must never be hand-formatted outside
///    `crates/contracts/src/authz/arn.rs` (`Arn::branch_stack` SSOT).
#[test]
fn ssot_guard_no_legacy_branch_manage_or_hand_formatted_branch_arn() {
    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root");

    let legacy_action = format!("{}:{}", "storage", "BranchManage");
    let legacy_arn = format!("arn:gamja:{}:::{}", "storage", "branch");
    let hand_branch_arn = format!("arn:gamja:{}:", "branch");

    let mut files = Vec::new();
    for root in ["crates", "apps"] {
        collect_rs_files(&workspace_root.join(root), &mut files);
    }

    let mut violations = Vec::new();
    for path in files {
        let rel = path
            .strip_prefix(workspace_root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        if rel == "crates/contracts/src/branch_stack/tests.rs" {
            continue;
        }
        let Ok(src) = model::fs::read_text(&path, 4 * 1024 * 1024) else {
            continue;
        };
        if src.contains(&legacy_action) {
            violations.push(format!("{rel}: contains legacy {legacy_action}"));
        }
        if src.contains(&legacy_arn) {
            violations.push(format!("{rel}: contains legacy {legacy_arn}"));
        }
        let is_test_file =
            rel.contains("/tests/") || rel.ends_with("_tests.rs") || rel.ends_with("/tests.rs");
        if !is_test_file && rel != "crates/contracts/src/authz/arn.rs" {
            // Inspect only production code before `#[cfg(test)]`.
            let prod = src.split("#[cfg(test)]").next().unwrap_or(&src);
            for (idx, line) in prod.lines().enumerate() {
                let trimmed = line.trim();
                if trimmed.starts_with("//") {
                    continue;
                }
                if trimmed.contains(&hand_branch_arn) {
                    violations.push(format!(
                        "{rel}:{}: hand-formatted branch ARN (use Arn::branch_stack / stack_arn SSOT)",
                        idx + 1
                    ));
                }
            }
        }
    }
    assert!(
        violations.is_empty(),
        "Branch IAM / ARN SSOT violations:\n{}",
        violations.join("\n")
    );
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
