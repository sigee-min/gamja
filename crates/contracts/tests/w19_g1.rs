//! Contract test verifying `ServiceId` metadata against independent baseline values.

use contracts::public_api::ServiceId;

const BASELINE: [(ServiceId, &str, Option<&str>, Option<&str>); 16] = [
    (ServiceId::S3, "s3", None, None),
    (
        ServiceId::Ecr,
        "ecr",
        Some("AmazonEC2ContainerRegistry_V20150921."),
        Some("AmazonEC2ContainerRegistry_V20150921."),
    ),
    (
        ServiceId::Sqs,
        "sqs",
        Some("AmazonSQS."),
        Some("AmazonSQS."),
    ),
    (ServiceId::Lambda, "lambda", None, None),
    (ServiceId::RdsData, "rds-data", None, None),
    (
        ServiceId::DynamoDb,
        "dynamodb",
        Some("DynamoDB_"),
        Some("DynamoDB_20120810."),
    ),
    (
        ServiceId::GamjaVector,
        "gamjavector",
        Some("GamjaVector_"),
        Some("GamjaVector_20260101."),
    ),
    (
        ServiceId::Kms,
        "kms",
        Some("TrentService."),
        Some("TrentService."),
    ),
    (
        ServiceId::SecretsManager,
        "secretsmanager",
        Some("secretsmanager."),
        Some("secretsmanager."),
    ),
    (ServiceId::Sts, "sts", None, None),
    (ServiceId::Pki, "pki", None, None),
    (ServiceId::Ssh, "ssh", None, None),
    (ServiceId::Stack, "stack", None, None),
    (ServiceId::Branch, "branch", None, None),
    (ServiceId::Iam, "iam", None, None),
    (ServiceId::Kvstore, "kvstore", None, None),
];

const CONST_ALL: [ServiceId; 16] = ServiceId::ALL;
const CONST_S3_NAME: &str = ServiceId::S3.sigv4_name();

#[test]
fn service_id_matches_baseline_contract() {
    assert_eq!(CONST_S3_NAME, "s3");
    assert_eq!(
        CONST_ALL,
        BASELINE.map(|(service, _, _, _)| service),
        "ServiceId::ALL order or membership drifted"
    );

    for (service, sigv4, match_prefix, amz_prefix) in BASELINE {
        assert_eq!(service.sigv4_name(), sigv4);
        assert_eq!(ServiceId::from_sigv4(sigv4), Some(service));

        match (match_prefix, amz_prefix) {
            (Some(match_p), Some(amz_p)) => {
                assert_eq!(
                    service.amz_target("Op").as_deref(),
                    Some(format!("{amz_p}Op").as_str())
                );
                assert_eq!(
                    ServiceId::from_amz_target(&format!("{match_p}Op")),
                    Some(service)
                );
                assert_eq!(
                    ServiceId::from_amz_target(&format!("  {match_p}Op\t")),
                    Some(service)
                );
            }
            (None, None) => assert_eq!(service.amz_target("Op"), None),
            _ => unreachable!("baseline prefix pair must match"),
        }
    }

    for (input, expected) in [
        ("", None),
        ("   ", None),
        ("Unknown.Op", None),
        ("s3.GetObject", None),
        ("dynamodb_20120810.GetItem", None),
        ("SecretsManager.GetSecretValue", None),
        (
            "AmazonEC2ContainerRegistry_V20140101.DescribeRepositories",
            None,
        ),
        ("AmazonSQS", None),
        ("DynamoDB", None),
        ("DynamoDB_20990101.Query", Some(ServiceId::DynamoDb)),
        ("GamjaVector_20250101.Search", Some(ServiceId::GamjaVector)),
        (
            "DynamoDB_20120810.AmazonSQS.SendMessage",
            Some(ServiceId::DynamoDb),
        ),
        ("AmazonSQS.DynamoDB_20120810.GetItem", Some(ServiceId::Sqs)),
        (
            "TrentService.secretsmanager.GetSecretValue",
            Some(ServiceId::Kms),
        ),
    ] {
        assert_eq!(
            ServiceId::from_amz_target(input),
            expected,
            "from_amz_target({input:?})"
        );
    }

    for unknown in ["", "S3", " s3 ", "unknown"] {
        assert_eq!(ServiceId::from_sigv4(unknown), None);
    }
}
