#![forbid(unsafe_code)]

use gamja_operator::reconcile::{INVALID, ROLE_ARN_REQUIRED, validate_role_arn};

type Case<'a> = (
    Option<&'a str>,
    Option<&'a str>,
    Result<(&'a str, &'a str), &'a str>,
);

#[test]
fn validate_role_arn_preserves_operator_contract() {
    let cases: &[Case<'_>] = &[
        (
            Some("arn:gamja:iam::acme:role/Stack"),
            None,
            Ok(("arn:gamja:iam::acme:role/Stack", "acme")),
        ),
        (
            Some("  arn:aws:iam::000000000000:role/team/Deploy  "),
            Some("root"),
            Ok(("arn:aws:iam::000000000000:role/team/Deploy", "root")),
        ),
        (
            Some("arn:aws:iam::000000000000:role/Deploy"),
            Some("000000000000"),
            Err(INVALID),
        ),
        (
            Some("arn:gamja:iam:us-east-1:acme:role/Stack"),
            Some("acme"),
            Ok(("arn:gamja:iam:us-east-1:acme:role/Stack", "acme")),
        ),
        (
            Some("arn:gamja:iam::acme:role/Stack"),
            Some("other"),
            Err(INVALID),
        ),
        (None, None, Err(ROLE_ARN_REQUIRED)),
        (Some(""), None, Err(ROLE_ARN_REQUIRED)),
        (Some("   \t"), None, Err(ROLE_ARN_REQUIRED)),
        (Some("not-an-arn"), None, Err(INVALID)),
        (Some("arn:other:iam::acme:role/Stack"), None, Err(INVALID)),
        (Some("arn:gamja:s3:::bucket/role/Stack"), None, Err(INVALID)),
        (
            Some("arn:aws:sts::acme:assumed-role/Stack/sess"),
            None,
            Err(INVALID),
        ),
        (Some("arn:gamja:iam::acme:user/alice"), None, Err(INVALID)),
        (Some("arn:gamja:iam:::role/Stack"), None, Err(INVALID)),
        (Some("arn:gamja:iam::acme:role/"), None, Err(INVALID)),
        (Some("arn:gamja:iam::acme:role/a/../b"), None, Err(INVALID)),
    ];

    for &(role_arn, account, expected) in cases {
        let actual = validate_role_arn(role_arn, account);
        let expected = expected.map(|(role, ns)| (role.to_owned(), ns.to_owned()));
        assert_eq!(
            actual, expected,
            "role_arn={role_arn:?}, account={account:?}"
        );
    }
}
