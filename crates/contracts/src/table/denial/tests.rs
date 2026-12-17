use super::{ATTR_ACCOUNT, ATTR_REQUEST_ID, ATTR_TTL};
use crate::table::{
    AttributeType, PlatformService,
    platform_specs::{AUTH_DENIALS_TABLE, auth_denials_spec},
};
use crate::{
    authz::{Arn, match_arn, parse_arn},
    iam_actions::{ACTION_CATALOG, iam},
};

#[test]
fn auth_denials_platform_spec_and_iam_contracts() {
    let spec = auth_denials_spec();
    assert_eq!(spec.name, AUTH_DENIALS_TABLE);
    assert_eq!(spec.name, "_gamja.auth.denials");
    assert_eq!(spec.service, PlatformService::Auth);
    assert_eq!(spec.key_schema.partition_key.name, ATTR_ACCOUNT);
    assert_eq!(spec.key_schema.partition_key.kind, AttributeType::String);
    let sk = spec.key_schema.sort_key.as_ref().unwrap();
    assert_eq!(sk.name, ATTR_REQUEST_ID);
    assert_eq!(sk.kind, AttributeType::String);
    let ttl = spec.ttl.as_ref().unwrap();
    assert_eq!(ttl.attr_name, ATTR_TTL);
    assert!(ttl.enabled);

    for action in [iam::LIST_ACCESS_DENIALS, iam::GET_ACCESS_DENIAL] {
        let entry = ACTION_CATALOG
            .iter()
            .find(|a| a.name == action)
            .unwrap_or_else(|| panic!("missing action {action} in ACTION_CATALOG"));
        assert_eq!(entry.resource_type, "denial");
        assert!(entry.read_only);
    }

    let wildcard = Arn::iam_denial("acme", "*").to_gamja_arn();
    let specific = Arn::iam_denial("acme", "01J00000000000000000000001").to_gamja_arn();
    let other_acct = Arn::iam_denial("beta", "01J00000000000000000000001").to_gamja_arn();
    assert_eq!(wildcard, "arn:gamja:iam::acme:denial/*");
    assert!(parse_arn(&wildcard).is_ok());
    assert!(parse_arn(&specific).is_ok());
    assert!(match_arn(&wildcard, &specific, true));
    assert!(!match_arn(&wildcard, &other_acct, true));
}
