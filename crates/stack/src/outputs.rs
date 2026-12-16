//! Deterministic, non-secret deployment outputs shared by the CLI and operator.
use crate::{
    engine::{ResourceAddr, ResourceGraph, ResourceKind},
    lower::TargetResolver,
    spec::ValidatedStack,
};
use std::collections::BTreeMap;

/// Only the database/role separator becomes '_'. Lowercase 'x' introduces
/// a byte escape and cannot occur in the uppercased plain text.
fn role_key(logical: &str) -> String {
    let mut key = String::from("GAMJA_RDBROLE_");
    for byte in logical.bytes() {
        match byte {
            b':' => key.push('_'),
            b'a'..=b'z' | b'0'..=b'9' => key.push(byte.to_ascii_uppercase() as char),
            _ => key.push_str(&format!("x{byte:02X}")),
        }
    }
    key
}

/// The ARN suffix also occupies a key in this same namespace.
pub(crate) fn keys(addr: &ResourceAddr) -> [String; 2] {
    let key = if addr.kind == ResourceKind::RdbRole {
        role_key(&addr.logical)
    } else {
        format!(
            "GAMJA_{}",
            addr.to_key()
                .to_ascii_uppercase()
                .replace(|c: char| !c.is_ascii_alphanumeric(), "_")
        )
    };
    let arn = format!("{key}_ARN");
    [key, arn]
}

pub struct Outputs;

impl Outputs {
    /// Resolve only names and ARNs. Secret exports are never ConfigMap data.
    pub fn for_target(
        stack: &ValidatedStack,
        graph: &ResourceGraph,
        resolver: &dyn TargetResolver,
        endpoint: &str,
        region: &str,
    ) -> BTreeMap<String, String> {
        let spec = stack.as_spec();
        let target = resolver.target();
        let mut env = BTreeMap::from([
            ("GAMJA_ENDPOINT".into(), endpoint.to_owned()),
            ("AWS_REGION".into(), region.to_owned()),
            ("GAMJA_STACK".into(), spec.name.clone()),
            ("GAMJA_TARGET".into(), target.as_registry_target()),
        ]);
        if let Some(branch) = target.branch() {
            env.insert("GAMJA_BRANCH".into(), branch.as_str().to_owned());
        }
        for (addr, node) in graph.nodes() {
            let [key, arn_key] = keys(addr);
            let arn = resolver
                .arn(addr.kind, node.physical.as_str())
                .to_gamja_arn();
            if addr.kind == ResourceKind::IamRole
                && spec.outputs.app_role.as_ref() == Some(&addr.logical)
            {
                env.insert("AWS_ROLE_ARN".into(), arn.clone());
            }
            env.insert(key, node.physical.to_string());
            env.insert(arn_key, arn);
        }
        for member in resolver.branch_members() {
            let [key, arn_key] = keys(&member.addr);
            let arn = resolver
                .arn(member.addr.kind, &member.physical)
                .to_gamja_arn();
            env.insert(key, member.physical.clone());
            env.insert(arn_key, arn);
        }
        env
    }
}
