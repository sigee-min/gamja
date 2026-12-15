//! Deterministic, non-secret deployment outputs shared by the CLI and operator.
use crate::{
    engine::{ResourceAddr, ResourceGraph, ResourceKind},
    lower::TargetResolver,
    spec::ValidatedStack,
};
use std::collections::BTreeMap;

/// Normalize the complete address, including the database/role separator.
/// The ARN suffix also occupies a key in this same namespace.
pub(crate) fn keys(addr: &ResourceAddr) -> [String; 2] {
    let key = format!(
        "GAMJA_{}",
        addr.to_key()
            .to_ascii_uppercase()
            .replace(|c: char| !c.is_ascii_alphanumeric(), "_")
    );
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
        let mut env = BTreeMap::from([
            ("GAMJA_ENDPOINT".into(), endpoint.to_owned()),
            ("AWS_REGION".into(), region.to_owned()),
            ("GAMJA_STACK".into(), spec.name.clone()),
            ("GAMJA_TARGET".into(), "main".into()),
        ]);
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
        env
    }
}
