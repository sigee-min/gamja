//! The published guarded-operation requests accept and refuse what the Rust types do.
#![cfg(feature = "control")]
#![allow(clippy::expect_used)]

use contracts::ops::{AdminOpExecuteRequest, AdminOpPreviewRequest, ConsoleAdminOp};
use serde_json::{Value, json};
use std::collections::BTreeSet;

type Decode<'a> = &'a dyn Fn(Value) -> Result<(), String>;

fn decode<T: serde::de::DeserializeOwned>(value: Value) -> Result<(), String> {
    let decoded = serde_json::from_value::<T>(value);
    decoded.map(drop).map_err(|e| e.to_string())
}

fn resolve<'a>(doc: &'a Value, schema: &'a Value) -> &'a Value {
    let at = schema["$ref"].as_str();
    at.map_or(schema, |at| doc.pointer(&at[1..]).expect(at))
}

fn strings(list: &Value) -> BTreeSet<&str> {
    let items = list.as_array().into_iter().flatten();
    items.filter_map(Value::as_str).collect()
}

/// Serde lists every name it takes when it refuses an unknown field or variant.
fn assert_rust_names(published: BTreeSet<&str>, refusal: Result<(), String>) {
    let message = refusal.expect_err("unexpected name");
    let names = message.split('`').skip(3).step_by(2).collect();
    assert_eq!(published, names, "{message}");
}

fn union_agrees(doc: &Value, schema: &Value, decodes: Decode) {
    let tag = schema["oneOf"][0]["required"][0].as_str().expect("tag"); // listed first
    let mut published = BTreeSet::new();
    for branch in schema["oneOf"].as_array().expect("oneOf") {
        for name in strings(&branch["properties"][tag]["enum"]) {
            assert!(published.insert(name), "{name} is published twice");
            let mut sample = branch["examples"][0].clone();
            sample[tag] = name.into();
            object_agrees(doc, branch, &sample, tag, decodes);
        }
    }
    assert_rust_names(published, decodes(json!({ tag: "unexpected" })));
}

fn object_agrees(doc: &Value, schema: &Value, sample: &Value, tag: &str, decodes: Decode) {
    let schema = resolve(doc, schema);
    decodes(sample.clone()).unwrap_or_else(|e| panic!("{sample}: {e}"));
    assert_eq!(schema["additionalProperties"], false, "{sample}");
    let probe = |name: &str, value: Value| {
        let mut changed = sample.clone();
        changed[name] = value;
        decodes(changed)
    };
    let properties = schema["properties"].as_object().expect("properties");
    let fields = properties.keys().map(String::as_str).filter(|k| *k != tag);
    assert_rust_names(fields.collect(), probe("unexpected", json!(1)));
    let mut required = BTreeSet::new();
    for (name, property) in properties {
        let mut without = sample.clone();
        without.as_object_mut().expect("object").remove(name);
        if decodes(without).is_err() {
            required.insert(name.as_str());
        }
        let property = resolve(doc, property);
        if name != tag && property["enum"].is_array() {
            assert_rust_names(strings(&property["enum"]), probe(name, json!("unexpected")));
        }
        if property["oneOf"].is_array() {
            union_agrees(doc, property, &|value| probe(name, value));
        }
        if property["type"] == "array" {
            let example = &resolve(doc, &property["items"])["examples"][0];
            let item = |value| probe(name, json!([value]));
            object_agrees(doc, &property["items"], example, "", &item);
        }
    }
    assert_eq!(strings(&schema["required"]), required, "required: {sample}");
}

#[test]
fn published_admin_op_requests_match_the_rust_types() {
    let yaml = include_str!("../../../docs/openapi/gamja-console.yaml");
    let doc: Value = serde_yaml_ng::from_str(yaml).expect("OpenAPI YAML");
    let body = |route| &doc["paths"][route]["post"]["requestBody"]["content"]["application/json"];
    let preview = body(&"/console/api/admin/ops/preview");
    let execute = body(&"/console/api/admin/ops");
    let previews: Decode = &decode::<AdminOpPreviewRequest>;
    let executes: Decode = &decode::<AdminOpExecuteRequest>;
    for name in ["drainNode", "sealActiveSlab"] {
        let sent = &preview["examples"][name]["value"];
        let done = &execute["examples"][name]["value"];
        let op: ConsoleAdminOp = serde_json::from_value(sent["op"].clone()).expect(name);
        assert_eq!(done["op"], sent["op"]);
        assert_eq!(done["confirm_target"], op.target_label());
        object_agrees(&doc, &preview["schema"], sent, "", previews);
        object_agrees(&doc, &execute["schema"], done, "", executes);
    }
}
