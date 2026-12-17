//! Render the Helm CRD from the canonical StackSpec at golden-test time.
use contracts::validation::MAX_CONFIG_BYTES;
use model::fs::{atomic_write, read_text};
use serde_json::{Value, json};

// Kubernetes structural schemas require inline definitions, a single type per
// field and all object fields declared outside oneOf. StackSpec's deserializer
// still validates the mixed scalar/object unions Kubernetes cannot represent.
fn structural(node: &Value, defs: &Value) -> Value {
    if let Some(name) = node["$ref"]
        .as_str()
        .and_then(|v| v.strip_prefix("#/$defs/"))
    {
        return structural(&defs[name], defs);
    }
    for key in ["anyOf", "oneOf"] {
        if let Some(variants) = node[key].as_array() {
            if variants.len() == 2 && variants[1]["type"] == "null" {
                let mut value = structural(&variants[0], defs);
                value["nullable"] = json!(true);
                return value;
            }
            if variants.iter().any(|v| v["type"] != "object") {
                return json!({"x-kubernetes-preserve-unknown-fields":true});
            }
            let mut value = json!({"type":"object","properties":{}});
            let mut required = Vec::new();
            for variant in variants {
                let fields = structural(variant, defs);
                for (name, field) in fields["properties"].as_object().expect("object union") {
                    assert!(value["properties"][name].is_null());
                    value["properties"][name] = field.clone();
                }
                required.push(json!({"required":variant["required"]}));
            }
            value["oneOf"] = json!(required);
            return value;
        }
    }
    let mut out = json!({});
    for (k, v) in node.as_object().expect("schema object") {
        match k.as_str() {
            "$schema" | "$defs" | "title" => (),
            "properties" => {
                out[k] = json!({});
                for (name, field) in v.as_object().expect("properties") {
                    out[k][name] = structural(field, defs);
                }
            }
            "additionalProperties" if v == false => (),
            "items" | "additionalProperties" => out[k] = structural(v, defs),
            "type" if v.is_array() => {
                assert_eq!(v[1], "null");
                out["type"] = v[0].clone();
                out["nullable"] = json!(true);
            }
            _ => out[k] = v.clone(),
        }
    }
    out
}

fn shared_secret_versions_schema() -> Value {
    json!({"type":"array","items":{"type":"object","required":["name"],"properties":{
        "name":{"type":"string"},"version":{"type":"object","required":["incarnation","revision"],
        "properties":{"incarnation":{"type":"string"},"revision":{"type":"integer","format":"int64","minimum":1}}}}}})
}

fn shared_conditions_schema() -> Value {
    json!({"type":"array","x-kubernetes-list-type":"map","x-kubernetes-list-map-keys":["type"],
    "items":{"type":"object","required":["type","status","reason","message","lastTransitionTime"],
    "properties":{"type":{"type":"string"},"status":{"type":"string","enum":["True","False","Unknown"]},
    "reason":{"type":"string"},"message":{"type":"string"},"lastTransitionTime":{"type":"string","format":"date-time"},
    "observedGeneration":{"type":"integer","format":"int64"}}}})
}

fn crd() -> Value {
    let schema = stack::spec::json_schema();
    let spec = structural(&schema, &schema["$defs"]);
    let status = json!({"type":"object","properties":{
        "observedGeneration":{"type":"integer","format":"int64"},
        "deployment":{"type":"object","required":["name","roleArn","clusterUid"],"properties":{
            "name":{"type":"string"},"roleArn":{"type":"string"},"clusterUid":{"type":"string"}}},
        "secretVersions":shared_secret_versions_schema(),
        "lastAppliedDigest" :{"type":"string"},
        "lastSyncTime":{"type":"string","format":"date-time"},
        "resources":{"type":"object","additionalProperties":{"type":"integer","minimum":0}},
        "conditions":shared_conditions_schema()
    }});
    let mut crd = json!({
        "apiVersion":"apiextensions.k8s.io/v1","kind":"CustomResourceDefinition",
        "metadata":{"name":"gamjastacks.stack.gamja.io","annotations":{
            "helm.sh/resource-policy":"keep","argocd.argoproj.io/sync-wave":"-10"}},
        "spec":{"group":"stack.gamja.io","scope":"Namespaced",
        "names":{"kind":"GamjaStack","plural":"gamjastacks","singular":"gamjastack","shortNames":["gstack"]},
        "versions":[{"name":"v1alpha1","served":true,"storage":true,"subresources":{"status":{}},
        "additionalPrinterColumns":[
            {"name":"Ready","type":"string","jsonPath":".status.conditions[?(@.type=='Ready')].status"},
            {"name":"Synced","type":"string","jsonPath":".status.conditions[?(@.type=='Synced')].status"},
            {"name":"Resources","type":"integer","jsonPath":".status.resources.total"},
            {"name":"Age","type":"date","jsonPath":".metadata.creationTimestamp"}],
        "schema":{"openAPIV3Schema":{"type":"object","required":["spec"],"properties":{"spec":spec,"status":status}}}}]}
    });
    crd.sort_all_objects();
    crd
}

fn preview_crd() -> Value {
    let schema = stack::spec::preview_json_schema();
    let spec = structural(&schema, &schema["$defs"]);
    let status = json!({"type":"object","properties":{
        "observedGeneration":{"type":"integer","format":"int64"},
        "deployment":{"type":"object","required":["account","base","branch","clusterUid","createdAt","roleArn"],"properties":{
            "account":{"type":"string"},"base":{"type":"string"},"branch":{"type":"string"},
            "clusterUid":{"type":"string"},"createdAt":{"type":"string","format":"date-time"},
            "roleArn":{"type":"string"}}},
        "branch":{"type":"string"},
        "expiresAt":{"type":"string","format":"date-time"},
        "expired":{"type":"boolean"},
        "outputs":{"type":"object","required":["configMap"],"properties":{
            "configMap":{"type":"string"},"secret":{"type":"string"}}},
        "secretVersions":shared_secret_versions_schema(),
        "lastAppliedDigest":{"type":"string"},
        "lastSyncTime":{"type":"string","format":"date-time"},
        "resources":{"type":"object","additionalProperties":{"type":"integer","minimum":0}},
        "conditions":shared_conditions_schema()
    }});
    let mut crd = json!({
        "apiVersion":"apiextensions.k8s.io/v1","kind":"CustomResourceDefinition",
        "metadata":{"name":"gamjapreviews.stack.gamja.io","annotations":{
            "helm.sh/resource-policy":"keep","argocd.argoproj.io/sync-wave":"-10"}},
        "spec":{"group":"stack.gamja.io","scope":"Namespaced",
        "names":{"kind":"GamjaPreview","plural":"gamjapreviews","singular":"gamjapreview","shortNames":["gpreview"]},
        "versions":[{"name":"v1alpha1","served":true,"storage":true,"subresources":{"status":{}},
        "additionalPrinterColumns":[
            {"name":"Ready","type":"string","jsonPath":".status.conditions[?(@.type=='Ready')].status"},
            {"name":"Branch","type":"string","jsonPath":".status.branch"},
            {"name":"Expires","type":"string","jsonPath":".status.expiresAt"},
            {"name":"Age","type":"date","jsonPath":".metadata.creationTimestamp"}],
        "schema":{"openAPIV3Schema":{"type":"object","required":["spec"],"properties":{"spec":spec,"status":status}}}}]}
    });
    crd.sort_all_objects();
    crd
}

#[test]
fn stack_crd_golden_and_shop() {
    let crd = crd();
    let yaml = contracts::yaml::emit_yaml(&crd);
    assert_eq!(
        serde_yaml_ng::from_str::<Value>(&yaml).expect("CRD YAML"),
        crd
    );
    let template = format!("{{{{- if .Values.installCRDs }}}}\n{yaml}{{{{- end }}}}\n");
    let file = "../../tools/deploy/helm/charts/operator/templates/crds/gamjastacks.yaml";
    if std::env::var_os("GAMJA_UPDATE_STACK_CRD").is_some() {
        atomic_write(file.as_ref(), template.as_bytes(), None).expect("write golden");
    }
    assert_eq!(
        read_text(file.as_ref(), MAX_CONFIG_BYTES).expect("chart CRD"),
        template
    );
    let shop = stack::spec::parse_toml(include_str!(
        "../../../crates/stack/tests/fixtures/shop.toml"
    ))
    .expect("fixture");
    let schema = &crd["spec"]["versions"][0]["schema"]["openAPIV3Schema"];
    let validator = jsonschema::validator_for(schema).expect("schema");
    validator.validate(&json!({"apiVersion":"stack.gamja.io/v1alpha1","kind":"GamjaStack","metadata":{"name":"shop"},"spec":shop})).expect("shop validates");
    assert!(!validator.is_valid(&json!({"spec":{}})));
    assert!(!yaml.contains("\"default\":"));
}

#[test]
fn preview_crd_golden_and_shop() {
    let crd = preview_crd();
    let yaml = contracts::yaml::emit_yaml(&crd);
    assert_eq!(
        serde_yaml_ng::from_str::<Value>(&yaml).expect("preview CRD YAML"),
        crd
    );
    let template = format!("{{{{- if .Values.installCRDs }}}}\n{yaml}{{{{- end }}}}\n");
    let file = "../../tools/deploy/helm/charts/operator/templates/crds/gamjapreviews.yaml";
    if std::env::var_os("GAMJA_UPDATE_STACK_CRD").is_some() {
        atomic_write(file.as_ref(), template.as_bytes(), None).expect("write preview golden");
    }
    assert_eq!(
        read_text(file.as_ref(), MAX_CONFIG_BYTES).expect("preview chart CRD"),
        template
    );
    let shop = stack::spec::parse_toml(include_str!(
        "../../../crates/stack/tests/fixtures/shop.toml"
    ))
    .expect("fixture");
    let preview = stack::spec::PreviewSpec {
        stack: shop,
        base: Some("shop".into()),
        branch: Some(stack::target::BranchName::parse("pr-123").expect("branch")),
        app_service_account: "shop-app".into(),
        ttl: Some(stack::spec::PreviewDuration::parse("168h").expect("ttl")),
    };
    let schema = &crd["spec"]["versions"][0]["schema"]["openAPIV3Schema"];
    let validator = jsonschema::validator_for(schema).expect("preview schema");
    validator
        .validate(&json!({
            "apiVersion": "stack.gamja.io/v1alpha1",
            "kind": "GamjaPreview",
            "metadata": {"name": "pr-123", "namespace": "preview-123"},
            "spec": preview
        }))
        .expect("preview validates");
    assert!(!validator.is_valid(&json!({"spec": {}})));
    assert!(!yaml.contains("\"default\":"));
}

#[test]
fn argo_health_cases() -> Result<(), Box<dyn std::error::Error>> {
    use mlua::{Lua, LuaSerdeExt};
    let root = std::path::Path::new("../../tools/deploy/argocd");
    let dir = root.join("resource_customizations/stack.gamja.io/GamjaStack");
    let script = read_text(&dir.join("health.lua"), MAX_CONFIG_BYTES)?;
    let read = |path: std::path::PathBuf| {
        serde_yaml_ng::from_str::<Value>(&read_text(&path, MAX_CONFIG_BYTES).expect("read fixture"))
    };
    let cm = read(root.join("argocd-cm.yaml"))?;
    assert_eq!(
        cm["data"]["resource.customizations.health.stack.gamja.io_GamjaStack"],
        script
    );
    let cases = read(dir.join("health_test.yaml"))?;
    let cases = cases["tests"].as_array().expect("health cases");
    assert_eq!(
        cases.len(),
        std::fs::read_dir(dir.join("testdata"))?.count()
    );
    let lua = Lua::new();
    for case in cases {
        let path = case["inputPath"].as_str().expect("fixture path");
        lua.globals()
            .set("obj", lua.to_value(&read(dir.join(path))?)?)?;
        let result: Value = lua.from_value(lua.load(&script).eval()?)?;
        assert_eq!(result, case["healthStatus"], "{path}");
    }
    Ok(())
}
