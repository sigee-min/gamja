use super::*;
use ServiceId::DynamoDb;
use contracts::table::{
    TableSpec,
    json_codec::{decode_table_description, encode_create_table},
};
use stack::spec;

fn stream(node: &ResourceNode) -> Result<Value> {
    let Some(view) = node.desired.get("stream") else {
        return Ok(json!({"StreamEnabled":false}));
    };
    let view: spec::StreamViewType = serde_json::from_value(view.clone()).map_err(failed)?;
    Ok(json!({"StreamEnabled":true,"StreamViewType":contracts::table::StreamViewType::from(view)}))
}
pub(super) fn request(node: &ResourceNode, action: &Action) -> Result<Wire> {
    let name = &node.physical.0;
    let (op, body) = match action {
        Action::Recover => ("DescribeTable", json!({"TableName":name})),
        Action::Delete(_) => ("DeleteTable", json!({"TableName":name})),
        Action::Update(_) => (
            "UpdateTable",
            json!({"TableName":name,"StreamSpecification":stream(node)?}),
        ),
        Action::Create => {
            let dto = serde_json::from_value(node.desired.clone()).map_err(failed)?;
            let spec = TableSpec::from(spec::NamedTableSpec(name.clone(), dto));
            if spec.name != *name || spec.is_platform_managed() {
                return Err(invalid());
            }
            spec.validate().map_err(failed)?;
            let mut doc = encode_create_table(&spec);
            if node.desired.get("stream").is_some() {
                doc["StreamSpecification"] = stream(node)?;
            }
            ("CreateTable", doc)
        }
    };
    json_request(DynamoDb, op, body)
}

pub(super) async fn describe(data: &Data, node: &ResourceNode) -> Result<Option<Observation>> {
    let name = node.physical.as_str();
    let req = request(node, &Action::Recover)?;
    let arn = Arn::table(data.client.region(), "root", name).to_gamja_arn();
    let Some(reply) = data
        .read(DynamoDb, req, iam_actions::dynamodb::DESCRIBE_TABLE, arn)
        .await?
    else {
        return Ok(None);
    };
    let value: Value = reply.json().map_err(failed)?;
    observation(name, &value).map(Some)
}

pub(super) fn observation(name: &str, value: &Value) -> Result<Observation> {
    let id = value["GamjaIncarnation"]
        .as_str()
        .filter(|v| !v.is_empty())
        .ok_or_else(invalid)?
        .to_owned();
    let revision = value["GamjaRevision"].as_u64().ok_or_else(invalid)?;
    let table = &value["Table"];
    let (number, fingerprint) = id.split_once('/').ok_or_else(invalid)?;
    if table["TableName"] != name
        || table["TableStatus"] != "ACTIVE"
        || number
            != table["TableId"]
                .as_u64()
                .filter(|n| *n != 0)
                .ok_or_else(invalid)?
                .to_string()
        || !fingerprint
            .parse::<u64>()
            .is_ok_and(|v| v != 0 && v.to_string() == fingerprint)
    {
        return Err(invalid());
    }
    let spec = decode_table_description(table).map_err(failed)?;
    let fields = serde_json::to_value(spec::TableSpec::from(spec)).map_err(failed)?;
    Ok(Observation {
        id: id.into(),
        revision,
        fields,
        bindings: vec![],
    })
}
pub(super) fn diff(node: &ResourceNode, live: &Value) -> Vec<FieldChange> {
    const OWNED: &[&str] = &[
        "name",
        "partitionKey",
        "sortKey",
        "gsis",
        "lsis",
        "vectorIndexes",
        "sparseIndexes",
        "multiVectorIndexes",
        "payloadIndexes",
        "ttl",
        "throughput",
        "stream",
    ];
    let name = json!(node.physical);
    OWNED
        .iter()
        .filter_map(|&key| {
            let desired = if key == "name" {
                &name
            } else {
                &node.desired[key]
            };
            change(
                format!("/tables/{}/{key}", node.addr.logical),
                &live[key],
                desired,
                key != "stream",
            )
        })
        .collect()
}
