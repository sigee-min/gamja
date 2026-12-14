use super::*;
use ServiceId::Sqs;
use contracts::sqs::{canonical_queue_arn, parse_queue_url_parts};
pub(super) fn request(node: &ResourceNode, action: &Action, account: &str) -> Result<Wire> {
    let name = &node.physical.0;
    let url = format!("/{account}/{name}");
    let (op, body) = match action {
        Action::Create => {
            let mut attrs = node.desired["attributes"].clone();
            if node.desired["fifo"] == true {
                attrs["FifoQueue"] = json!("true");
            }
            ("CreateQueue", json!({"QueueName":name,"Attributes":attrs}))
        }
        Action::Update(_) => (
            "SetQueueAttributes",
            json!({"QueueUrl":url,"Attributes":node.desired["attributes"]}),
        ),
        Action::Delete(_) => ("DeleteQueue", json!({"QueueUrl":url})),
        Action::Recover => (
            "GetQueueAttributes",
            json!({"QueueUrl":url,"AttributeNames":["All"]}),
        ),
    };
    json_request(Sqs, op, body)
}
pub(super) async fn describe(data: &Data, node: &ResourceNode) -> Result<Option<Observation>> {
    let name = &node.physical.0;
    let req = json_request(Sqs, "GetQueueUrl", json!({"QueueName":name}))?;
    let arn = |ns: &str| Arn::sqs_queue(data.client.region(), ns, name).to_gamja_arn();
    let Some(reply) = data
        .read(Sqs, req, iam_actions::sqs::GET_QUEUE_URL, arn("*"))
        .await?
    else {
        return Ok(None);
    };
    let value: Value = reply.json().map_err(failed)?;
    let url = value["QueueUrl"].as_str().ok_or_else(invalid)?;
    let (ns, actual) = parse_queue_url_parts(url, "root").map_err(|_| invalid())?;
    if &actual != name {
        return Err(invalid());
    }
    let req = json_request(
        Sqs,
        "GetQueueAttributes",
        json!({"QueueUrl":url,"AttributeNames":["All"]}),
    )?;
    let reply = data
        .read(Sqs, req, iam_actions::sqs::GET_QUEUE_ATTRIBUTES, arn(&ns))
        .await?
        .ok_or(DriverError::Conflict)?;
    let value: Value = reply.json().map_err(failed)?;
    let attrs = &value["Attributes"];
    let queue = canonical_queue_arn(attrs["QueueArn"].as_str().ok_or_else(invalid)?)
        .map_err(|_| invalid())?;
    let generation = value["GamjaGeneration"].as_u64().ok_or_else(invalid)?;
    let revision = value["GamjaRevision"].as_u64().ok_or_else(invalid)?;
    if queue != arn(&ns) || generation == 0 || revision == 0 {
        return Err(invalid());
    }
    let id = format!("{queue}/{generation}").into();
    Ok(Some(Observation {
        id,
        revision,
        bindings: vec![],
        fields: json!({"name":name,"fifo":attrs["FifoQueue"]=="true","attributes":attrs}),
    }))
}

pub(super) fn diff(node: &ResourceNode, live: &Value) -> Vec<FieldChange> {
    let path = format!("/queues/{}", node.addr.logical);
    let mut fields = vec![];
    for (key, value) in [
        ("name", json!(node.physical)),
        ("fifo", node.desired["fifo"].clone()),
    ] {
        fields.extend(change(format!("{path}/{key}"), &live[key], &value, true));
    }
    if let Some(attrs) = node.desired["attributes"].as_object() {
        for (key, value) in attrs {
            fields.extend(change(
                format!("{path}/attributes/{key}"),
                &live["attributes"][key],
                value,
                false,
            ));
        }
    }
    fields
}
