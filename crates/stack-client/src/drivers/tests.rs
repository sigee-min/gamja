use super::*;
use contracts::table::{
    TableId,
    json_codec::{decode_create_table, encode_table_description},
};

fn resource(kind: ResourceKind, desired: Value) -> ResourceNode {
    ResourceNode::new(
        ResourceAddr::new(kind, "orders"),
        "orders",
        desired,
        vec![],
        DeletionPolicy::Retain,
        false,
    )
    .unwrap()
}

#[test]
fn table_observation_roundtrips_owned_schema_and_only_stream_updates() {
    let mut node = resource(
        ResourceKind::Table,
        json!({
            "partitionKey":{"name":"pk","type":"S"},
            "gsis":[{"name":"byUser","keySchema":{"partitionKey":{"name":"user","type":"S"}},"projection":"all"}],
            "lsis":[],"payloadIndexes":[],"multiVectorIndexes":[],"sparseIndexes":[],
            "vectorIndexes":[{"name":"vec","vectorAttr":"embedding","dimension":32,"metric":"cosine","quantization":"float32","nlist":16}],
            "ttl":{"attrName":"expires","enabled":true},
            "throughput":{"readCapacityUnits":0,"writeCapacityUnits":0},
            "stream":"newAndOldImages"
        }),
    );
    let body = table::request(&node, &Action::Create).unwrap();
    let (spec, _) =
        decode_create_table(&serde_json::from_slice(body.body()).unwrap(), 123).unwrap();
    let mut schema = spec.into_schema(TableId(61));
    schema.schema_version = 9;
    let mut reply = json!({"GamjaIncarnation":schema.physical_identity(),"GamjaRevision":9,
        "Table":encode_table_description(&schema,4,"ACTIVE","us-east-1")});
    reply["Table"]["ItemCount"] = json!(231);
    let observed = table::observation("orders", &reply).unwrap();
    assert_eq!(observed.revision, 9);
    assert!(table::diff(&node, &observed.fields).is_empty());
    node.desired["throughput"]["readCapacityUnits"] = json!(5);
    let changes = table::diff(&node, &observed.fields);
    assert_eq!(changes.len(), 1);
    assert!(changes[0].immutable);
    assert_eq!(changes[0].path, "/tables/orders/throughput");
    node.desired["throughput"]["readCapacityUnits"] = json!(0);
    node.desired["stream"] = json!("keysOnly");
    let changes = table::diff(&node, &observed.fields);
    assert_eq!(changes.len(), 1);
    assert!(!changes[0].immutable);
    let update = table::request(&node, &Action::Update(observed.id.0)).unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(update.body()).unwrap(),
        json!({
            "TableName":"orders","StreamSpecification":{"StreamEnabled":true,"StreamViewType":"KEYS_ONLY"}
        })
    );
    node.desired["gsis"] = json!([]);
    let changes = table::diff(&node, &observed.fields);
    assert_eq!(changes.len(), 2);
    assert!(
        changes
            .iter()
            .any(|f| f.path == "/tables/orders/gsis" && f.immutable)
    );
    reply["Table"]["TableId"] = json!(62);
    assert!(table::observation("orders", &reply).is_err());
}

#[test]
fn queue_defaults_and_service_attributes_are_not_desired_changes() {
    let mut node = resource(
        ResourceKind::Queue,
        json!({"fifo":false,"attributes":{"VisibilityTimeout":"42"}}),
    );
    let live = json!({"name":"orders","fifo":false,"attributes":{"VisibilityTimeout":"42","CreatedTimestamp":"123","ApproximateNumberOfMessages":"3","DelaySeconds":"0"}});
    assert!(queue::diff(&node, &live).is_empty());
    node.desired["attributes"]["VisibilityTimeout"] = json!("7");
    let update = queue::request(&node, &Action::Update("queue-1".into()), "root").unwrap();
    let value: Value = serde_json::from_slice(update.body()).unwrap();
    assert_eq!(value["Attributes"], node.desired["attributes"]);
    assert_eq!(queue::diff(&node, &live).len(), 1);
    node.desired["fifo"] = json!(true);
    assert!(
        queue::diff(&node, &live)
            .iter()
            .any(|f| f.path == "/queues/orders/fifo" && f.immutable)
    );
}

#[test]
fn policy_edges_come_from_the_live_document_and_ignore_the_parent() {
    let region = "us-east-1";
    let live = json!({"Statement":[{"Resource":[Arn::s3_object("orders","*").to_aws_arn(),
        Arn::s3_bucket("images").to_gamja_arn(),Arn::s3_object("images","*").to_aws_arn()]},
        {"Resource":Arn::table(region,"root","products").to_aws_arn()},
        {"Resource":Arn::sqs_queue(region,"root","orders").to_aws_arn()}]});
    let excluded = Arn::s3_bucket("excluded").to_aws_arn();
    let edges =
        |statement| bucket_policy::resources(&json!({"Statement":statement}), "orders", region);
    assert!(edges(json!({"NotResource":excluded})).unwrap().is_empty());
    assert!(edges(json!({"Resource":"*", "NotResource":excluded})).is_err());
    assert!(edges(json!({"Effect":"Allow"})).is_err());
    let refs = bucket_policy::resources(&live, "orders", region).unwrap();
    assert_eq!(refs.len(), 3);
    for (kind, name) in [
        (ResourceKind::Table, "products"),
        (ResourceKind::Queue, "orders"),
        (ResourceKind::Bucket, "images"),
    ] {
        assert!(refs.contains_key(&ResourceAddr::new(kind, name)));
    }
    let policy = resource(ResourceKind::BucketPolicy, json!({"Statement":[]}));
    let changes = bucket_policy::diff(&policy, &live);
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].path, "/buckets/orders/policy");
    assert!(!changes[0].immutable);
    assert!(bucket_policy::resources(&live, "orders", "other").is_err());
}

#[test]
fn bucket_errors_keep_the_action_and_never_empty_a_bucket() {
    use http::StatusCode;
    let node = resource(
        ResourceKind::Bucket,
        json!({"notifications":{"enabled":true}}),
    );
    assert!(bucket::diff(&node, &json!({"name":"orders","creationDate":7})).is_empty());
    let delete = bucket::request(&node, &Action::Delete("1:1".into())).unwrap();
    assert_eq!(delete.method(), Method::DELETE);
    assert_eq!(delete.uri(), "/orders");
    assert!(delete.body().is_empty());
    let arn = Arn::s3_bucket("orders").to_gamja_arn();
    let map = |status, code| {
        api(
            PublicApiError::Response { status, code },
            iam_actions::s3::CREATE_BUCKET,
            arn.clone(),
        )
    };
    assert_eq!(
        map(StatusCode::CONFLICT, AwsErrorCode::BucketAlreadyExists),
        DriverError::Conflict
    );
    assert_eq!(
        api(
            PublicApiError::Response {
                status: StatusCode::CONFLICT,
                code: AwsErrorCode::BucketNotEmpty
            },
            iam_actions::s3::DELETE_BUCKET,
            arn.clone()
        ),
        DriverError::NotEmpty
    );
    assert_eq!(
        map(StatusCode::FORBIDDEN, AwsErrorCode::Unknown),
        DriverError::AccessDenied {
            action: iam_actions::s3::CREATE_BUCKET.into(),
            arn: arn.clone()
        }
    );
    assert!(matches!(
        map(StatusCode::SERVICE_UNAVAILABLE, AwsErrorCode::Unknown),
        DriverError::Failed {
            retryable: true,
            ..
        }
    ));
}

#[test]
fn catalog_requires_complete_evidence_and_explicit_drop() {
    let mut db = resource(
        ResourceKind::RdbDatabase,
        json!({"publication":{"cluster":"default","adminSecretArn":"arn:gamja:secretsmanager:us-east-1:root:secret:admin"},"extensions":["vector"]}),
    );
    let mut view = json!({"incarnation":null,"revision":null,"currentVersionId":null,"catalog":null,"applied":null});
    assert!(rdb::snapshot(&db, &view).unwrap().is_none());
    view["incarnation"] = json!("owned");
    view["revision"] = json!(1);
    assert!(rdb::snapshot(&db, &view).is_err());
    view["catalog"] = json!({"type":"database"});
    assert!(rdb::snapshot(&db, &view).is_err());
    view["catalog"]["extensions"] = json!([]);
    let live = rdb::snapshot(&db, &view).unwrap().unwrap();
    assert!(!rdb::diff(&db, &live.fields)[0].immutable);
    let delete = Action::Delete(live.id.0);
    assert!(rdb::request(&db, &delete, &[]).is_err());
    db.deletion = DeletionPolicy::Delete;
    let body = rdb::request(&db, &delete, &[]).unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(body.body()).unwrap()["plan"],
        json!({"type":"dropDatabase","deletionPolicy":"delete"})
    );
    let role = resource(ResourceKind::RdbRole, json!({}));
    view["catalog"] = json!({"type":"role","login":false,"hasPassword":false});
    assert!(rdb::snapshot(&role, &view).is_err());
    view["catalog"]["memberOf"] = json!([]);
    assert!(rdb::snapshot(&role, &view).unwrap().is_some());
}

#[test]
fn native_cluster_requires_identity_and_only_patches_tls_and_tags() {
    let mut node = resource(
        ResourceKind::KvCluster,
        json!({"engine":"kvstore","port":6379,"tls":true,"tags":{"tier":"cache"}}),
    );
    let mut view = json!({"cluster_id":"orders","namespace":"root","arn":Arn::kvstore_cluster("us-east-1","root","orders").to_gamja_arn(),"engine":"kvstore","endpoint_port":6379,"tls_enabled":false,"tags":{}});
    assert!(kv::snapshot(&node, "us-east-1", &view).is_err());
    view["incarnation"] = json!("original");
    assert!(kv::snapshot(&node, "us-east-1", &view).is_err());
    view["revision"] = json!(5);
    let live = kv::snapshot(&node, "us-east-1", &view).unwrap();
    let changes = kv::diff(&node, &live.fields);
    assert_eq!(changes.len(), 2);
    assert!(changes.iter().all(|c| !c.immutable));
    let req = kv::request(&node, &Action::Update(live.id.0.clone())).unwrap();
    assert_eq!(req.method(), Method::PATCH);
    assert_eq!(req.uri(), "/v1/kvstore/clusters/orders");
    assert_eq!(
        serde_json::from_slice::<Value>(req.body()).unwrap(),
        json!({"tls_enabled":true,"tags":{"tier":"cache"}})
    );
    node.desired["engine"] = json!("redis");
    node.desired["port"] = json!(6380);
    assert_eq!(
        kv::diff(&node, &live.fields)
            .iter()
            .filter(|c| c.immutable)
            .count(),
        2
    );
    let delete = kv::request(&node, &Action::Delete(live.id.0)).unwrap();
    assert_eq!(delete.method(), Method::DELETE);
    assert!(delete.body().is_empty());
}
