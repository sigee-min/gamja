//! Canonical IAM action identifier modules (S3, SQS, RDS, STS, DynamoDB, Vector, Peer, Vault).

/// Canonical Amazon S3 IAM action identifiers.
pub mod s3 {
    pub const ALL: &str = "s3:*";
    pub const GET_OBJECT: &str = "s3:GetObject";
    pub const GET_OBJECT_VERSION: &str = "s3:GetObjectVersion";
    pub const GET_OBJECT_ATTRIBUTES: &str = "s3:GetObjectAttributes";
    pub const GET_OBJECT_TAGGING: &str = "s3:GetObjectTagging";
    pub const HEAD_OBJECT: &str = "s3:HeadObject";
    pub const PUT_OBJECT: &str = "s3:PutObject";
    pub const PUT_OBJECT_TAGGING: &str = "s3:PutObjectTagging";
    pub const DELETE_OBJECT: &str = "s3:DeleteObject";
    pub const DELETE_OBJECTS: &str = "s3:DeleteObjects";
    pub const DELETE_OBJECT_TAGGING: &str = "s3:DeleteObjectTagging";
    pub const ABORT_MULTIPART_UPLOAD: &str = "s3:AbortMultipartUpload";
    pub const LIST_ALL_MY_BUCKETS: &str = "s3:ListAllMyBuckets";
    pub const LIST_BUCKET: &str = "s3:ListBucket";
    pub const LIST_BUCKET_VERSIONS: &str = "s3:ListBucketVersions";
    pub const LIST_BUCKET_MULTIPART_UPLOADS: &str = "s3:ListBucketMultipartUploads";
    pub const LIST_MULTIPART_UPLOAD_PARTS: &str = "s3:ListMultipartUploadParts";
    pub const GET_BUCKET_LOCATION: &str = "s3:GetBucketLocation";
    pub const HEAD_BUCKET: &str = "s3:HeadBucket";
    pub const CREATE_BUCKET: &str = "s3:CreateBucket";
    pub const DELETE_BUCKET: &str = "s3:DeleteBucket";
    pub const GET_BUCKET_POLICY: &str = "s3:GetBucketPolicy";
    pub const PUT_BUCKET_POLICY: &str = "s3:PutBucketPolicy";
    pub const DELETE_BUCKET_POLICY: &str = "s3:DeleteBucketPolicy";
    pub const GET_BUCKET_NOTIFICATION: &str = "s3:GetBucketNotification";
    pub const PUT_BUCKET_NOTIFICATION: &str = "s3:PutBucketNotification";
    pub const GET_BUCKET_AUTO_INDEX: &str = "s3:GetBucketAutoIndex";
    pub const PUT_BUCKET_AUTO_INDEX: &str = "s3:PutBucketAutoIndex";
}

/// Canonical Amazon SQS IAM action identifiers.
pub mod sqs {
    pub const ALL: &str = "sqs:*";
    pub const CREATE_QUEUE: &str = "sqs:CreateQueue";
    pub const DELETE_QUEUE: &str = "sqs:DeleteQueue";
    pub const GET_QUEUE_URL: &str = "sqs:GetQueueUrl";
    pub const GET_QUEUE_ATTRIBUTES: &str = "sqs:GetQueueAttributes";
    pub const SET_QUEUE_ATTRIBUTES: &str = "sqs:SetQueueAttributes";
    pub const LIST_QUEUES: &str = "sqs:ListQueues";
    pub const PURGE_QUEUE: &str = "sqs:PurgeQueue";
    pub const SEND_MESSAGE: &str = "sqs:SendMessage";
    pub const SEND_MESSAGE_BATCH: &str = "sqs:SendMessageBatch";
    pub const RECEIVE_MESSAGE: &str = "sqs:ReceiveMessage";
    pub const DELETE_MESSAGE: &str = "sqs:DeleteMessage";
    pub const DELETE_MESSAGE_BATCH: &str = "sqs:DeleteMessageBatch";
    pub const CHANGE_MESSAGE_VISIBILITY: &str = "sqs:ChangeMessageVisibility";
    pub const CHANGE_MESSAGE_VISIBILITY_BATCH: &str = "sqs:ChangeMessageVisibilityBatch";
    pub const ADD_PERMISSION: &str = "sqs:AddPermission";
    pub const REMOVE_PERMISSION: &str = "sqs:RemovePermission";
    pub const TAG_QUEUE: &str = "sqs:TagQueue";
    pub const UNTAG_QUEUE: &str = "sqs:UntagQueue";
    pub const LIST_QUEUE_TAGS: &str = "sqs:ListQueueTags";
    pub const LIST_DEAD_LETTER_SOURCE_QUEUES: &str = "sqs:ListDeadLetterSourceQueues";
    pub const START_MESSAGE_MOVE_TASK: &str = "sqs:StartMessageMoveTask";
    pub const CANCEL_MESSAGE_MOVE_TASK: &str = "sqs:CancelMessageMoveTask";
    pub const LIST_MESSAGE_MOVE_TASKS: &str = "sqs:ListMessageMoveTasks";
}

/// Canonical AWS STS IAM action identifiers.
pub mod sts {
    pub const ALL: &str = "sts:*";
    pub const ASSUME_ROLE: &str = "sts:AssumeRole";
    pub const ASSUME_ROLE_WITH_WEB_IDENTITY: &str = "sts:AssumeRoleWithWebIdentity";
    pub const TAG_SESSION: &str = "sts:TagSession";
    pub const SET_SOURCE_IDENTITY: &str = "sts:SetSourceIdentity";
    pub const GET_CALLER_IDENTITY: &str = "sts:GetCallerIdentity";
}

/// Canonical DynamoDB / Table IAM action identifiers.
pub mod dynamodb {
    pub const ALL: &str = "dynamodb:*";
    pub const CREATE_TABLE: &str = "dynamodb:CreateTable";
    pub const DESCRIBE_TABLE: &str = "dynamodb:DescribeTable";
    pub const LIST_TABLES: &str = "dynamodb:ListTables";
    pub const UPDATE_TABLE: &str = "dynamodb:UpdateTable";
    pub const DELETE_TABLE: &str = "dynamodb:DeleteTable";
    pub const GET_ITEM: &str = "dynamodb:GetItem";
    pub const PUT_ITEM: &str = "dynamodb:PutItem";
    pub const UPDATE_ITEM: &str = "dynamodb:UpdateItem";
    pub const DELETE_ITEM: &str = "dynamodb:DeleteItem";
    pub const QUERY: &str = "dynamodb:Query";
    pub const SCAN: &str = "dynamodb:Scan";
    pub const BATCH_GET_ITEM: &str = "dynamodb:BatchGetItem";
    pub const BATCH_WRITE_ITEM: &str = "dynamodb:BatchWriteItem";
    pub const TRANSACT_GET_ITEMS: &str = "dynamodb:TransactGetItems";
    pub const TRANSACT_WRITE_ITEMS: &str = "dynamodb:TransactWriteItems";
    pub const LIST_STREAMS: &str = "dynamodb:ListStreams";
    pub const DESCRIBE_STREAM: &str = "dynamodb:DescribeStream";
    pub const GET_SHARD_ITERATOR: &str = "dynamodb:GetShardIterator";
    pub const GET_RECORDS: &str = "dynamodb:GetRecords";
}

/// Canonical internal SPIFFE mTLS peer-to-peer RPC actions.
pub mod peer {
    pub const RPC_INVOKE: &str = "peer:RpcInvoke";
    pub const AGENT_ADMIN: &str = "peer:AgentAdmin";
    pub const BLOCK_ADMIN: &str = "peer:BlockAdmin";
    pub const OBJECT_SCOPE: &str = "peer:ObjectScope";
    pub const CATALOG_CREATE: &str = "peer:CatalogCreate";
    pub const CATALOG_DELETE: &str = "peer:CatalogDelete";
    pub const COMPACT_VECTORS: &str = "peer:CompactVectors";
    pub const CONSENSUS: &str = "peer:Consensus";
    pub const PLATFORM_TABLE_READ: &str = "peer:PlatformTableRead";
    pub const PLATFORM_TABLE_WRITE: &str = "peer:PlatformTableWrite";
}

/// Canonical Gamja platform-level IAM actions.
pub mod gamja {
    pub const INSPECT_PLATFORM_TABLE: &str = "gamja:InspectPlatformTable";
}

/// Canonical GamjaVector IAM action identifiers.
pub mod gamjavector {
    pub const ALL: &str = "gamjavector:*";
    pub const QUERY: &str = "gamjavector:Query";
    pub const QUERY_VECTORS: &str = "gamjavector:QueryVectors";
    pub const HYBRID_SEARCH: &str = "gamjavector:HybridSearch";
    pub const MULTI_VECTOR_SEARCH: &str = "gamjavector:MultiVectorSearch";
    pub const SEARCH: &str = "gamjavector:Search";
    pub const GET_VECTORS: &str = "gamjavector:GetVectors";
    pub const DESCRIBE_INDEX: &str = "gamjavector:DescribeIndex";
    pub const LIST_INDEXES: &str = "gamjavector:ListIndexes";
    pub const COMPACT_VECTORS: &str = "gamjavector:CompactVectors";
    pub const UPSERT_VECTORS: &str = "gamjavector:UpsertVectors";
    pub const PUT_VECTORS: &str = "gamjavector:PutVectors";
    pub const UPDATE_VECTORS: &str = "gamjavector:UpdateVectors";
    pub const CREATE_INDEX: &str = "gamjavector:CreateIndex";
    pub const DELETE_VECTORS: &str = "gamjavector:DeleteVectors";
    pub const DELETE_INDEX: &str = "gamjavector:DeleteIndex";
}

/// Canonical `vector:*` IAM action identifiers (aliased alongside `gamjavector:*`).
pub mod vector {
    pub const ALL: &str = "vector:*";
    pub const QUERY: &str = "vector:Query";
    pub const QUERY_VECTORS: &str = "vector:QueryVectors";
    pub const HYBRID_SEARCH: &str = "vector:HybridSearch";
    pub const MULTI_VECTOR_SEARCH: &str = "vector:MultiVectorSearch";
    pub const SEARCH: &str = "vector:Search";
    pub const GET_VECTORS: &str = "vector:GetVectors";
    pub const DESCRIBE_INDEX: &str = "vector:DescribeIndex";
    pub const LIST_INDEXES: &str = "vector:ListIndexes";
    pub const COMPACT_VECTORS: &str = "vector:CompactVectors";
    pub const UPSERT_VECTORS: &str = "vector:UpsertVectors";
    pub const PUT_VECTORS: &str = "vector:PutVectors";
    pub const UPDATE_VECTORS: &str = "vector:UpdateVectors";
    pub const CREATE_INDEX: &str = "vector:CreateIndex";
    pub const DELETE_VECTORS: &str = "vector:DeleteVectors";
    pub const DELETE_INDEX: &str = "vector:DeleteIndex";
}

/// Canonical AWS Secrets Manager IAM action identifiers.
pub mod secretsmanager {
    pub const ALL: &str = "secretsmanager:*";
    pub const CREATE_SECRET: &str = "secretsmanager:CreateSecret";
    pub const PUT_SECRET_VALUE: &str = "secretsmanager:PutSecretValue";
    pub const GET_SECRET_VALUE: &str = "secretsmanager:GetSecretValue";
    pub const UPDATE_SECRET: &str = "secretsmanager:UpdateSecret";
    pub const DELETE_SECRET: &str = "secretsmanager:DeleteSecret";
    pub const RESTORE_SECRET: &str = "secretsmanager:RestoreSecret";
    pub const DESCRIBE_SECRET: &str = "secretsmanager:DescribeSecret";
    pub const LIST_SECRETS: &str = "secretsmanager:ListSecrets";
    pub const LIST_SECRET_VERSION_IDS: &str = "secretsmanager:ListSecretVersionIds";
    pub const UPDATE_SECRET_VERSION_STAGE: &str = "secretsmanager:UpdateSecretVersionStage";
    pub const TAG_RESOURCE: &str = "secretsmanager:TagResource";
    pub const UNTAG_RESOURCE: &str = "secretsmanager:UntagResource";
    pub const GET_RANDOM_PASSWORD: &str = "secretsmanager:GetRandomPassword";
}

/// Canonical AWS KMS IAM action identifiers.
pub mod kms {
    pub const ALL: &str = "kms:*";
    pub const CREATE_KEY: &str = "kms:CreateKey";
    pub const CREATE_ALIAS: &str = "kms:CreateAlias";
    pub const UPDATE_ALIAS: &str = "kms:UpdateAlias";
    pub const DELETE_ALIAS: &str = "kms:DeleteAlias";
    pub const LIST_ALIASES: &str = "kms:ListAliases";
    pub const DESCRIBE_KEY: &str = "kms:DescribeKey";
    pub const LIST_KEYS: &str = "kms:ListKeys";
    pub const ENCRYPT: &str = "kms:Encrypt";
    pub const DECRYPT: &str = "kms:Decrypt";
    pub const GENERATE_DATA_KEY: &str = "kms:GenerateDataKey";
    pub const GENERATE_DATA_KEY_WITHOUT_PLAINTEXT: &str = "kms:GenerateDataKeyWithoutPlaintext";
    pub const RE_ENCRYPT_FROM: &str = "kms:ReEncryptFrom";
    pub const RE_ENCRYPT_TO: &str = "kms:ReEncryptTo";
    pub const SIGN: &str = "kms:Sign";
    pub const VERIFY: &str = "kms:Verify";
    pub const GET_PUBLIC_KEY: &str = "kms:GetPublicKey";
    pub const ENABLE_KEY_ROTATION: &str = "kms:EnableKeyRotation";
    pub const GET_KEY_ROTATION_STATUS: &str = "kms:GetKeyRotationStatus";
    pub const TAG_RESOURCE: &str = "kms:TagResource";
    pub const UNTAG_RESOURCE: &str = "kms:UntagResource";
}

/// Canonical Gamja dynamic PKI & SSH CA IAM action identifiers.
pub mod pki {
    pub const ALL: &str = "pki:*";
    pub const ISSUE_CERTIFICATE: &str = "pki:IssueCertificate";
}

pub mod ssh {
    pub const ALL: &str = "ssh:*";
    pub const SIGN_KEY: &str = "ssh:SignKey";
}

/// Canonical AWS RDS IAM database authentication (`rds-db`) action identifiers.
pub mod rds_db {
    pub const ALL: &str = "rds-db:*";
    pub const CONNECT: &str = "rds-db:connect";
}

/// Canonical AWS RDS Data API (`rds-data`) action identifiers.
pub mod rds_data {
    pub const ALL: &str = "rds-data:*";
    pub const EXECUTE_STATEMENT: &str = "rds-data:ExecuteStatement";
    pub const BATCH_EXECUTE_STATEMENT: &str = "rds-data:BatchExecuteStatement";
    pub const BEGIN_TRANSACTION: &str = "rds-data:BeginTransaction";
    pub const COMMIT_TRANSACTION: &str = "rds-data:CommitTransaction";
    pub const ROLLBACK_TRANSACTION: &str = "rds-data:RollbackTransaction";
}

/// Canonical AWS Lambda IAM action identifiers.
pub mod lambda {
    pub const ALL: &str = "lambda:*";
    pub const CREATE_FUNCTION: &str = "lambda:CreateFunction";
    pub const GET_FUNCTION: &str = "lambda:GetFunction";
    pub const GET_FUNCTION_CONFIGURATION: &str = "lambda:GetFunctionConfiguration";
    pub const LIST_FUNCTIONS: &str = "lambda:ListFunctions";
    pub const UPDATE_FUNCTION_CODE: &str = "lambda:UpdateFunctionCode";
    pub const UPDATE_FUNCTION_CONFIGURATION: &str = "lambda:UpdateFunctionConfiguration";
    pub const DELETE_FUNCTION: &str = "lambda:DeleteFunction";
    pub const INVOKE_FUNCTION: &str = "lambda:InvokeFunction";
    pub const PUBLISH_VERSION: &str = "lambda:PublishVersion";
    pub const LIST_VERSIONS_BY_FUNCTION: &str = "lambda:ListVersionsByFunction";
    pub const CREATE_ALIAS: &str = "lambda:CreateAlias";
    pub const GET_ALIAS: &str = "lambda:GetAlias";
    pub const LIST_ALIASES: &str = "lambda:ListAliases";
    pub const UPDATE_ALIAS: &str = "lambda:UpdateAlias";
    pub const DELETE_ALIAS: &str = "lambda:DeleteAlias";
    pub const TAG_RESOURCE: &str = "lambda:TagResource";
    pub const UNTAG_RESOURCE: &str = "lambda:UntagResource";
    pub const LIST_TAGS: &str = "lambda:ListTags";
    pub const PUT_FUNCTION_EVENT_INVOKE_CONFIG: &str = "lambda:PutFunctionEventInvokeConfig";
    pub const GET_FUNCTION_EVENT_INVOKE_CONFIG: &str = "lambda:GetFunctionEventInvokeConfig";
    pub const UPDATE_FUNCTION_EVENT_INVOKE_CONFIG: &str = "lambda:UpdateFunctionEventInvokeConfig";
    pub const DELETE_FUNCTION_EVENT_INVOKE_CONFIG: &str = "lambda:DeleteFunctionEventInvokeConfig";
    pub const LIST_FUNCTION_EVENT_INVOKE_CONFIGS: &str = "lambda:ListFunctionEventInvokeConfigs";
    pub const CREATE_EVENT_SOURCE_MAPPING: &str = "lambda:CreateEventSourceMapping";
    pub const GET_EVENT_SOURCE_MAPPING: &str = "lambda:GetEventSourceMapping";
    pub const UPDATE_EVENT_SOURCE_MAPPING: &str = "lambda:UpdateEventSourceMapping";
    pub const DELETE_EVENT_SOURCE_MAPPING: &str = "lambda:DeleteEventSourceMapping";
    pub const LIST_EVENT_SOURCE_MAPPINGS: &str = "lambda:ListEventSourceMappings";
    pub const ADD_PERMISSION: &str = "lambda:AddPermission";
    pub const REMOVE_PERMISSION: &str = "lambda:RemovePermission";
    pub const GET_POLICY: &str = "lambda:GetPolicy";
    pub const LIST_INVOCATIONS: &str = "lambda:ListInvocations";
    pub const GET_INVOCATION: &str = "lambda:GetInvocation";
    pub const LIST_DEAD_LETTERS: &str = "lambda:ListDeadLetters";
    pub const REDRIVE_DEAD_LETTERS: &str = "lambda:RedriveDeadLetters";
}

/// Canonical Amazon ECR IAM action identifiers (evaluated against canonical
/// `arn:gamja:registry:<region>:<ns>:repository/<repo>` resources).
pub mod ecr {
    pub const ALL: &str = "ecr:*";
    pub const GET_AUTHORIZATION_TOKEN: &str = "ecr:GetAuthorizationToken";
    pub const CREATE_REPOSITORY: &str = "ecr:CreateRepository";
    pub const DESCRIBE_REPOSITORIES: &str = "ecr:DescribeRepositories";
    pub const DELETE_REPOSITORY: &str = "ecr:DeleteRepository";
    pub const LIST_IMAGES: &str = "ecr:ListImages";
    pub const DESCRIBE_IMAGES: &str = "ecr:DescribeImages";
    pub const BATCH_GET_IMAGE: &str = "ecr:BatchGetImage";
    pub const BATCH_DELETE_IMAGE: &str = "ecr:BatchDeleteImage";
    pub const BATCH_CHECK_LAYER_AVAILABILITY: &str = "ecr:BatchCheckLayerAvailability";
    pub const PUT_IMAGE: &str = "ecr:PutImage";
    pub const GET_DOWNLOAD_URL_FOR_LAYER: &str = "ecr:GetDownloadUrlForLayer";
    pub const INITIATE_LAYER_UPLOAD: &str = "ecr:InitiateLayerUpload";
    pub const UPLOAD_LAYER_PART: &str = "ecr:UploadLayerPart";
    pub const COMPLETE_LAYER_UPLOAD: &str = "ecr:CompleteLayerUpload";
}

/// Canonical IAM directory and identity management action identifiers.
pub mod iam {
    pub const ALL: &str = "iam:*";
    pub const GET_NAMESPACE: &str = "iam:GetNamespace";
    pub const GET_POLICY: &str = "iam:GetPolicy";
    pub const GET_ROLE_POLICY: &str = "iam:GetRolePolicy";
    pub const CREATE_USER: &str = "iam:CreateUser";
    pub const CREATE_GROUP: &str = "iam:CreateGroup";
    pub const ADD_USER_TO_GROUP: &str = "iam:AddUserToGroup";
    pub const CREATE_OAUTH_CLIENT: &str = "iam:CreateOAuthClient";
    pub const MANAGE_EMAIL_SETTINGS: &str = "iam:ManageEmailSettings";
    pub const SIMULATE_PRINCIPAL_POLICY: &str = "iam:SimulatePrincipalPolicy";
    pub const PASS_ROLE: &str = "iam:PassRole";
    pub const LIST_ACCESS_DENIALS: &str = "iam:ListAccessDenials";
    pub const GET_ACCESS_DENIAL: &str = "iam:GetAccessDenial";
}

/// Canonical Gamja KVStore (AWS ElastiCache alias) IAM action identifiers.
pub mod kvstore {
    pub const ALL: &str = "kvstore:*";
    pub const CONNECT: &str = "kvstore:Connect";
    pub const CREATE_CLUSTER: &str = "kvstore:CreateCluster";
    pub const DESCRIBE_CLUSTERS: &str = "kvstore:DescribeClusters";
    pub const DELETE_CLUSTER: &str = "kvstore:DeleteCluster";
    pub const MODIFY_CLUSTER: &str = "kvstore:ModifyCluster";
    pub const LIST_CLUSTERS: &str = "kvstore:ListClusters";
    pub const TAG_RESOURCE: &str = "kvstore:TagResource";
    pub const UNTAG_RESOURCE: &str = "kvstore:UntagResource";
    pub const LIST_TAGS: &str = "kvstore:ListTags";
}

/// Canonical Gamja stack branch IAM action identifiers (SSOT).
pub mod branch {
    pub const ALL: &str = "branch:*";
    pub const CREATE_BRANCH: &str = "branch:CreateBranch";
    pub const GET_BRANCH: &str = "branch:GetBranch";
    pub const LIST_RESTORE_POINTS: &str = "branch:ListRestorePoints";
    pub const DELETE_RESTORE_POINT: &str = "branch:DeleteRestorePoint";
    pub const LIST_BRANCHES: &str = "branch:ListBranches";
    pub const DELETE_BRANCH: &str = "branch:DeleteBranch";
    pub const DIFF_BRANCH: &str = "branch:DiffBranch";
    pub const MERGE_BRANCH: &str = "branch:MergeBranch";
    pub const ROLLBACK_BRANCH: &str = "branch:RollbackBranch";
}

pub mod stack {
    pub const ALL: &str = "stack:*";
    pub const GET_STACK: &str = "stack:GetStack";
    pub const LIST_STACKS: &str = "stack:ListStacks";
    pub const PLAN_STACK: &str = "stack:PlanStack";
    pub const APPLY_STACK: &str = "stack:ApplyStack";
    pub const DESTROY_STACK: &str = "stack:DestroyStack";
}

pub mod rag {
    pub const INVOKE: &str = "rag:InvokeEmbeddingProvider";
    pub const CREATE: &str = "rag:CreateEmbeddingProvider";
    pub const GET: &str = "rag:GetEmbeddingProvider";
    pub const LIST: &str = "rag:ListEmbeddingProviders";
    pub const DELETE: &str = "rag:DeleteEmbeddingProvider";
}
