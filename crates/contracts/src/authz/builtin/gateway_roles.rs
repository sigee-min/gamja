pub(super) const GATEWAY_S3_POLICY_JSON: &str = r#"{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "GatewayS3RpcRoutes",
      "Effect": "Allow",
      "Action": "peer:RpcInvoke",
      "Resource": [
        "arn:gamja:rpc:::/v1/catalog",
        "arn:gamja:rpc:::/v1/platform-table/rpc",
        "arn:gamja:rpc:::/v1/platform-table/ensure",
        "arn:gamja:rpc:::/v1/objects",
        "arn:gamja:rpc:::/v1/objects/read",
        "arn:gamja:rpc:::/v1/objects/write",
        "arn:gamja:rpc:::/v1/objects/activation",
        "arn:gamja:rpc:::/v1/objects/clone",
        "arn:gamja:rpc:::/v1/branch/call",
        "arn:gamja:rpc:::/v1/branch/stack",
        "arn:gamja:rpc:::/v1/autorag/read",
        "arn:gamja:rpc:::/v1/autorag/event",
        "arn:gamja:rpc:::/v1/shield/read",
        "arn:gamja:rpc:::/v1/shield/event"
      ]
    },
    {
      "Sid": "GatewayS3ObjectScopes",
      "Effect": "Allow",
      "Action": "peer:ObjectScope",
      "Resource": [
        "arn:gamja:object-scope:::user",
        "arn:gamja:object-scope:::tenant:s3-parts"
      ]
    },
    {
      "Sid": "GatewayS3BucketCatalog",
      "Effect": "Allow",
      "Action": ["peer:CatalogCreate", "peer:CatalogDelete"],
      "Resource": "arn:gamja:catalog:::bucket"
    },
    {
      "Sid": "GatewayS3PlatformTableReadWrite",
      "Effect": "Allow",
      "Action": ["peer:PlatformTableRead", "peer:PlatformTableWrite"],
      "Resource": [
        "arn:gamja:platform-table:::service/s3/*",
        "arn:gamja:platform-table:::service/auth/_gamja.auth.resource_policies",
        "arn:gamja:platform-table:::service/autorag/_gamja.autorag.outbox"
      ]
    },
    {
      "Sid": "GatewayS3PlatformTableReadOnly",
      "Effect": "Allow",
      "Action": "peer:PlatformTableRead",
      "Resource": [
        "arn:gamja:platform-table:::service/auth/*",
        "arn:gamja:platform-table:::service/idp/_gamja.idp.directory",
        "arn:gamja:platform-table:::service/idp/_gamja.idp.oidc",
        "arn:gamja:platform-table:::service/shield/*"
      ]
    }
  ]
}"#;

pub(super) const GATEWAY_NFS_POLICY_JSON: &str = r#"{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "GatewayNfsRpcRoutes",
      "Effect": "Allow",
      "Action": "peer:RpcInvoke",
      "Resource": [
        "arn:gamja:rpc:::/v1/files",
        "arn:gamja:rpc:::/v1/files/read",
        "arn:gamja:rpc:::/v1/files/write",
        "arn:gamja:rpc:::/v1/catalog",
        "arn:gamja:rpc:::/v1/platform-table/rpc",
        "arn:gamja:rpc:::/v1/platform-table/ensure",
        "arn:gamja:rpc:::/v1/projection/read",
        "arn:gamja:rpc:::/v1/shield/read",
        "arn:gamja:rpc:::/v1/shield/event"
      ]
    },
    {
      "Sid": "GatewayNfsPlatformTableReadWrite",
      "Effect": "Allow",
      "Action": ["peer:PlatformTableRead", "peer:PlatformTableWrite"],
      "Resource": "arn:gamja:platform-table:::service/nfs/*"
    },
    {
      "Sid": "GatewayNfsPlatformTableReadOnly",
      "Effect": "Allow",
      "Action": "peer:PlatformTableRead",
      "Resource": [
        "arn:gamja:platform-table:::service/auth/*",
        "arn:gamja:platform-table:::service/idp/_gamja.idp.directory",
        "arn:gamja:platform-table:::service/idp/_gamja.idp.oidc",
        "arn:gamja:platform-table:::service/shield/*"
      ]
    }
  ]
}"#;

pub(super) const GATEWAY_TABLE_POLICY_JSON: &str = r#"{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "GatewayTableRpcRoutes",
      "Effect": "Allow",
      "Action": "peer:RpcInvoke",
      "Resource": [
        "arn:gamja:rpc:::/v1/table/op",
        "arn:gamja:rpc:::/v1/platform-table/rpc",
        "arn:gamja:rpc:::/v1/platform-table/ensure",
        "arn:gamja:rpc:::/v1/branch/call",
        "arn:gamja:rpc:::/v1/branch/stack",
        "arn:gamja:rpc:::/v1/branch/table",
        "arn:gamja:rpc:::/v1/shield/read",
        "arn:gamja:rpc:::/v1/shield/event"
      ]
    },
    {
      "Sid": "GatewayTablePlatformTableReadOnly",
      "Effect": "Allow",
      "Action": "peer:PlatformTableRead",
      "Resource": [
        "arn:gamja:platform-table:::service/auth/*",
        "arn:gamja:platform-table:::service/idp/_gamja.idp.directory",
        "arn:gamja:platform-table:::service/idp/_gamja.idp.oidc",
        "arn:gamja:platform-table:::service/shield/*"
      ]
    }
  ]
}"#;

pub(super) const GATEWAY_REGISTRY_POLICY_JSON: &str = r#"{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "GatewayRegistryRpcRoutes",
      "Effect": "Allow",
      "Action": "peer:RpcInvoke",
      "Resource": [
        "arn:gamja:rpc:::/v1/platform-table/rpc",
        "arn:gamja:rpc:::/v1/platform-table/ensure",
        "arn:gamja:rpc:::/v1/objects",
        "arn:gamja:rpc:::/v1/objects/read",
        "arn:gamja:rpc:::/v1/objects/write",
        "arn:gamja:rpc:::/v1/objects/activation",
        "arn:gamja:rpc:::/v1/objects/clone",
        "arn:gamja:rpc:::/v1/shield/read",
        "arn:gamja:rpc:::/v1/shield/event"
      ]
    },
    {
      "Sid": "GatewayRegistryObjectScope",
      "Effect": "Allow",
      "Action": "peer:ObjectScope",
      "Resource": "arn:gamja:object-scope:::protocol:registry"
    },
    {
      "Sid": "GatewayRegistryPlatformTableReadWrite",
      "Effect": "Allow",
      "Action": ["peer:PlatformTableRead", "peer:PlatformTableWrite"],
      "Resource": [
        "arn:gamja:platform-table:::service/registry/*",
        "arn:gamja:platform-table:::service/auth/_gamja.auth.sessions"
      ]
    },
    {
      "Sid": "GatewayRegistryPlatformTableReadOnly",
      "Effect": "Allow",
      "Action": "peer:PlatformTableRead",
      "Resource": [
        "arn:gamja:platform-table:::service/auth/*",
        "arn:gamja:platform-table:::service/idp/_gamja.idp.directory",
        "arn:gamja:platform-table:::service/idp/_gamja.idp.oidc",
        "arn:gamja:platform-table:::service/shield/*"
      ]
    }
  ]
}"#;

pub(super) const GATEWAY_WEBDAV_POLICY_JSON: &str = r#"{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "GatewayWebdavRpcRoutes",
      "Effect": "Allow",
      "Action": "peer:RpcInvoke",
      "Resource": [
        "arn:gamja:rpc:::/v1/files",
        "arn:gamja:rpc:::/v1/files/read",
        "arn:gamja:rpc:::/v1/files/write",
        "arn:gamja:rpc:::/v1/catalog",
        "arn:gamja:rpc:::/v1/platform-table/rpc",
        "arn:gamja:rpc:::/v1/platform-table/ensure",
        "arn:gamja:rpc:::/v1/shield/read",
        "arn:gamja:rpc:::/v1/shield/event"
      ]
    },
    {
      "Sid": "GatewayWebdavPlatformTableReadWrite",
      "Effect": "Allow",
      "Action": ["peer:PlatformTableRead", "peer:PlatformTableWrite"],
      "Resource": [
        "arn:gamja:platform-table:::service/webdav/*",
        "arn:gamja:platform-table:::service/auth/_gamja.auth.sessions"
      ]
    },
    {
      "Sid": "GatewayWebdavPlatformTableReadOnly",
      "Effect": "Allow",
      "Action": "peer:PlatformTableRead",
      "Resource": [
        "arn:gamja:platform-table:::service/auth/*",
        "arn:gamja:platform-table:::service/idp/_gamja.idp.directory",
        "arn:gamja:platform-table:::service/idp/_gamja.idp.oidc",
        "arn:gamja:platform-table:::service/shield/*"
      ]
    }
  ]
}"#;

pub(super) const GATEWAY_SQS_POLICY_JSON: &str = r#"{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "GatewaySqsRpcRoutes",
      "Effect": "Allow",
      "Action": "peer:RpcInvoke",
      "Resource": [
        "arn:gamja:rpc:::/v1/platform-table/rpc",
        "arn:gamja:rpc:::/v1/platform-table/ensure",
        "arn:gamja:rpc:::/v1/shield/read",
        "arn:gamja:rpc:::/v1/shield/event"
      ]
    },
    {
      "Sid": "GatewaySqsPlatformTableReadWrite",
      "Effect": "Allow",
      "Action": ["peer:PlatformTableRead", "peer:PlatformTableWrite"],
      "Resource": "arn:gamja:platform-table:::service/sqs/*"
    },
    {
      "Sid": "GatewaySqsPlatformTableReadOnly",
      "Effect": "Allow",
      "Action": "peer:PlatformTableRead",
      "Resource": [
        "arn:gamja:platform-table:::service/auth/*",
        "arn:gamja:platform-table:::service/idp/_gamja.idp.directory",
        "arn:gamja:platform-table:::service/idp/_gamja.idp.oidc",
        "arn:gamja:platform-table:::service/shield/*"
      ]
    }
  ]
}"#;

pub(super) const GATEWAY_RDB_POLICY_JSON: &str = r#"{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "GatewayRdbRpcRoutes",
      "Effect": "Allow",
      "Action": "peer:RpcInvoke",
      "Resource": [
        "arn:gamja:rpc:::/v1/rdb/*",
        "arn:gamja:rpc:::/v1/platform-table/rpc",
        "arn:gamja:rpc:::/v1/platform-table/ensure",
        "arn:gamja:rpc:::/v1/shield/read",
        "arn:gamja:rpc:::/v1/shield/event"
      ]
    },
    {
      "Sid": "GatewayRdbPlatformTableReadWrite",
      "Effect": "Allow",
      "Action": ["peer:PlatformTableRead", "peer:PlatformTableWrite"],
      "Resource": "arn:gamja:platform-table:::service/rdb/*"
    },
    {
      "Sid": "GatewayRdbPlatformTableReadOnly",
      "Effect": "Allow",
      "Action": "peer:PlatformTableRead",
      "Resource": [
        "arn:gamja:platform-table:::service/auth/*",
        "arn:gamja:platform-table:::service/idp/_gamja.idp.directory",
        "arn:gamja:platform-table:::service/idp/_gamja.idp.oidc",
        "arn:gamja:platform-table:::service/shield/*"
      ]
    }
  ]
}"#;

pub(super) const GATEWAY_FUNCTION_POLICY_JSON: &str = r#"{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "GatewayFunctionRpcRoutes",
      "Effect": "Allow",
      "Action": "peer:RpcInvoke",
      "Resource": [
        "arn:gamja:rpc:::/v1/platform-table/rpc",
        "arn:gamja:rpc:::/v1/platform-table/ensure",
        "arn:gamja:rpc:::/v1/objects",
        "arn:gamja:rpc:::/v1/objects/read",
        "arn:gamja:rpc:::/v1/objects/write",
        "arn:gamja:rpc:::/v1/objects/activation",
        "arn:gamja:rpc:::/v1/objects/clone",
        "arn:gamja:rpc:::/v1/shield/read",
        "arn:gamja:rpc:::/v1/shield/event",
        "arn:gamja:rpc:::/v1/internal/id-vault/sts/assume-role-as-service",
        "arn:gamja:rpc:::/v1/internal/id-vault/sts/revoke-credential"
      ]
    },
    {
      "Sid": "GatewayFunctionObjectScope",
      "Effect": "Allow",
      "Action": "peer:ObjectScope",
      "Resource": "arn:gamja:object-scope:::protocol:function"
    },
    {
      "Sid": "GatewayFunctionPlatformTableReadWrite",
      "Effect": "Allow",
      "Action": ["peer:PlatformTableRead", "peer:PlatformTableWrite"],
      "Resource": "arn:gamja:platform-table:::service/function/*"
    },
    {
      "Sid": "GatewayFunctionPlatformTableReadOnly",
      "Effect": "Allow",
      "Action": "peer:PlatformTableRead",
      "Resource": [
        "arn:gamja:platform-table:::service/auth/*",
        "arn:gamja:platform-table:::service/idp/_gamja.idp.directory",
        "arn:gamja:platform-table:::service/idp/_gamja.idp.oidc",
        "arn:gamja:platform-table:::service/shield/*"
      ]
    }
  ]
}"#;

pub(super) const GATEWAY_KVSTORE_POLICY_JSON: &str = r#"{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "GatewayKvstoreRpcRoutes",
      "Effect": "Allow",
      "Action": "peer:RpcInvoke",
      "Resource": [
        "arn:gamja:rpc:::/v1/platform-table/rpc",
        "arn:gamja:rpc:::/v1/platform-table/ensure",
        "arn:gamja:rpc:::/v1/shield/read",
        "arn:gamja:rpc:::/v1/shield/event"
      ]
    },
    {
      "Sid": "GatewayKvstorePlatformTableReadWrite",
      "Effect": "Allow",
      "Action": ["peer:PlatformTableRead", "peer:PlatformTableWrite"],
      "Resource": "arn:gamja:platform-table:::service/kvstore/*"
    },
    {
      "Sid": "GatewayKvstorePlatformTableReadOnly",
      "Effect": "Allow",
      "Action": "peer:PlatformTableRead",
      "Resource": [
        "arn:gamja:platform-table:::service/auth/*",
        "arn:gamja:platform-table:::service/idp/_gamja.idp.directory",
        "arn:gamja:platform-table:::service/idp/_gamja.idp.oidc",
        "arn:gamja:platform-table:::service/shield/*"
      ]
    }
  ]
}"#;
