mod pods;

use super::{OUT_OF_SERVICE, https};
use crate::DRIVER;
use http::{Method, Uri};
use model::{Error, Result};
pub(super) use pods::PodIdentity;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

const MAX_ATTACHMENTS: usize = 8192;

pub(super) struct Kubernetes {
    origin: String,
    agent: https::Agent,
    token: PathBuf,
}

#[derive(Deserialize)]
pub(super) struct Node {
    metadata: Metadata,
    spec: Spec,
    #[serde(default)]
    status: NodeStatus,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Metadata {
    uid: String,
    resource_version: String,
    deletion_timestamp: Option<String>,
}

#[derive(Deserialize)]
struct Spec {
    #[serde(default)]
    taints: Vec<Value>,
}

#[derive(Default, Deserialize)]
struct NodeStatus {
    #[serde(default)]
    conditions: Vec<Condition>,
}

#[derive(Deserialize)]
struct Condition {
    #[serde(rename = "type")]
    kind: String,
    status: String,
}

impl Node {
    pub fn matches(&self, uid: &str) -> bool {
        self.metadata.uid == uid && self.metadata.deletion_timestamp.is_none()
    }

    pub fn ready(&self) -> bool {
        self.metadata.deletion_timestamp.is_none()
            && self
                .status
                .conditions
                .iter()
                .any(|condition| condition.kind == "Ready" && condition.status == "True")
    }

    pub fn out_of_service(&self) -> bool {
        self.spec
            .taints
            .iter()
            .any(|taint| taint["key"] == OUT_OF_SERVICE)
    }

    pub fn evicting(&self) -> bool {
        self.spec
            .taints
            .iter()
            .any(|taint| taint["key"] == OUT_OF_SERVICE && taint["effect"] == "NoExecute")
    }
}

#[derive(Deserialize)]
pub(super) struct Page<T> {
    pub(super) metadata: PageMetadata,
    pub(super) items: Vec<T>,
}

#[derive(Deserialize)]
pub(super) struct PageMetadata {
    #[serde(default)]
    pub(super) r#continue: String,
}

pub(super) struct Session<'a> {
    api: &'a Kubernetes,
    auth: zeroize::Zeroizing<String>,
}

#[derive(Deserialize)]
struct Attachment {
    spec: AttachmentSpec,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AttachmentSpec {
    attacher: String,
    node_name: String,
}

impl Kubernetes {
    pub fn new(origin: &str, ca: &Path, token: PathBuf) -> Result<Self> {
        let api: Uri = origin
            .parse()
            .map_err(|_| Error::InvalidArgument("invalid Kubernetes API origin".into()))?;
        if api.scheme_str() != Some("https")
            || api.path() != "/"
            || api.query().is_some()
            || !api
                .authority()
                .is_some_and(|authority| !authority.as_str().contains('@'))
            || !token.is_absolute()
        {
            return Err(Error::InvalidArgument(
                "Kubernetes API must have an HTTPS origin and absolute token path".into(),
            ));
        }
        Ok(Self {
            origin: origin.trim_end_matches('/').to_owned(),
            agent: https::agent(ca)?,
            token,
        })
    }

    pub(super) fn session(&self) -> Result<Session<'_>> {
        let token = https::secret(&self.token)?;
        Ok(Session {
            api: self,
            auth: zeroize::Zeroizing::new(format!("Bearer {}", token.as_str())),
        })
    }

    pub fn node(&self, name: &str) -> Result<Node> {
        if !super::worker_name(name) {
            return Err(Error::InvalidArgument(
                "invalid Kubernetes worker name".into(),
            ));
        }
        self.session()?.get(
            &format!("/api/v1/nodes/{name}"),
            128 * 1024,
            "Kubernetes node read failed",
        )
    }

    pub fn attached_nodes(&self) -> Result<BTreeSet<String>> {
        let session = self.session()?;
        let mut nodes = BTreeSet::new();
        let mut cursor = String::new();
        let mut count = 0;
        // Bound a malformed or cycling continuation as well as the item count.
        for _ in 0..=MAX_ATTACHMENTS / 128 {
            let page: Page<Attachment> = session.list(
                "/apis/storage.k8s.io/v1/volumeattachments",
                "128",
                &cursor,
                &[],
                512 * 1024,
                "Kubernetes attachments read failed",
            )?;
            count += page.items.len();
            if count > MAX_ATTACHMENTS {
                return Err(https::unavailable(
                    "Kubernetes attachment list exceeds failover bound",
                ));
            }
            cursor = page.metadata.r#continue;
            for entry in page.items {
                if entry.spec.attacher == DRIVER {
                    nodes.insert(entry.spec.node_name);
                }
            }
            if cursor.is_empty() {
                return Ok(nodes);
            }
        }
        Err(https::unavailable(
            "Kubernetes attachment pagination exceeds failover bound",
        ))
    }

    pub fn mark_out_of_service(&self, name: &str, mut node: Node) -> Result<()> {
        node.spec.taints.push(json!({
            "key": OUT_OF_SERVICE, "value": "nodeshutdown", "effect": "NoExecute"
        }));
        let patch = serde_json::to_vec(&json!([
            {"op":"test", "path":"/metadata/uid", "value": node.metadata.uid},
            {"op":"test", "path":"/metadata/resourceVersion", "value": node.metadata.resource_version},
            {"op":"add", "path":"/spec/taints", "value":node.spec.taints}
        ])).map_err(|_| Error::InvalidArgument("invalid out-of-service patch".into()))?;
        let response = self.session()?.send(
            Method::PATCH,
            &format!("/api/v1/nodes/{name}"),
            "application/json-patch+json",
            &patch,
            "invalid Kubernetes worker URI",
            "Kubernetes out-of-service patch failed",
        )?;
        if !response.status.is_success() {
            return Err(Error::Conflict(
                "Kubernetes did not accept the exact worker snapshot".into(),
            ));
        }
        Ok(())
    }
}

impl Session<'_> {
    pub(super) fn send(
        &self,
        method: Method,
        path: &str,
        content_type: &str,
        body: &[u8],
        uri_error: &'static str,
        failure: &'static str,
    ) -> Result<https::Response> {
        let uri: Uri = format!("{}{path}", self.api.origin)
            .parse()
            .map_err(|_| Error::InvalidArgument(uri_error.into()))?;
        self.api.agent.send(
            method,
            &uri,
            &[
                ("authorization", self.auth.as_str()),
                ("content-type", content_type),
            ],
            body,
            failure,
        )
    }

    fn get<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        max: usize,
        failure: &'static str,
    ) -> Result<T> {
        let uri: Uri = format!("{}{path}", self.api.origin)
            .parse()
            .map_err(|_| Error::InvalidArgument("invalid Kubernetes request URI".into()))?;
        let response =
            self.api
                .agent
                .get(&uri, &[("authorization", self.auth.as_str())], max, failure)?;
        https::decode(&response)
    }

    fn list<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        limit: &str,
        cursor: &str,
        selectors: &[(&str, &str)],
        max: usize,
        failure: &'static str,
    ) -> Result<Page<T>> {
        let mut url = format!("{}{path}?", self.api.origin);
        https::push_query(&mut url, "limit", limit);
        if !cursor.is_empty() {
            https::push_query(&mut url, "continue", cursor);
        }
        for &(key, value) in selectors {
            https::push_query(&mut url, key, value);
        }
        let uri: Uri = url
            .parse()
            .map_err(|_| Error::InvalidArgument("invalid Kubernetes list URI".into()))?;
        let response =
            self.api
                .agent
                .get(&uri, &[("authorization", self.auth.as_str())], max, failure)?;
        https::decode(&response)
    }
}
