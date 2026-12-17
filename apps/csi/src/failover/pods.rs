//! Finish Kubernetes eviction promptly for workloads that opt in to power-fenced recovery.
use super::{Failover, POD_RECOVERY_LABEL, Worker, https, kubernetes::PodIdentity, worker_name};
use model::Result;
use serde_json::Value;

#[derive(Debug, PartialEq, Eq)]
enum RecoveryPod<'a> {
    AwaitingEviction,
    Terminating {
        pod: PodIdentity<'a>,
        claims: Vec<&'a str>,
    },
}

impl Failover {
    pub(super) fn recover_pods(&self, worker: &Worker, namespace: &str) -> Result<bool> {
        let session = self.api.session()?;
        let mut cursor = String::new();
        let mut pending = false;
        for _ in 0..64 {
            let page = session.recovery_pods(namespace, &worker.name, &cursor)?;
            for pod in &page.items {
                let (pod, claims) = match recovery_pod(pod, namespace, &worker.name) {
                    Some(RecoveryPod::Terminating { pod, claims }) => (pod, claims),
                    Some(RecoveryPod::AwaitingEviction) => {
                        pending = true;
                        continue;
                    }
                    None => continue,
                };
                if !claims
                    .iter()
                    .all(|claim| session.gamja_claim(namespace, claim).unwrap_or(false))
                {
                    continue;
                }
                // Repeat both identity and power checks immediately before deleting this Pod.
                let node = self.api.node(&worker.name)?;
                if !node.matches(&worker.node_uid)
                    || !node.evicting()
                    || !self.power.is_off(worker)?
                {
                    return Ok(false);
                }
                pending |= session.finish_eviction(&pod)?;
            }
            cursor = page.metadata.r#continue;
            if cursor.is_empty() {
                return Ok(pending);
            }
        }
        Err(https::unavailable("Pod listing exceeds failover bound"))
    }
}

pub(super) fn valid_namespace(namespace: &str) -> bool {
    namespace.len() <= 63
        && worker_name(namespace)
        && !namespace.contains('.')
        && namespace
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && namespace
            .as_bytes()
            .last()
            .is_some_and(u8::is_ascii_alphanumeric)
}

fn recovery_pod<'a>(pod: &'a Value, namespace: &str, worker: &str) -> Option<RecoveryPod<'a>> {
    let metadata = &pod["metadata"];
    if metadata["namespace"] != namespace
        || metadata["labels"][POD_RECOVERY_LABEL] != "true"
        || pod["spec"]["nodeName"] != worker
    {
        return None;
    }

    let identity = PodIdentity {
        namespace: metadata["namespace"].as_str()?,
        name: metadata["name"].as_str().filter(|name| worker_name(name))?,
        uid: metadata["uid"].as_str().filter(|uid| !uid.is_empty())?,
        resource_version: metadata["resourceVersion"]
            .as_str()
            .filter(|version| !version.is_empty())?,
    };
    let mut claims = Vec::new();
    for volume in pod["spec"]["volumes"].as_array()? {
        let volume = volume.as_object()?;
        if volume.len() != 2 || !volume.contains_key("name") {
            return None;
        }
        if let Some(pvc) = volume.get("persistentVolumeClaim") {
            claims.push(pvc["claimName"].as_str().filter(|name| worker_name(name))?);
        } else if ![
            "emptyDir",
            "configMap",
            "secret",
            "projected",
            "downwardAPI",
        ]
        .iter()
        .any(|source| volume.contains_key(*source))
        {
            return None;
        }
    }
    if claims.is_empty() {
        None
    } else if metadata["deletionTimestamp"].as_str().is_some() {
        Some(RecoveryPod::Terminating {
            pod: identity,
            claims,
        })
    } else {
        Some(RecoveryPod::AwaitingEviction)
    }
}
