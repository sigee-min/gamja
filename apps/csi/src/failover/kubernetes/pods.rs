//! The Kubernetes resources involved in completing an eviction.
use super::{Page, Session};
use crate::{
    DRIVER,
    failover::{POD_RECOVERY_LABEL, https, worker_name},
};
use model::{Error, Result};
use serde_json::{Value, json};

#[derive(Debug, PartialEq, Eq)]
pub(in crate::failover) struct PodIdentity<'a> {
    pub namespace: &'a str,
    pub name: &'a str,
    pub uid: &'a str,
    pub resource_version: &'a str,
}

impl Session<'_> {
    pub(in crate::failover) fn recovery_pods(
        &self,
        namespace: &str,
        node: &str,
        cursor: &str,
    ) -> Result<Page<Value>> {
        let field = format!("spec.nodeName={node}");
        let label = format!("{POD_RECOVERY_LABEL}=true");
        self.list(
            &format!("/api/v1/namespaces/{namespace}/pods"),
            "32",
            cursor,
            &[("fieldSelector", &field), ("labelSelector", &label)],
            1024 * 1024,
            "Pod listing failed",
        )
    }

    pub(in crate::failover) fn gamja_claim(&self, namespace: &str, claim: &str) -> Result<bool> {
        let pvc: Value = self.get(
            &format!("/api/v1/namespaces/{namespace}/persistentvolumeclaims/{claim}"),
            128 * 1024,
            "PVC binding lookup failed",
        )?;
        let Some(pv_name) = pvc["spec"]["volumeName"]
            .as_str()
            .filter(|name| worker_name(name))
        else {
            return Ok(false);
        };
        let pv: Value = self.get(
            &format!("/api/v1/persistentvolumes/{pv_name}"),
            128 * 1024,
            "PVC binding lookup failed",
        )?;
        let binding = &pv["spec"]["claimRef"];
        Ok(pvc["status"]["phase"] == "Bound"
            && pvc["spec"]["volumeMode"] == "Block"
            && pv["spec"]["volumeMode"] == "Block"
            && pv["spec"]["csi"]["driver"] == DRIVER
            && binding["namespace"] == namespace
            && binding["name"] == claim
            && binding["uid"]
                .as_str()
                .is_some_and(|uid| pvc["metadata"]["uid"] == uid))
    }

    pub(in crate::failover) fn finish_eviction(&self, pod: &PodIdentity<'_>) -> Result<bool> {
        let delete_options = serde_json::to_vec(&json!({
            "gracePeriodSeconds": 0,
            "preconditions": {"uid": pod.uid, "resourceVersion": pod.resource_version}
        }))
        .map_err(|_| Error::InvalidArgument("invalid Pod delete options".into()))?;
        let response = self.send(
            http::Method::DELETE,
            &format!("/api/v1/namespaces/{}/pods/{}", pod.namespace, pod.name),
            "application/json",
            &delete_options,
            "invalid Pod eviction URI",
            "Pod eviction completion failed",
        )?;
        match response.status.as_u16() {
            200 | 202 => {
                model::log::info(
                    "csi_failover",
                    "pod_eviction_completed",
                    &[
                        model::log::Field::str("namespace", pod.namespace),
                        model::log::Field::str("pod", pod.name),
                    ],
                );
                Ok(false)
            }
            404 => Ok(false),
            409 => Ok(true), // Retry the current resource version after verifying power.
            _ => Err(https::unavailable(
                "Kubernetes denied Pod eviction completion",
            )),
        }
    }
}
