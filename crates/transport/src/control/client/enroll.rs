//! Enrollment, mTLS connection lifecycle, timeout configuration, and certificate renewal.

use super::{
    ControllerClient, ControllerClientInner, DEFAULT_CTRL_TIMEOUT,
    delivery::deliver,
    rpc::{build_mtls_http_client, normalize_seeds},
};
use crate::bootstrap::pinned_https_post_json;
use contracts::controller::{
    ControllerRoute, EnrollK8sRequest, EnrollReply, EnrollRequest, RenewReply, RenewRequest,
};
use model::{Error, Result, crypto::ct_eq_32};
use parking_lot::RwLock;
use pki::{
    GeneratedKeypair, JoinToken, cert_pem_sha256_pin, enroll_k8s_pop_message, enroll_pop_message,
    generate_keypair_and_pop, peer_principal, renew_pop_message,
};
use std::{path::Path, sync::Arc, time::Duration};

impl ControllerClient {
    /// First-boot enrollment over pinned-CA TLS (`POST /v1/ctrl/enroll`).
    ///
    /// Generates an ECDSA P-256 keypair locally (private key never leaves this node), signs
    /// the enrollment Proof-of-Possession, and validates the controller certificate chain strictly
    /// against `token.ca_sha256_pin` using [`crate::bootstrap::PinnedCaVerifier`].
    pub fn enroll_with_token(
        seeds: &[String],
        token: &JoinToken,
        node_id: &str,
        dns_names: Vec<String>,
        ip_addrs: Vec<String>,
    ) -> Result<(EnrollReply, GeneratedKeypair)> {
        let seeds = normalize_seeds(seeds)?;
        let secret_hash = token.secret_hash();
        let keypair =
            generate_keypair_and_pop(|pk| enroll_pop_message(&token.token_id, &secret_hash, pk))?;
        let req = EnrollRequest {
            token_id: token.token_id,
            secret: token.secret,
            node_id: node_id.to_owned(),
            dns_names,
            ip_addrs,
            pubkey_sec1: keypair.pubkey_sec1.clone(),
            pop_signature: keypair.pop_signature.clone(),
        };
        req.validate()?;
        let body = serde_json::to_vec(&req).map_err(Error::backend)?;

        // Enrollment consumes a join-token use, so it is never replayed after
        // an attempt that may have reached the controller.
        let route = ControllerRoute::Enroll;
        let reply = deliver(
            seeds,
            route.replay(),
            |origin| {
                pinned_https_post_json(
                    origin,
                    route.path(),
                    token.ca_sha256_pin,
                    &body,
                    DEFAULT_CTRL_TIMEOUT,
                )
            },
            |_| {},
        )?;
        let reply: EnrollReply = serde_json::from_slice(&reply)
            .map_err(|_| Error::Corruption("invalid EnrollReply JSON".into()))?;
        Ok((reply, keypair))
    }

    /// Zero-touch Kubernetes first-boot enrollment over pinned-CA TLS (`POST /v1/ctrl/enroll-k8s`).
    ///
    /// Generates an ECDSA P-256 keypair locally (private key never leaves this node), signs the
    /// enrollment Proof-of-Possession over the projected ServiceAccount JWT via
    /// [`pki::enroll_k8s_pop_message`], and validates the controller certificate chain strictly
    /// against `ca_sha256_pin` using [`crate::bootstrap::PinnedCaVerifier`].
    pub fn enroll_with_k8s_sa(
        seeds: &[String],
        ca_sha256_pin: [u8; 32],
        jwt: &str,
        node_id: &str,
        dns_names: Vec<String>,
        ip_addrs: Vec<String>,
    ) -> Result<(EnrollReply, GeneratedKeypair)> {
        if ca_sha256_pin == [0; 32] {
            return Err(Error::InvalidArgument(
                "controller CA SHA-256 pin must be nonzero".into(),
            ));
        }
        let jwt = jwt.trim();
        if jwt.is_empty() {
            return Err(Error::InvalidArgument(
                "Kubernetes ServiceAccount JWT must be non-empty".into(),
            ));
        }
        let seeds = normalize_seeds(seeds)?;
        let keypair = generate_keypair_and_pop(|pk| enroll_k8s_pop_message(jwt, pk))?;
        let req = EnrollK8sRequest {
            jwt: jwt.to_owned(),
            node_id: node_id.to_owned(),
            dns_names,
            ip_addrs,
            pubkey_sec1: keypair.pubkey_sec1.clone(),
            pop_signature: keypair.pop_signature.clone(),
        };
        req.validate()?;
        let body = serde_json::to_vec(&req).map_err(Error::backend)?;

        let route = ControllerRoute::EnrollK8s;
        let reply = deliver(
            seeds,
            route.replay(),
            |origin| {
                pinned_https_post_json(
                    origin,
                    route.path(),
                    ca_sha256_pin,
                    &body,
                    DEFAULT_CTRL_TIMEOUT,
                )
            },
            |_| {},
        )?;
        let reply: EnrollReply = serde_json::from_slice(&reply)
            .map_err(|_| Error::Corruption("invalid EnrollReply JSON".into()))?;
        let returned_pin = cert_pem_sha256_pin(reply.ca_cert_pem.as_bytes())?;
        if !ct_eq_32(&returned_pin, &ca_sha256_pin) {
            return Err(Error::Unauthorized);
        }
        Ok((reply, keypair))
    }

    /// Connect to one or more `gamja-controller:7443` seeds using mTLS credentials.
    pub fn connect_mtls(
        seeds: Vec<String>,
        ca_pem: &[u8],
        cert_pem: &[u8],
        key_pem: &[u8],
    ) -> Result<Self> {
        let seeds = normalize_seeds(&seeds)?;
        let timeout = DEFAULT_CTRL_TIMEOUT;
        let http = build_mtls_http_client(ca_pem, cert_pem, key_pem)?;
        let spiffe_uri = peer_principal(cert_pem)
            .ok()
            .and_then(|p| p.role.spiffe_uri(&p.node_id).ok());
        Ok(Self {
            inner: Arc::new(RwLock::new(ControllerClientInner {
                seeds,
                preferred_leader: None,
                http,
                spiffe_uri,
                timeout,
                acked_descriptor: None,
            })),
        })
    }

    /// Connect using the committed PKI generation persisted inside `pki_dir`
    /// (see [`crate::bootstrap::write_pki_files_atomic`]).
    pub fn connect_mtls_files(seeds: Vec<String>, pki_dir: &Path) -> Result<Self> {
        let pki = crate::bootstrap::load_committed_pki(pki_dir)?.ok_or_else(|| {
            Error::InvalidArgument(
                format!(
                    "no committed, usable PKI generation in {}",
                    pki_dir.display()
                )
                .into(),
            )
        })?;
        Self::connect_mtls(seeds, &pki.ca_pem, &pki.cert_pem, &pki.key_pem)
    }

    /// Configure the per-RPC timeout for non-long-poll requests.
    pub fn with_timeout(&self, timeout: Duration) -> Result<()> {
        if timeout.is_zero() {
            return Err(Error::InvalidArgument(
                "controller client timeout must be > 0".into(),
            ));
        }
        self.inner.write().timeout = timeout;
        Ok(())
    }

    /// Atomically replace mTLS client credentials after live certificate renewal.
    pub fn reload_tls(&self, ca_pem: &[u8], cert_pem: &[u8], key_pem: &[u8]) -> Result<()> {
        let next_http = build_mtls_http_client(ca_pem, cert_pem, key_pem)?;
        let spiffe_uri = peer_principal(cert_pem)
            .ok()
            .and_then(|p| p.role.spiffe_uri(&p.node_id).ok());
        let mut guard = self.inner.write();
        guard.http = next_http;
        guard.spiffe_uri = spiffe_uri;
        Ok(())
    }

    /// Renew this workload's mTLS certificate with a freshly generated local P-256 keypair + PoP.
    pub fn renew(
        &self,
        dns_names: Vec<String>,
        ip_addrs: Vec<String>,
    ) -> Result<(RenewReply, GeneratedKeypair)> {
        let spiffe_uri = self
            .inner
            .read()
            .spiffe_uri
            .clone()
            .ok_or(Error::InvalidArgument(
                "client certificate lacks SPIFFE URI SAN required for renewal".into(),
            ))?;
        let keypair = generate_keypair_and_pop(|pk| renew_pop_message(&spiffe_uri, pk))?;
        let req = RenewRequest {
            dns_names,
            ip_addrs,
            pubkey_sec1: keypair.pubkey_sec1.clone(),
            pop_signature: keypair.pop_signature.clone(),
        };
        req.validate()?;
        let reply: RenewReply = self.call_json(ControllerRoute::Renew, &req, None)?;
        Ok((reply, keypair))
    }
}
