#![forbid(unsafe_code)]
//! Stack state over the mutually authenticated agent RPC or signed public HTTP.
#[cfg(feature = "conformance")]
pub mod conformance;
pub mod deploy;
pub mod drivers;
use async_trait::async_trait;
use contracts::stack_rpc::{Call, Operation, Request, Response, Summary};
pub use deploy::StackDeployClient;
pub use drivers::DriverSet;
use stack::{
    engine::*,
    registry::{Changes, MAX_JOURNAL_ACTIONS, MAX_JOURNAL_PROBES, Registry, Row, Rows},
};
use std::{sync::Arc, time::Duration};
use tokio::sync::Mutex;
use transport::{
    AgentPool,
    ext_rpc::stack::REQUEST_LIMIT,
    http_client::Bytes,
    public_client::{PublicApiError, PublicClient, TransportFailure},
};

type Result<T> = std::result::Result<T, StateError>;

#[derive(Clone)]
enum Endpoint {
    Agent(AgentPool),
    Public(Arc<PublicClient>),
}

#[derive(Clone)]
pub struct StackRegistryClient {
    endpoint: Endpoint,
    spec: Arc<Vec<u8>>,
    manager: String,
    takeover: bool,
    destroy: bool,
    writes: Arc<Mutex<()>>,
}
fn checked_frame(req: &Call<Registry>) -> Result<Vec<u8>> {
    let body = contracts::stack_rpc::encode(req).map_err(storage)?;
    if body.len() > REQUEST_LIMIT {
        return Err(StateError::SpecTooLarge {
            bytes: body.len(),
            limit: REQUEST_LIMIT,
        });
    }
    Ok(body)
}
fn storage(e: impl std::fmt::Display) -> StateError {
    StateError::Storage(e.to_string())
}
fn unit(r: Response<Row>) -> Result<()> {
    match r {
        Response::Unit => Ok(()),
        _ => Err(storage("expected unit response")),
    }
}
fn lease_reply(r: Response<Row>) -> Result<Lease> {
    match r {
        Response::Lease(l) => Ok(l),
        _ => Err(storage("expected lease response")),
    }
}

impl StackRegistryClient {
    pub fn new(pool: AgentPool, spec_toml_gz: Vec<u8>) -> Self {
        Self::from_endpoint(Endpoint::Agent(pool), spec_toml_gz)
    }

    /// Use the caller's credential provider and SigV4 signer for every request.
    pub fn public(client: Arc<PublicClient>, spec_toml_gz: Vec<u8>) -> Self {
        Self::from_endpoint(Endpoint::Public(client), spec_toml_gz)
    }

    fn from_endpoint(endpoint: Endpoint, spec_toml_gz: Vec<u8>) -> Self {
        Self {
            endpoint,
            spec: Arc::new(spec_toml_gz),
            manager: "cli".into(),
            takeover: false,
            destroy: false,
            writes: Arc::default(),
        }
    }
    pub fn managed(mut self, manager: String, takeover: bool, destroy: bool) -> Self {
        self.manager = manager;
        self.takeover = takeover;
        self.destroy = destroy;
        self
    }
    async fn call(&self, t: &StackTarget, op: Operation<JournalEntry>) -> Result<Response<Row>> {
        let req: Call<Registry> = Request {
            target: t.clone(),
            op,
        };
        if let Operation::Commit { spec_toml_gz, .. } = &req.op
            && spec_toml_gz.len() > REQUEST_LIMIT
        {
            return Err(StateError::SpecTooLarge {
                bytes: spec_toml_gz.len(),
                limit: REQUEST_LIMIT,
            });
        }
        match &self.endpoint {
            Endpoint::Agent(pool) => {
                let pool = pool.clone();
                tokio::task::spawn_blocking(move || {
                    if matches!(req.op, Operation::Commit { .. }) {
                        checked_frame(&req)?;
                    }
                    transport::ext_rpc::stack::call::<Registry>(&pool, &req).map_err(
                        |e| match e {
                            model::Error::Unauthorized => StateError::AccessDenied(e.to_string()),
                            other => storage(other),
                        },
                    )?
                })
                .await
                .map_err(storage)?
            }
            Endpoint::Public(client) => {
                let body = Bytes::from(checked_frame(&req)?);
                // All stack RPCs use POST. Recheck the live fence once on a lost
                // exchange. Never replay a mutation whose outcome is unknown.
                let recheck = matches!(req.op, Operation::CheckLease { .. }).then(|| body.clone());
                let response = match (client.stack_call(body).await, recheck) {
                    (Err(PublicApiError::Transport(TransportFailure::Exchange)), Some(check)) => {
                        client.stack_call(check).await
                    }
                    (result, _) => result,
                }
                .map_err(storage)?;
                let reply: contracts::stack_rpc::Reply<Registry> =
                    contracts::stack_rpc::decode(&response.body).map_err(|_| {
                        let snippet: String = String::from_utf8_lossy(&response.body)
                            .chars()
                            .map(|ch| if ch.is_control() { ' ' } else { ch })
                            .take(200)
                            .collect();
                        let snippet = snippet.trim();
                        let msg = if snippet.is_empty() {
                            response.status.to_string()
                        } else {
                            format!("{}: {snippet}", response.status)
                        };
                        match response.status.as_u16() {
                            401 => StateError::Unauthorized(msg),
                            403 => StateError::AccessDenied(msg),
                            _ => storage(msg),
                        }
                    })?;
                if response.status.as_u16()
                    != reply.as_ref().err().map_or(200, StateError::http_status)
                {
                    return Err(storage("stack status does not match frame"));
                }
                reply
            }
        }
    }
    pub async fn get(&self, t: &StackTarget) -> Result<(Summary, DeploymentRecord, Vec<u8>)> {
        self.read(t, false).await
    }

    async fn read(
        &self,
        t: &StackTarget,
        state_only: bool,
    ) -> Result<(Summary, DeploymentRecord, Vec<u8>)> {
        let mut rows = Rows::default();
        let mut cursor = None;
        let mut etag = None;
        let mut spec = vec![];
        loop {
            let Response::Deployment {
                summary,
                etag: version,
                rows: page,
                next,
                spec_toml_gz,
            } = self
                .call(
                    t,
                    Operation::GetDeployment {
                        cursor,
                        etag,
                        state_only,
                    },
                )
                .await?
            else {
                return Err(storage("expected deployment"));
            };
            for row in page {
                rows.push(row)?;
            }
            if !spec_toml_gz.is_empty() {
                spec = spec_toml_gz
            }
            if next.is_none() {
                let mut record = rows.build()?;
                record.generation = summary.generation;
                record.spec_digest = Digest(summary.spec_digest.clone());
                record.applied_digest = Digest(summary.applied_digest.clone());
                return Ok((summary, record, spec));
            }
            cursor = next;
            etag = Some(version);
        }
    }
    pub async fn list(
        &self,
        account: &str,
        prefix: String,
        page: Option<String>,
    ) -> Result<(Vec<(String, Summary)>, Option<String>)> {
        let Response::Page { items, next } = self
            .call(
                &StackTarget::new(account, "", "main"),
                Operation::ListDeployments { prefix, page },
            )
            .await?
        else {
            return Err(storage("expected page"));
        };
        Ok((items, next))
    }
    pub async fn delete(&self, t: &StackTarget) -> Result<()> {
        unit(self.call(t, Operation::DeleteDeployment).await?)
    }
    async fn send_entries(
        &self,
        t: &StackTarget,
        l: &Lease,
        entries: Vec<JournalEntry>,
    ) -> Result<()> {
        unit(
            self.call(
                t,
                Operation::Journal {
                    lease: l.clone(),
                    entries,
                },
            )
            .await?,
        )
    }
    /// Submit the longest ordered prefix that fits. Count the union of
    /// touched keys, including transient claims and the shared header.
    pub async fn journal_many(
        &self,
        t: &StackTarget,
        l: &Lease,
        entries: impl IntoIterator<Item = JournalEntry>,
    ) -> Result<()> {
        let _guard = self.writes.lock().await;
        let mut record = self.load(t).await?;
        let mut batch = Vec::new();
        let mut keys = std::collections::BTreeSet::new();
        let mut probes = std::collections::BTreeSet::new();
        let overhead = contracts::stack_rpc::encode(&Request {
            target: t.clone(),
            op: Operation::Journal {
                lease: l.clone(),
                entries: Vec::<JournalEntry>::new(),
            },
        })
        .map_err(storage)?
        .len();
        let mut bytes = overhead;
        for entry in entries {
            let mut delta = Changes::default();
            delta.append(&mut record, entry.clone())?;
            let additional = delta.rows.keys().filter(|k| !keys.contains(*k)).count();
            probes.extend(entry.probes());
            let size = serde_json::to_vec(&entry).map_err(storage)?.len();
            if !batch.is_empty()
                && (keys.len() + additional > MAX_JOURNAL_ACTIONS
                    || probes.len() > MAX_JOURNAL_PROBES
                    || bytes + size + 1 > REQUEST_LIMIT)
            {
                self.send_entries(t, l, std::mem::take(&mut batch)).await?;
                keys.clear();
                probes = entry.probes().collect();
                bytes = overhead;
            }
            bytes += size + usize::from(!batch.is_empty());
            if bytes > REQUEST_LIMIT {
                return Err(storage("journal entry exceeds frame limit"));
            }
            keys.extend(delta.rows.into_keys());
            batch.push(entry);
        }
        if !batch.is_empty() {
            self.send_entries(t, l, batch).await?;
        }
        Ok(())
    }
}

#[async_trait]
impl StackStatePort for StackRegistryClient {
    fn destroying(&self) -> bool {
        self.destroy
    }
    fn publication_lock(&self) -> Option<&tokio::sync::Mutex<()>> {
        Some(&self.writes)
    }
    async fn load(&self, t: &StackTarget) -> Result<DeploymentRecord> {
        let record = self.read(t, true).await?.1;
        if self.destroy {
            drivers::check_destroy(&record)?;
        }
        Ok(record)
    }
    async fn acquire_lease(
        &self,
        t: &StackTarget,
        holder: &str,
        intent: LeaseIntent,
        ttl: Duration,
    ) -> Result<Lease> {
        lease_reply(
            self.call(
                t,
                Operation::AcquireLease {
                    intent,
                    holder: holder.into(),
                    manager: self.manager.clone(),
                    ttl_ms: ttl.as_millis().try_into().map_err(storage)?,
                    takeover: self.takeover,
                    destroy: self.destroy,
                },
            )
            .await?,
        )
    }
    async fn renew_lease(&self, t: &StackTarget, l: &Lease, ttl: Duration) -> Result<Lease> {
        let _guard = self.writes.lock().await;
        lease_reply(
            self.call(
                t,
                Operation::RenewLease {
                    lease: l.clone(),
                    ttl_ms: ttl.as_millis().try_into().map_err(storage)?,
                },
            )
            .await?,
        )
    }
    async fn check_lease(&self, t: &StackTarget, l: &Lease) -> Result<()> {
        unit(
            self.call(t, Operation::CheckLease { lease: l.clone() })
                .await?,
        )
    }
    async fn release_lease(&self, t: &StackTarget, l: &Lease) -> Result<()> {
        let _guard = self.writes.lock().await;
        unit(
            self.call(t, Operation::ReleaseLease { lease: l.clone() })
                .await?,
        )
    }
    async fn journal(&self, t: &StackTarget, l: &Lease, entry: JournalEntry) -> Result<()> {
        let _guard = self.writes.lock().await;
        self.send_entries(t, l, vec![entry]).await
    }
    async fn finalize_unchanged(
        &self,
        t: &StackTarget,
        l: &Lease,
        generation: u64,
        d: &Digest,
    ) -> Result<()> {
        let _guard = self.writes.lock().await;
        unit(
            self.call(
                t,
                Operation::FinalizeUnchanged {
                    lease: l.clone(),
                    generation,
                    spec_digest: d.0.clone(),
                },
            )
            .await?,
        )
    }
    async fn commit(
        &self,
        t: &StackTarget,
        l: &Lease,
        generation: u64,
        d: &Digest,
    ) -> Result<DeploymentRecord> {
        let _guard = self.writes.lock().await;
        unit(
            self.call(
                t,
                Operation::Commit {
                    lease: l.clone(),
                    generation,
                    spec_digest: d.0.clone(),
                    spec_toml_gz: self.spec.as_ref().clone(),
                },
            )
            .await?,
        )?;
        self.load(t).await
    }
}
