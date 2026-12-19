//! GJRPC contracts. Generic payloads keep the engine above contracts.
pub mod bucket;
pub mod function;
pub mod iam;
pub mod mutation;
pub mod publication;
pub mod rdb;
use crate::rpc_wire::{decode_rpc_wire, encode_rpc_wire};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use model::binary::Magic;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::fmt;

fn validate_observation(target: &StackTarget, lease: &Lease) -> model::Result<()> {
    target.validate_target()?;
    if lease.holder.trim().is_empty() || lease.token.trim().is_empty() || lease.expires_at_ms == 0 {
        return Err(model::Error::Unauthorized);
    }
    Ok(())
}

fn encode_observation(prefix: &str, read: &impl Serialize) -> model::Result<String> {
    let body = serde_json::to_vec(read).map_err(model::Error::backend)?;
    Ok(format!("{prefix}{}", URL_SAFE_NO_PAD.encode(body)))
}

fn decode_observation<T: DeserializeOwned>(
    prefix: &str,
    raw: &str,
    encode: fn(&T) -> model::Result<String>,
) -> model::Result<T> {
    use model::Error::Unauthorized;
    let bytes = URL_SAFE_NO_PAD
        .decode(raw.strip_prefix(prefix).ok_or(Unauthorized)?)
        .map_err(|_| Unauthorized)?;
    let read = serde_json::from_slice(&bytes).map_err(|_| Unauthorized)?;
    if encode(&read)? != raw {
        return Err(Unauthorized);
    }
    Ok(read)
}

/// Dedicated mTLS route for calls authorized by ID Vault.
pub const PATH_STACK_DELEGATED: &str = "/v1/stack/delegated";
pub const PATH_STACK: &str = "/v1/stack/registry";

/// Deployment target coordinate `(account, stack, target)` identifying one state record & lease.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StackTarget {
    pub account: String,
    pub stack: String,
    pub target: String,
}

impl StackTarget {
    pub fn validate_target(&self) -> model::Result<()> {
        use crate::validation::validate_segment_id;
        validate_segment_id(&self.stack)?;
        if self.target != "main" {
            validate_segment_id(
                self.target
                    .strip_prefix("branch/")
                    .ok_or_else(|| model::Error::InvalidArgument("invalid target".into()))?,
            )?;
        }
        Ok(())
    }

    pub fn new(
        account: impl Into<String>,
        stack: impl Into<String>,
        target: impl Into<String>,
    ) -> Self {
        Self {
            account: account.into(),
            stack: stack.into(),
            target: target.into(),
        }
    }
}

impl fmt::Display for StackTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}/{}", self.account, self.stack, self.target)
    }
}

/// Exclusive deployment lease token guarding journal, commit and driver mutations.
/// Tokens must be unique across acquisitions of the same deployment, including after restart.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Lease {
    pub token: String,
    pub holder: String,
    pub expires_at_ms: u64,
}

impl fmt::Debug for Lease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Lease")
            .field("holder", &self.holder)
            .field("expires_at_ms", &self.expires_at_ms)
            .finish_non_exhaustive()
    }
}

/// Errors returned by the registry implementations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum StackError<A, I> {
    ManagedElsewhere { manager: String },
    OwnedByOther { stack: String, target: String },
    NotEmpty,
    SpecTooLarge { bytes: usize, limit: usize },
    StackBusy { holder: String, expires_at_ms: u64 },
    LeaseLost { holder: String },
    GenerationConflict { expected: u64, actual: u64 },
    PendingNotEmpty(usize),
    PhysicalOwnershipConflict { addr: A, other: A, id: I },
    Storage(String),
    Unauthorized(String),
    AccessDenied(String),
}

impl<A, I> StackError<A, I> {
    /// The typed frame retains the exact variant even for shared HTTP statuses.
    pub const fn http_status(&self) -> u16 {
        match self {
            Self::SpecTooLarge { .. } => 413,
            Self::Storage(_) => 500,
            Self::Unauthorized(_) => 401,
            Self::AccessDenied(_) => 403,
            Self::ManagedElsewhere { .. }
            | Self::OwnedByOther { .. }
            | Self::NotEmpty
            | Self::StackBusy { .. }
            | Self::LeaseLost { .. }
            | Self::GenerationConflict { .. }
            | Self::PendingNotEmpty(_)
            | Self::PhysicalOwnershipConflict { .. } => 409,
        }
    }
}

impl<A: fmt::Display, I: fmt::Display> fmt::Display for StackError<A, I> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StackBusy {
                holder,
                expires_at_ms,
            } => write!(
                f,
                "stack deployment is busy (lease held by `{holder}` until {expires_at_ms}ms)"
            ),
            Self::LeaseLost { holder } => write!(f, "deployment lease lost for holder `{holder}`"),
            Self::GenerationConflict { expected, actual } => write!(
                f,
                "deployment generation conflict: expected {expected}, actual {actual}"
            ),
            Self::PendingNotEmpty(n) => {
                write!(
                    f,
                    "cannot commit deployment with {n} unresolved pending entries"
                )
            }
            Self::PhysicalOwnershipConflict { addr, other, id } => write!(
                f,
                "cannot publish physical ID `{id}` for `{addr}`; it is already tracked by `{other}`"
            ),
            Self::ManagedElsewhere { manager } => write!(f, "managed by {manager}"),
            Self::OwnedByOther { stack, target } => write!(f, "owned by {stack}/{target}"),
            Self::NotEmpty => f.write_str("deployment is not empty"),
            Self::SpecTooLarge { bytes, limit } => {
                write!(f, "spec is {bytes} bytes (limit {limit})")
            }
            Self::Storage(msg) | Self::Unauthorized(msg) | Self::AccessDenied(msg) => {
                write!(f, "state store error: {msg}")
            }
        }
    }
}

impl<A: fmt::Display + fmt::Debug, I: fmt::Display + fmt::Debug> std::error::Error
    for StackError<A, I>
{
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Request<J> {
    pub target: StackTarget,
    pub op: Operation<J>,
}

/// Observation uses the normal exclusive fence without starting an apply.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LeaseIntent {
    Apply,
    Observe,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Operation<J> {
    GetDeployment {
        #[serde(default)]
        state_only: bool,
        cursor: Option<String>,
        etag: Option<String>,
    },
    ListDeployments {
        prefix: String,
        page: Option<String>,
    },
    AcquireLease {
        intent: LeaseIntent,
        holder: String,
        manager: String,
        ttl_ms: u64,
        takeover: bool,
        destroy: bool,
    },
    RenewLease {
        lease: Lease,
        ttl_ms: u64,
    },
    CheckLease {
        lease: Lease,
    },
    ReleaseLease {
        lease: Lease,
    },
    Journal {
        lease: Lease,
        entries: Vec<J>,
    },
    FinalizeUnchanged {
        lease: Lease,
        generation: u64,
        spec_digest: String,
    },
    Commit {
        lease: Lease,
        generation: u64,
        spec_digest: String,
        #[serde(with = "gzip_bytes")]
        spec_toml_gz: Vec<u8>,
    },
    DeleteDeployment,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub enum Status {
    #[default]
    Idle,
    Applying,
    Destroying,
    Failed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Summary {
    pub generation: u64,
    pub spec_digest: String,
    pub applied_digest: String,
    pub state: Status,
    pub manager: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub enum Response<R> {
    Deployment {
        summary: Summary,
        etag: String,
        rows: Vec<R>,
        next: Option<String>,
        #[serde(with = "gzip_bytes")]
        spec_toml_gz: Vec<u8>,
    },
    Page {
        items: Vec<(String, Summary)>,
        next: Option<String>,
    },
    Lease(Lease),
    Unit,
}

pub trait Protocol: Send + Sync + 'static {
    type Journal: Serialize + DeserializeOwned + Send + 'static;
    type Row: Serialize + DeserializeOwned + Send + 'static;
    type Address: Serialize + DeserializeOwned + Send + 'static;
    type Id: Serialize + DeserializeOwned + Send + 'static;
}
pub type Call<P> = Request<<P as Protocol>::Journal>;
pub type Reply<P> = Result<
    Response<<P as Protocol>::Row>,
    StackError<<P as Protocol>::Address, <P as Protocol>::Id>,
>;

pub fn encode<T: Serialize>(value: &T) -> model::Result<Vec<u8>> {
    encode_rpc_wire(Magic::StackRegistryRpcWire, value)
}
pub fn decode<T: DeserializeOwned>(bytes: &[u8]) -> model::Result<T> {
    decode_rpc_wire(Magic::StackRegistryRpcWire, bytes)
}

mod gzip_bytes {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use serde::{Deserialize, Deserializer, Serializer, de::Error};
    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(bytes))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        STANDARD
            .decode(String::deserialize(d)?)
            .map_err(D::Error::custom)
    }
}
