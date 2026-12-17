//! Remote `contracts::agent::AgentAdmin` client over `/v1/agent/{status,telemetry,admin}`.

use super::{AgentPool, ClientConfig, Connection, Target};
use crate::{
    server::agent::{PATH_ADMIN, PATH_STATUS, PATH_TELEMETRY, for_each_agent_op},
    wire::Encoder,
};
use contracts::agent::AgentAdmin;
use model::Result;

#[derive(Clone)]
pub struct AgentClient {
    target: Target,
}

impl AgentClient {
    pub fn with_config(config: ClientConfig) -> Result<Self> {
        Self::with_tls_config(config, None)
    }

    pub fn with_tls(
        config: ClientConfig,
        server_ca_pem: &[u8],
        client_certificate_pem: &[u8],
        client_key_pem: &[u8],
    ) -> Result<Self> {
        let tls = pki::tls::client(server_ca_pem, client_certificate_pem, client_key_pem)?;
        Self::with_tls_config(config, Some(tls))
    }

    pub(crate) fn with_tls_config(
        config: ClientConfig,
        tls: Option<pki::tls::ClientTlsConfig>,
    ) -> Result<Self> {
        Ok(Self::from_connection(Connection::peer(config, tls)?))
    }

    pub(crate) fn from_connection(connection: Connection) -> Self {
        Self {
            target: Target::Direct(connection),
        }
    }

    pub(crate) fn from_pool(pool: AgentPool) -> Self {
        Self {
            target: Target::Pooled(pool),
        }
    }

    /// Returns `true` when `self` and `other` share the same underlying keep-alive transport.
    pub fn shares_connection(&self, other: &Self) -> bool {
        match (self.target.primary(), other.target.primary()) {
            (Ok(a), Ok(b)) => a.shares_transport(&b),
            _ => false,
        }
    }
}

macro_rules! impl_agent_client_one {
    ($cmd:literal, $fn:ident, empty => $resp:ty) => {
        fn $fn(&self) -> Result<$resp> {
            self.target
                .primary()?
                .message(PATH_ADMIN, Encoder::request($cmd), |d| d.json_response())
        }
    };
    ($cmd:literal, $fn:ident, raw $req:ty => $resp:ty) => {
        fn $fn(&self, request: $req) -> Result<$resp> {
            self.target.primary()?.message(
                PATH_ADMIN,
                Encoder::json_request($cmd, &request)?,
                |d| d.json_response(),
            )
        }
    };
    ($cmd:literal, $fn:ident, validated $req:ty => $resp:ty) => {
        fn $fn(&self, request: $req) -> Result<$resp> {
            request.validate()?;
            self.target.primary()?.message(
                PATH_ADMIN,
                Encoder::json_request($cmd, &request)?,
                |d| d.json_response(),
            )
        }
    };
}

macro_rules! impl_agent_client {
    (
        readonly { $( $ro_cmd:literal, $ro_fn:ident, $ro_path:ident, $( $ro_route:ident )|* => $ro_resp:ty; )* }
        admin { $( $ad_cmd:literal, $ad_fn:ident, $ad_qos:ident, $ad_class:ident, $ad_mode:ident $( $ad_req:ty )? => $ad_resp:ty; )* }
    ) => {
        impl AgentAdmin for AgentClient {
            $(
                fn $ro_fn(&self) -> Result<$ro_resp> {
                    self.target
                        .primary()?
                        .message($ro_path, Encoder::request($ro_cmd), |d| d.json_response())
                }
            )*
            $( impl_agent_client_one!($ad_cmd, $ad_fn, $ad_mode $( $ad_req )? => $ad_resp); )*
        }
    };
}

for_each_agent_op!(impl_agent_client);
