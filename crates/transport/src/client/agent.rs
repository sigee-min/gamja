//! Remote `contracts::agent::AgentAdmin` client over `/v1/agent/{status,telemetry,admin}`.

use super::{ClientConfig, Connection, Target, impl_peer_client};
use crate::{
    rpc::PinnedSession,
    server::agent::{PATH_ADMIN, PATH_STATUS, PATH_TELEMETRY, for_each_agent_op},
    wire::Encoder,
};
use contracts::{agent::AgentAdmin, controller::validate_node_id};
use model::{Error, Result};
use serde::de::DeserializeOwned;

#[derive(Clone)]
pub struct AgentClient {
    target: Target,
}

struct PinnedAgent<'a> {
    conn: &'a Connection,
    session: &'a PinnedSession,
}

impl AgentClient {
    impl_peer_client!(AgentClient, target);
    impl_peer_client!(AgentClient, tls_via | c | Ok(Self::from_connection(c)));

    /// Runs `op` on one pinned authenticated agent session after confirming
    /// `status().node_id == expected_node_id` on that exact session. Fails closed
    /// without sending `op` on invalid ID, status failure, mismatch, or pre-send
    /// loss; post-send loss propagates the uncertain error with no retry.
    /// Covers one authenticated agent session only (no claim about TLS-terminating
    /// intermediaries that route individual requests to different backends).
    pub fn call_for_node<T>(
        &self,
        expected_node_id: &str,
        op: impl FnOnce(&dyn AgentAdmin) -> Result<T>,
    ) -> Result<T> {
        validate_node_id(expected_node_id)?;
        let conn = self.target.primary()?;
        let session = conn.pin_session()?;
        let pinned = PinnedAgent { conn: &conn, session: &session };
        let status = pinned.status()?;
        if status.node_id != expected_node_id {
            let msg = format!("agent node_id mismatch: expected {expected_node_id}, got {}", status.node_id);
            return Err(Error::InvalidArgument(msg.into()));
        }
        op(&pinned)
    }

    fn send_json<R: DeserializeOwned>(&self, path: &str, enc: Encoder) -> Result<R> {
        self.target.primary()?.message_on(None, path, enc, |d| d.json_response())
    }
}

impl PinnedAgent<'_> {
    fn send_json<R: DeserializeOwned>(&self, path: &str, enc: Encoder) -> Result<R> {
        self.conn.message_on(Some(self.session), path, enc, |d| d.json_response())
    }
}

macro_rules! impl_agent_client_one {
    ($cmd:literal, $fn:ident, empty => $resp:ty) => {
        fn $fn(&self) -> Result<$resp> { self.send_json(PATH_ADMIN, Encoder::request($cmd)) }
    };
    ($cmd:literal, $fn:ident, raw $req:ty => $resp:ty) => {
        fn $fn(&self, request: $req) -> Result<$resp> {
            self.send_json(PATH_ADMIN, Encoder::json_request($cmd, &request)?)
        }
    };
    ($cmd:literal, $fn:ident, validated $req:ty => $resp:ty) => {
        fn $fn(&self, request: $req) -> Result<$resp> {
            request.validate()?;
            self.send_json(PATH_ADMIN, Encoder::json_request($cmd, &request)?)
        }
    };
}

macro_rules! impl_agent_client {
    (
        readonly { $( $ro_cmd:literal, $ro_fn:ident, $ro_path:ident, $( $ro_route:ident )|* => $ro_resp:ty; )* }
        admin { $( $ad_cmd:literal, $ad_fn:ident, $ad_qos:ident, $ad_class:ident, $ad_mode:ident $( $ad_req:ty )? => $ad_resp:ty; )* }
    ) => {
        macro_rules! impl_for {
            ($ty:ty) => {
                impl AgentAdmin for $ty {
                    $( fn $ro_fn(&self) -> Result<$ro_resp> { self.send_json($ro_path, Encoder::request($ro_cmd)) } )*
                    $( impl_agent_client_one!($ad_cmd, $ad_fn, $ad_mode $( $ad_req )? => $ad_resp); )*
                }
            };
        }
        impl_for!(AgentClient);
        impl_for!(PinnedAgent<'_>);
    };
}

for_each_agent_op!(impl_agent_client);
