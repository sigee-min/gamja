//! Shared controller-to-node attachment data and validation at the CSI boundary.
use crate::{
    config::{self, Route},
    csi,
};
#[cfg(any(target_os = "linux", test))]
use contracts::block::{VolumeId, VolumeLayout};
use contracts::{
    block::BlockRouteOwner,
    routing::{OwnerEpoch, ShardId},
};
use model::Error;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use tonic::Status;

const GRANT_KEY: &str = "gamja.grant";

pub(crate) fn is_route_successor(source: &Route, next: &Route) -> bool {
    fn owner(route: &Route) -> model::Result<BlockRouteOwner> {
        Ok(BlockRouteOwner {
            shard: ShardId(route.shard),
            pool: config::identity(&route.pool)?,
            epoch: OwnerEpoch(route.epoch),
        })
    }
    let (Ok(source), Ok(next)) = (owner(source), owner(next)) else {
        return false;
    };
    source
        .relocate_to(next.shard, next.pool)
        .is_ok_and(|expected| expected == next)
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PublishGrant {
    pub bytes: u64,
    pub generation: u64,
    pub routes: Vec<Route>,
}

impl PublishGrant {
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn placement(&self, volume: VolumeId) -> model::Result<(VolumeLayout, u64)> {
        let layout = VolumeLayout::new(
            volume,
            self.bytes,
            config::STRIPE_BYTES,
            self.routes
                .iter()
                .map(|route| ShardId(route.shard))
                .collect(),
        )?;
        // A published replacement increments exactly one durable lane epoch.
        let epoch = self.routes.iter().try_fold(0u64, |epoch, route| {
            route.validate()?;
            epoch.checked_add(route.epoch).ok_or(Error::InvalidArgument(
                "Block placement epoch exhausted".into(),
            ))
        })?;
        Ok((layout, epoch))
    }

    pub(crate) fn into_context(self) -> Result<HashMap<String, String>, Status> {
        let grant =
            serde_json::to_string(&self).map_err(|_| Status::internal("invalid CSI grant"))?;
        Ok(HashMap::from([(GRANT_KEY.into(), grant)]))
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn from_context(context: &HashMap<String, String>) -> Result<Self, Status> {
        let grant = context
            .get(GRANT_KEY)
            .ok_or_else(|| Status::invalid_argument("missing controller attachment grant"))?;
        if grant.len() > 16 * 1024 {
            return Err(Status::invalid_argument(
                "controller attachment grant is too large",
            ));
        }
        serde_json::from_str(grant)
            .map_err(|_| Status::invalid_argument("invalid controller attachment grant"))
    }
}

pub(crate) struct WriterIdentity<'a> {
    pub name: &'a str,
    pub writer: [u8; 16],
}

impl<'a> WriterIdentity<'a> {
    pub(crate) fn parse(node: &'a str) -> model::Result<Self> {
        let (name, writer) = node.rsplit_once('@').ok_or(Error::InvalidArgument(
            "missing writer identity in CSI node ID".into(),
        ))?;
        if name.is_empty()
            || name.len() > 253
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
        {
            return Err(Error::InvalidArgument("invalid CSI node name".into()));
        }
        let writer = config::identity(writer)?;
        Ok(Self { name, writer })
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn parse_node_id(node: &str) -> Result<[u8; 16], Status> {
    WriterIdentity::parse(node)
        .map(|identity| identity.writer)
        .map_err(|error| match error {
            Error::InvalidArgument(reason) => Status::invalid_argument(reason),
            _ => Status::invalid_argument("invalid CSI writer identity"),
        })
}

pub(crate) fn check_capabilities(capabilities: &[csi::VolumeCapability]) -> Result<(), Status> {
    use csi::volume_capability::{AccessType, access_mode::Mode};
    if capabilities.is_empty()
        || capabilities.iter().any(|capability| {
            !matches!(capability.access_type, Some(AccessType::Block(_)))
                || !capability.access_mode.as_ref().is_some_and(|access| {
                    access.mode == Mode::SingleNodeWriter as i32
                        || access.mode == Mode::SingleNodeSingleWriter as i32
                })
        })
    {
        return Err(Status::invalid_argument(
            "use raw Block with single-node write access",
        ));
    }
    Ok(())
}
