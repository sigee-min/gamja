//! Dynamic Open-Closed `:7000` multiplexed RPC plugin registry.
//!
//! Allows external service planes and custom `:7000` routes to register declaratively via
//! [`RpcServiceExtension`], [`CustomRouteHandler`], [`ExtensionRoute`], and [`MultiplexRouter`]
//! without modifying core dispatch, RBAC, or QoS switchboards.
//!
//! Registered routes run through the canonical `:7000` security and admission pipeline:
//! 1. Envelope validation (Bearer auth when enabled, path bounds, content-type, no compression)
//! 2. Pre-body SPIFFE mTLS peer-principal RBAC enforcement ([`ExtensionRbacPolicy`])
//! 3. Bounded payload framing + node credits + worker semaphore + memory reservation
//! 4. Safe error mapping onto `application/x-gamja-rpc` wire envelopes and status codes.

use super::{dispatch, routes};
use crate::{rpc::frame::QosTier, wire};
use bytes::Bytes;
use hyper::HeaderMap;
use model::{Error, Result, io::Class};
use pki::{PeerPrincipal, PeerRole};
use std::{collections::BTreeMap, future::Future, pin::Pin, sync::Arc};

/// Maximum path length accepted for any `:7000` RPC route (matches envelope validation).
pub const MAX_EXTENSION_PATH_LEN: usize = 64;

/// Boxed async response future returned by [`CustomRouteHandler::handle`].
pub type CustomRouteFuture = Pin<Box<dyn Future<Output = Result<Bytes>> + Send + 'static>>;

/// Pre-body SPIFFE mTLS authorization policy enforced on a custom [`ExtensionRoute`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExtensionRbacPolicy {
    /// Allow only peers whose verified SPIFFE [`PeerRole`] appears in this set.
    /// An empty role list fails closed (`Error::Unauthorized`) when mTLS RBAC is active.
    Roles(Vec<PeerRole>),
    /// Allow any peer presenting a verified SPIFFE mTLS certificate (still fails closed
    /// with `Error::Unauthorized` if no peer principal is present under mTLS RBAC).
    AnyAuthenticatedPeer,
}

impl ExtensionRbacPolicy {
    /// Build a role-restricted RBAC policy from any iterable of [`PeerRole`]s.
    pub fn roles(allowed: impl IntoIterator<Item = PeerRole>) -> Self {
        let mut roles = Vec::new();
        for role in allowed {
            if !roles.contains(&role) {
                roles.push(role);
            }
        }
        Self::Roles(roles)
    }
}

/// Authenticated, bounded request context passed to a [`CustomRouteHandler`].
#[derive(Clone, Debug)]
pub struct ExtensionContext {
    /// Canonical RPC route path (for example `"/v1/ext/ping"`).
    pub path: String,
    /// Request headers received on the `GJRPC01` stream.
    pub headers: HeaderMap,
    /// Verified SPIFFE peer principal when mTLS is active (`None` on loopback bearer listeners).
    pub peer: Option<PeerPrincipal>,
    /// Peer certificate SHA-256 prefix fingerprint when mTLS is active.
    pub fingerprint: Option<[u8; 16]>,
    /// Bounded request payload collected under server admission and framing limits.
    pub body: Bytes,
}

/// Async handler for a single dynamically registered `:7000` RPC route.
///
/// Handlers execute only after transport envelope validation, SPIFFE mTLS peer-principal
/// RBAC checks, bounded payload framing, and worker/credit admission succeed.
pub trait CustomRouteHandler: Send + Sync + 'static {
    /// Process an authorized, bounded request and return the response payload bytes.
    ///
    /// Returned [`model::Error`] values are mapped onto canonical `application/x-gamja-rpc`
    /// wire error frames and HTTP/GJRPC status codes.
    fn handle(&self, ctx: ExtensionContext) -> CustomRouteFuture;
}

impl<F, Fut> CustomRouteHandler for F
where
    F: Fn(ExtensionContext) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<Bytes>> + Send + 'static,
{
    fn handle(&self, ctx: ExtensionContext) -> CustomRouteFuture {
        Box::pin((self)(ctx))
    }
}

/// Declarative specification for one dynamically registered `:7000` RPC route.
#[derive(Clone)]
pub struct ExtensionRoute {
    path: String,
    qos: QosTier,
    io_class: Class,
    rbac: ExtensionRbacPolicy,
    max_body_bytes: usize,
    blocking_polls: Option<fn() -> Error>,
    handler: Arc<dyn CustomRouteHandler>,
}

impl ExtensionRoute {
    /// Create a new custom route with default `QosTier::P1`, `Class::Other`, and
    /// bounded `wire::MAX_MESSAGE` payload limit.
    pub fn new(
        path: impl Into<String>,
        rbac: ExtensionRbacPolicy,
        handler: Arc<dyn CustomRouteHandler>,
    ) -> Self {
        Self {
            path: path.into(),
            qos: QosTier::P1,
            io_class: Class::Other,
            rbac,
            max_body_bytes: wire::MAX_MESSAGE,
            blocking_polls: None,
            handler,
        }
    }

    /// Override the route's declared [`QosTier`] (`P0`, `P1`, or `P2`).
    pub fn with_qos(mut self, qos: QosTier) -> Self {
        self.qos = qos;
        self
    }

    /// Override the I/O admission [`Class`] charged to node credits for this route.
    pub fn with_io_class(mut self, io_class: Class) -> Self {
        self.io_class = io_class;
        self
    }

    /// Override the maximum inbound request body size (must be `1..=wire::MAX_MESSAGE`).
    pub fn with_max_body_bytes(mut self, max_body_bytes: usize) -> Self {
        self.max_body_bytes = max_body_bytes;
        self
    }

    /// Declare that the handler's future blocks its thread while it is polled, as synchronous
    /// storage work does. Such a route runs on the bounded blocking pool and keeps its admission
    /// until the work ends, even after the caller stops waiting; `panicked` is its reply when the
    /// work panics. A route without this is cancelled together with its caller.
    pub fn with_blocking_polls(mut self, panicked: fn() -> Error) -> Self {
        self.blocking_polls = Some(panicked);
        self
    }

    pub(super) fn blocking_polls(&self) -> Option<fn() -> Error> {
        self.blocking_polls
    }

    /// Canonical `:7000` path handled by this route.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Declared [`QosTier`] for this route.
    pub fn qos(&self) -> QosTier {
        self.qos
    }

    /// Admission [`Class`] charged to node credits for this route.
    pub fn io_class(&self) -> Class {
        self.io_class
    }

    /// Pre-body SPIFFE mTLS RBAC policy enforced before reading request bodies.
    pub fn rbac(&self) -> &ExtensionRbacPolicy {
        &self.rbac
    }

    /// Maximum inbound request body size in bytes.
    pub fn max_body_bytes(&self) -> usize {
        self.max_body_bytes
    }

    /// Handler invoked after authorization, admission, and bounded body framing.
    pub fn handler(&self) -> &Arc<dyn CustomRouteHandler> {
        &self.handler
    }

    /// Validate route path syntax, reserved built-in route collisions, and payload bounds.
    pub fn validate(&self) -> Result<()> {
        validate_extension_path(&self.path)?;
        if self.max_body_bytes == 0 || self.max_body_bytes > wire::MAX_MESSAGE {
            return Err(Error::InvalidArgument(
                "extension route max_body_bytes must be within 1..=MAX_MESSAGE".into(),
            ));
        }
        Ok(())
    }
}

/// Open-Closed service plugin that mounts one or more routes into a [`MultiplexRouter`].
///
/// Implement this trait to extend `:7000` with a new cohesive service plane without editing
/// core dispatch, RBAC, or QoS switchboards.
pub trait RpcServiceExtension: Send + Sync + 'static {
    /// Unique non-empty plugin name used for diagnostics and duplicate registration guards.
    fn name(&self) -> &str;

    /// Register all routes owned by this plugin into `router`.
    fn register(&self, router: &mut MultiplexRouter) -> Result<()>;
}

/// Dynamic `:7000` RPC route registry for [`RpcServiceExtension`] plugins.
///
/// Registration validates path invariants, rejects collisions with reserved built-in or
/// controller routes, and rejects duplicate paths or extension names. After server startup,
/// lookups execute lock-free against the immutable route map with zero hot-path mutexes.
#[derive(Clone, Default)]
pub struct MultiplexRouter {
    routes: BTreeMap<String, ExtensionRoute>,
    extensions: Vec<String>,
}

impl MultiplexRouter {
    /// Create an empty dynamic route registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if no dynamic routes have been registered.
    pub fn is_empty(&self) -> bool {
        self.routes.is_empty()
    }

    /// Number of dynamically registered routes.
    pub fn len(&self) -> usize {
        self.routes.len()
    }

    /// Iterate over registered dynamic route paths in canonical sorted order.
    pub fn route_paths(&self) -> impl Iterator<Item = &str> {
        self.routes.keys().map(String::as_str)
    }

    /// Names of [`RpcServiceExtension`] plugins registered into this router.
    pub fn extension_names(&self) -> &[String] {
        &self.extensions
    }

    /// Look up a dynamically registered route by canonical path.
    #[inline]
    pub fn get(&self, path: &str) -> Option<&ExtensionRoute> {
        if self.routes.is_empty() {
            return None;
        }
        self.routes.get(path)
    }

    /// Resolve the declared [`QosTier`] for a dynamically registered route path.
    #[inline]
    pub fn qos_for_path(&self, path: &str) -> Option<QosTier> {
        self.get(path).map(ExtensionRoute::qos)
    }

    /// Register a single [`ExtensionRoute`], rejecting invalid, reserved, or duplicate paths.
    pub fn register(&mut self, route: ExtensionRoute) -> Result<&mut Self> {
        route.validate()?;
        if self.routes.contains_key(&route.path) {
            return Err(Error::Conflict(
                format!("duplicate RPC extension route: {}", route.path).into(),
            ));
        }
        self.routes.insert(route.path.clone(), route);
        Ok(self)
    }

    /// Register an [`RpcServiceExtension`] atomically: if any route fails validation or
    /// collides with an existing/reserved route, no partial routes remain registered.
    pub fn register_extension<E: RpcServiceExtension + ?Sized>(
        &mut self,
        extension: &E,
    ) -> Result<&mut Self> {
        let name = extension.name().trim();
        if name.is_empty() || name.len() > 64 {
            return Err(Error::InvalidArgument(
                "RPC extension name must be 1..=64 bytes".into(),
            ));
        }
        if self.extensions.iter().any(|existing| existing == name) {
            return Err(Error::Conflict(
                format!("duplicate RPC service extension: {name}").into(),
            ));
        }
        let mut staged = self.clone();
        extension.register(&mut staged)?;
        if staged.routes.len() == self.routes.len() {
            return Err(Error::InvalidArgument(
                "RPC service extension must register at least one route".into(),
            ));
        }
        staged.extensions.push(name.to_owned());
        *self = staged;
        Ok(self)
    }

    /// Merge all extensions and routes from `other` atomically, rejecting duplicates or conflicts.
    pub fn merge(&mut self, other: Self) -> Result<&mut Self> {
        let mut staged = self.clone();
        for name in other.extensions {
            if staged.extensions.iter().any(|existing| existing == &name) {
                return Err(Error::Conflict(
                    format!("duplicate RPC service extension: {name}").into(),
                ));
            }
            staged.extensions.push(name);
        }
        for (_, route) in other.routes {
            staged.register(route)?;
        }
        *self = staged;
        Ok(self)
    }

    /// Defense-in-depth validation called during listener startup.
    pub(super) fn validate_all(&self) -> Result<()> {
        for (path, route) in &self.routes {
            if path != &route.path {
                return Err(Error::InvalidArgument(
                    "extension route map key mismatch".into(),
                ));
            }
            route.validate()?;
        }
        Ok(())
    }
}

/// Validate a custom extension route path against syntax rules and built-in/controller reservations.
pub(crate) fn validate_extension_path(path: &str) -> Result<()> {
    if !path.starts_with("/v1/")
        || path.len() <= 4
        || path.len() > MAX_EXTENSION_PATH_LEN
        || path.ends_with('/')
        || path.contains("//")
        || path.contains("..")
        || !path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
    {
        return Err(Error::InvalidArgument(
            "invalid RPC extension path (expected canonical /v1/<segment>, max 64 bytes)".into(),
        ));
    }
    if path == "/v1/control"
        || path.starts_with("/v1/repl/shard/")
        || routes::lookup_by_path(path).is_some()
        || dispatch::is_controller_json_path(path)
    {
        return Err(Error::Conflict(
            format!("RPC extension path collides with reserved route: {path}").into(),
        ));
    }
    Ok(())
}
