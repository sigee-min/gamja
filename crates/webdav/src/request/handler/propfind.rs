//! WebDAV head validation, source authorization, and `/dav` root `OPTIONS`/`PROPFIND` responses.

use super::{MethodDescriptor, RootOperation, root_allow};
use crate::{
    Context, FileKind, State,
    request::{body, path},
    response,
};
use auth::user::storage::Node;
use bytes::Bytes;
use dav_server::DavMethod;
use http::StatusCode;
use hyper::{Request, body::Incoming};
use model::Result;
use std::sync::Arc;
use xmltree::{Element, ParserConfig, XMLNode};

pub(super) enum HeadValidation {
    Admit(&'static MethodDescriptor),
    Reject(auth::webdav::Reply),
}

pub(super) fn validate_request_head<B>(request: &Request<B>) -> HeadValidation {
    if request.uri().query().is_some() {
        return HeadValidation::Reject(response(400, "DAV query parameters are unsupported"));
    }
    let Some(method) = MethodDescriptor::lookup(request.method()) else {
        return HeadValidation::Reject(response(405, "unsupported DAV method"));
    };
    if method.dav == DavMethod::PropFind
        && request
            .headers()
            .get("depth")
            .and_then(|v| v.to_str().ok())
            .is_none_or(|v| !matches!(v, "0" | "1"))
    {
        return HeadValidation::Reject(xml_response(
            StatusCode::FORBIDDEN,
            r#"<?xml version="1.0"?><D:error xmlns:D="DAV:"><D:propfind-finite-depth/></D:error>"#,
        ));
    }
    HeadValidation::Admit(method)
}

pub(super) fn authorize_source_request(
    auth: &Context,
    share: &str,
    path: &str,
    method: DavMethod,
    node: Option<&Node>,
    headers: &http::HeaderMap,
) -> Option<auth::webdav::Reply> {
    let source_kind = FileKind::of_opt(node);
    let directory = source_kind.is_some_and(FileKind::is_dir);
    let actions: &[&str] = match method {
        DavMethod::Get | DavMethod::Head => &["get"],
        DavMethod::PropFind => &[source_kind.unwrap_or(FileKind::File).read_action()],
        DavMethod::Options => &["share"],
        DavMethod::MkCol => &["mkdir"],
        DavMethod::Delete => &["delete"],
        DavMethod::Move => auth::user::FILE_MOVE_SOURCE_ACTIONS,
        DavMethod::Copy => &["get"],
        _ => &["put"],
    };
    for &action in actions {
        let auth_path = if action == "list" {
            FileKind::Directory.resource_path(path)
        } else {
            path.to_owned()
        };
        if !auth.permissions.allows(share, &auth_path, action) {
            return Some(response(403, "resource access denied"));
        }
    }
    if source_kind.is_some_and(FileKind::is_symlink) {
        return Some(response(403, "symlinks are not exposed over DAV"));
    }
    if path.is_empty()
        && matches!(
            method,
            DavMethod::Put
                | DavMethod::Delete
                | DavMethod::Move
                | DavMethod::MkCol
                | DavMethod::Copy
        )
    {
        return Some(response(403, "share roots are managed through the catalog"));
    }
    if directory
        && matches!(
            method,
            DavMethod::Move | DavMethod::Delete | DavMethod::Copy
        )
    {
        let subtree_actions = match method {
            DavMethod::Copy => &["get", "list"][..],
            DavMethod::Move => auth::user::FILE_MOVE_SUBTREE_ACTIONS,
            _ => &["delete"][..],
        };
        if !auth.permissions.subtree(share, path, subtree_actions) {
            return Some(response(
                403,
                "operation requires access to the entire subtree",
            ));
        }
    }
    if method == DavMethod::Lock
        && directory
        && headers.get("depth").is_none_or(|v| v != "0")
        && !auth.permissions.subtree(share, path, &["put"])
    {
        return Some(response(403, "deep lock requires subtree write access"));
    }
    None
}

pub(super) async fn root(
    state: Arc<State>,
    request: Request<Incoming>,
    auth: Arc<Context>,
    operation: Option<RootOperation>,
) -> Result<auth::webdav::Reply> {
    match operation {
        Some(RootOperation::Options) => {
            let mut r = response(200, Bytes::new());
            r.headers_mut()
                .insert("dav", http::HeaderValue::from_static("1, 2"));
            r.headers_mut().insert("allow", root_allow()?);
            Ok(r)
        }
        Some(RootOperation::PropFind) => {
            // Head admission already enforces finite Depth (0 or 1) for both
            // resource kinds. Only the catalog decides which shares are visible.
            let include_shares = request.headers().get("depth").is_some_and(|v| v == "1");
            let bytes = body::control(request.into_body()).await?;
            let selection = match PropertySelection::parse(&bytes) {
                Ok(selection) => selection,
                Err(status) => return Ok(response(status.as_u16(), Bytes::new())),
            };
            let shares = if include_shares {
                let files = state.files.clone();
                state.work(move || files.shares()).await?
            } else {
                Vec::new()
            };
            let collections = std::iter::once((String::new(), "Shares".into())).chain(
                shares
                    .into_iter()
                    .filter(|s| auth.permissions.allows(&s.id, "", "share"))
                    .map(|s| (s.id, s.name)),
            );
            Ok(selection.multistatus(collections))
        }
        None => Ok(response(405, "mount an individual share under /dav/SHARE/")),
    }
}

const DAV_NAMESPACE: &str = "DAV:";

#[derive(Clone, Copy)]
enum RootProperty {
    DisplayName,
    ResourceType,
}

// A virtual root and its catalog entries are collections, not mounted file
// metadata. Do not invent timestamps, etags, lock state or dead properties.
const ROOT_PROPERTIES: &[RootProperty] = &[RootProperty::DisplayName, RootProperty::ResourceType];

impl RootProperty {
    fn name(self) -> &'static str {
        match self {
            Self::DisplayName => "displayname",
            Self::ResourceType => "resourcetype",
        }
    }

    fn write(self, xml: &mut String, display_name: &str, values: bool) {
        let name = self.name();
        if values {
            xml.push_str(&format!("<D:{name}>"));
            match self {
                Self::DisplayName => xml.push_str(&model::encoding::xml_escape(display_name)),
                Self::ResourceType => xml.push_str("<D:collection/>"),
            }
            xml.push_str(&format!("</D:{name}>"));
        } else {
            xml.push_str(&format!("<D:{name}/>"));
        }
    }
}

struct PropertyName {
    local: String,
    prefix: Option<String>,
    namespace: Option<String>,
}

impl From<Element> for PropertyName {
    fn from(element: Element) -> Self {
        Self {
            local: element.name,
            prefix: element.prefix,
            namespace: element.namespace,
        }
    }
}

impl PropertyName {
    fn write_empty(&self, xml: &mut String) {
        // Names and prefixes have already been validated by the XML parser.
        // Re-declare only this property's namespace, never echo request content.
        xml.push('<');
        if let Some(prefix) = &self.prefix {
            xml.push_str(prefix);
            xml.push(':');
        }
        xml.push_str(&self.local);
        if let Some(namespace) = &self.namespace
            && self.prefix.as_deref() != Some("xml")
        {
            xml.push_str(" xmlns");
            if let Some(prefix) = &self.prefix {
                xml.push(':');
                xml.push_str(prefix);
            }
            xml.push_str("=\"");
            xml.push_str(&model::encoding::xml_escape_attr(namespace));
            xml.push('"');
        }
        xml.push_str("/>");
    }
}

struct PropertySelection {
    values: bool,
    found: Vec<RootProperty>,
    missing: Vec<PropertyName>,
}

impl PropertySelection {
    fn all(values: bool) -> Self {
        Self {
            values,
            found: ROOT_PROPERTIES.to_vec(),
            missing: Vec::new(),
        }
    }

    fn parse(bytes: &[u8]) -> std::result::Result<Self, StatusCode> {
        if bytes.is_empty() {
            return Ok(Self::all(true));
        }
        let config = ParserConfig::new().ignore_comments(false);
        check_xml_depth(bytes, &config)?;
        let root = Element::parse_all_with_config(bytes, config)
            .map_err(|_| StatusCode::BAD_REQUEST)?
            .into_iter()
            .find_map(element)
            .ok_or(StatusCode::BAD_REQUEST)?;
        if root.name != "propfind" || root.namespace.as_deref() != Some(DAV_NAMESPACE) {
            return Err(StatusCode::BAD_REQUEST);
        }
        // The pinned mounted dispatcher selects the first recognized child
        // by local name after validating the root QName.
        let selector = root
            .children
            .into_iter()
            .filter_map(element)
            .find(|child| matches!(child.name.as_str(), "allprop" | "propname" | "prop"))
            .ok_or(StatusCode::BAD_REQUEST)?;
        match selector.name.as_str() {
            "allprop" => Ok(Self::all(true)),
            "propname" => Ok(Self::all(false)),
            _ => {
                let mut selection = Self {
                    values: true,
                    found: Vec::new(),
                    missing: Vec::new(),
                };
                for prop in selector.children.into_iter().filter_map(element) {
                    let supported = ROOT_PROPERTIES.iter().copied().find(|p| {
                        prop.namespace.as_deref() == Some(DAV_NAMESPACE) && prop.name == p.name()
                    });
                    if let Some(property) = supported {
                        selection.found.push(property);
                    } else {
                        selection.missing.push(prop.into());
                    }
                }
                Ok(selection)
            }
        }
    }

    fn multistatus(
        self,
        collections: impl Iterator<Item = (String, String)>,
    ) -> auth::webdav::Reply {
        let mut xml = String::from(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?><D:multistatus xmlns:D=\"DAV:\">",
        );
        for (id, name) in collections {
            xml.push_str(&format!(
                "<D:response><D:href>/dav{}/</D:href>",
                path::url(&id).trim_end_matches('/')
            ));
            if !self.found.is_empty() {
                propstat(&mut xml, StatusCode::OK, |xml| {
                    for p in &self.found {
                        p.write(xml, &name, self.values);
                    }
                });
            }
            if !self.missing.is_empty() {
                propstat(&mut xml, StatusCode::NOT_FOUND, |xml| {
                    for p in &self.missing {
                        p.write_empty(xml);
                    }
                });
            }
            xml.push_str("</D:response>");
        }
        xml.push_str("</D:multistatus>");
        xml_response(StatusCode::MULTI_STATUS, xml)
    }
}

fn element(node: XMLNode) -> Option<Element> {
    match node {
        XMLNode::Element(element) => Some(element),
        _ => None,
    }
}

fn propstat(xml: &mut String, status: StatusCode, write_props: impl FnOnce(&mut String)) {
    xml.push_str("<D:propstat><D:prop>");
    write_props(xml);
    xml.push_str(&format!(
        "</D:prop><D:status>HTTP/1.1 {status}</D:status></D:propstat>"
    ));
}

fn xml_response(status: StatusCode, xml: impl Into<Bytes>) -> auth::webdav::Reply {
    let mut r = response(status.as_u16(), xml);
    r.headers_mut().insert(
        "content-type",
        http::HeaderValue::from_static("application/xml; charset=utf-8"),
    );
    r
}

// Match the pinned mounted parser's nesting bound before xmltree recurses.
// xmltree re-exports the streaming reader configuration, but not its event
// enum. Obtain the two tag discriminants from a known document, avoiding a
// separate lexical XML scanner or another dependency just to classify events.
fn check_xml_depth(bytes: &[u8], config: &ParserConfig) -> std::result::Result<(), StatusCode> {
    const MAX_XML_DEPTH: usize = 64;
    let mut sample = config
        .clone()
        .create_reader(b"<tag/>".as_slice())
        .into_iter();
    let (Some(Ok(start)), Some(Ok(end))) = (sample.nth(1), sample.next()) else {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let start = std::mem::discriminant(&start);
    let end = std::mem::discriminant(&end);
    if start == end {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    }
    let mut depth = 0usize;
    for event in config.clone().create_reader(bytes) {
        let tag = std::mem::discriminant(&event.map_err(|_| StatusCode::BAD_REQUEST)?);
        if tag == start {
            depth += 1;
            if depth > MAX_XML_DEPTH {
                return Err(StatusCode::BAD_REQUEST);
            }
        } else if tag == end {
            depth = depth.checked_sub(1).ok_or(StatusCode::BAD_REQUEST)?;
        }
    }
    if depth != 0 {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::Error;
    use std::collections::{BTreeMap, BTreeSet};
    use tokio::sync::Semaphore;

    struct StaticPermissions {
        allowed: BTreeSet<(String, String, String)>,
        subtrees: BTreeSet<(String, String, String)>,
    }

    impl auth::webdav::Permissions for StaticPermissions {
        fn allows(&self, share: &str, path: &str, action: &str) -> bool {
            self.allowed
                .contains(&(share.into(), path.into(), action.into()))
        }

        fn subtree(&self, share: &str, path: &str, actions: &[&str]) -> bool {
            actions.iter().all(|action| {
                self.subtrees
                    .contains(&(share.into(), path.into(), (*action).into()))
            })
        }
    }

    fn context(allowed: &[(&str, &str, &str)], subtrees: &[(&str, &str, &str)]) -> Context {
        let sem = Arc::new(Semaphore::new(1));
        Context {
            owner: "tester".into(),
            origin: "http://127.0.0.1".into(),
            permissions: Arc::new(StaticPermissions {
                allowed: allowed
                    .iter()
                    .map(|(s, p, a)| ((*s).into(), (*p).into(), (*a).into()))
                    .collect(),
                subtrees: subtrees
                    .iter()
                    .map(|(s, p, a)| ((*s).into(), (*p).into(), (*a).into()))
                    .collect(),
            }),
            admission: sem.try_acquire_owned().unwrap(),
        }
    }

    fn node(kind: &str) -> Node {
        Node {
            name: "secret.txt".into(),
            kind: kind.into(),
            size: 10,
            modified_unix_seconds: 1,
            mode: 0o644,
            uid: 0,
            gid: 0,
            version: "v1".into(),
        }
    }

    #[test]
    fn move_file_requires_source_read_and_delete() {
        let headers = http::HeaderMap::new();
        let file = node("file");

        let delete_only = context(&[("s1", "private/secret.txt", "delete")], &[]);
        let denied = authorize_source_request(
            &delete_only,
            "s1",
            "private/secret.txt",
            DavMethod::Move,
            Some(&file),
            &headers,
        );
        assert_eq!(denied.unwrap().status(), http::StatusCode::FORBIDDEN);

        let read_only = context(&[("s1", "private/secret.txt", "get")], &[]);
        let denied = authorize_source_request(
            &read_only,
            "s1",
            "private/secret.txt",
            DavMethod::Move,
            Some(&file),
            &headers,
        );
        assert_eq!(denied.unwrap().status(), http::StatusCode::FORBIDDEN);

        let read_and_delete = context(
            &[
                ("s1", "private/secret.txt", "get"),
                ("s1", "private/secret.txt", "delete"),
            ],
            &[],
        );
        assert!(
            authorize_source_request(
                &read_and_delete,
                "s1",
                "private/secret.txt",
                DavMethod::Move,
                Some(&file),
                &headers,
            )
            .is_none()
        );
    }

    #[test]
    fn move_directory_requires_subtree_read_list_and_delete() {
        let headers = http::HeaderMap::new();
        let dir = node("directory");

        let missing_subtree_read = context(
            &[("s1", "private", "get"), ("s1", "private", "delete")],
            &[("s1", "private", "delete"), ("s1", "private", "list")],
        );
        let denied = authorize_source_request(
            &missing_subtree_read,
            "s1",
            "private",
            DavMethod::Move,
            Some(&dir),
            &headers,
        );
        assert_eq!(denied.unwrap().status(), http::StatusCode::FORBIDDEN);

        let full_subtree = context(
            &[("s1", "private", "get"), ("s1", "private", "delete")],
            &[
                ("s1", "private", "get"),
                ("s1", "private", "list"),
                ("s1", "private", "delete"),
            ],
        );
        assert!(
            authorize_source_request(
                &full_subtree,
                "s1",
                "private",
                DavMethod::Move,
                Some(&dir),
                &headers,
            )
            .is_none()
        );
    }

    struct StubStorage {
        shares: Result<Vec<auth::user::storage::Share>>,
    }

    impl auth::user::storage::Storage for StubStorage {
        fn share(&self, id: &str) -> Result<Arc<auth::user::storage::Share>> {
            self.shares
                .as_ref()
                .map_err(Error::duplicate)?
                .iter()
                .find(|s| s.id == id)
                .cloned()
                .map(Arc::new)
                .ok_or(Error::NotFound)
        }
        fn shares(&self) -> Result<Vec<auth::user::storage::Share>> {
            self.shares.as_ref().cloned().map_err(Error::duplicate)
        }
        fn list(
            &self,
            _: &str,
            path: &str,
            _: Option<&str>,
            _: usize,
        ) -> Result<auth::user::storage::Directory> {
            if path != "directory" {
                return Err(Error::NotFound);
            }
            Ok(auth::user::storage::Directory {
                version: "v1".into(),
                entries: vec![Node {
                    name: "child".into(),
                    ..node("directory")
                }],
                next_cursor: None,
            })
        }
        fn stat(&self, _: &str, path: &str) -> Result<Node> {
            match path {
                "file" => Ok(node("file")),
                "directory" => Ok(node("directory")),
                _ => Err(Error::NotFound),
            }
        }
        fn download(&self, _: &str, _: &str, _: &str, _: &mut dyn std::io::Write) -> Result<()> {
            Err(Error::NotFound)
        }
        fn upload(&self, _: &str, _: &str, _: &mut dyn std::io::Read) -> Result<Node> {
            Err(Error::NotFound)
        }
        fn replace(
            &self,
            _: &str,
            _: &str,
            _: &str,
            _: &mut dyn std::io::Read,
            _: &str,
        ) -> Result<Node> {
            Err(Error::NotFound)
        }
        fn mkdir(&self, _: &str, _: &str) -> Result<()> {
            Err(Error::NotFound)
        }
        fn delete(&self, _: &str, _: &str, _: &str) -> Result<()> {
            Err(Error::NotFound)
        }
        fn copy(
            &self,
            _: &str,
            _: &str,
            _: &str,
            _: &str,
            _: &str,
            _: &std::sync::atomic::AtomicBool,
        ) -> Result<Node> {
            Err(Error::NotFound)
        }
        fn move_item(
            &self,
            _: &str,
            _: &str,
            _: &str,
            _: &str,
            _: &str,
            _: &std::sync::atomic::AtomicBool,
        ) -> Result<auth::user::storage::MoveOutcome> {
            Err(Error::NotFound)
        }
    }

    struct MemIo {
        input: Vec<u8>,
        pos: usize,
        output: Vec<u8>,
    }

    impl hyper::rt::Read for MemIo {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            mut buf: hyper::rt::ReadBufCursor<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            let remaining = &self.input[self.pos..];
            if remaining.is_empty() {
                return std::task::Poll::Pending;
            }
            let count = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..count]);
            self.pos += count;
            std::task::Poll::Ready(Ok(()))
        }
    }

    impl hyper::rt::Write for MemIo {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            self.output.extend_from_slice(buf);
            std::task::Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    async fn run_handle(
        storage: StubStorage,
        raw_request: &str,
        allowed: &[(&str, &str, &str)],
    ) -> Result<auth::webdav::Reply> {
        let gw = test_gateway(Arc::new(storage));
        run_gateway_handle(&gw, raw_request, allowed).await
    }

    fn test_gateway(storage: Arc<dyn auth::user::storage::Storage>) -> crate::Gateway {
        let mem = Arc::new(contracts::test_support::MemTable::default());
        let tables = contracts::table::PlatformTableClient::new(Arc::clone(&mem) as _, mem);
        crate::Gateway::new(storage, tables, crate::Config::default()).unwrap()
    }

    async fn run_gateway_handle(
        gw: &crate::Gateway,
        raw_request: &str,
        allowed: &[(&str, &str, &str)],
    ) -> Result<auth::webdav::Reply> {
        let state = Arc::clone(&gw.0);
        let outcome = Arc::new(parking_lot::Mutex::new(None));
        let out_slot = Arc::clone(&outcome);
        let allowed_owned: Vec<(String, String, String)> = allowed
            .iter()
            .map(|(s, p, a)| ((*s).into(), (*p).into(), (*a).into()))
            .collect();
        let io = MemIo {
            input: raw_request.as_bytes().to_vec(),
            pos: 0,
            output: Vec::new(),
        };
        let service = hyper::service::service_fn(move |req: Request<Incoming>| {
            let state = Arc::clone(&state);
            let out_slot = Arc::clone(&out_slot);
            let allowed_refs: Vec<(&str, &str, &str)> = allowed_owned
                .iter()
                .map(|(s, p, a)| (s.as_str(), p.as_str(), a.as_str()))
                .collect();
            let ctx = context(&allowed_refs, &[]);
            async move {
                let res = super::super::handle(state, req, ctx).await;
                *out_slot.lock() = Some(res);
                Ok::<_, std::convert::Infallible>(response(200, Bytes::new()))
            }
        });
        hyper::server::conn::http1::Builder::new()
            .serve_connection(io, service)
            .await
            .expect("serve_connection should succeed");
        outcome
            .lock()
            .take()
            .expect("handler should be invoked once")
    }

    #[tokio::test]
    async fn virtual_root_only_admits_options_and_propfind() {
        use http_body_util::BodyExt;

        let unavailable = || StubStorage {
            shares: Err(Error::backend_message("catalog down")),
        };
        let options = run_handle(
            unavailable(),
            "OPTIONS /dav HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            &[],
        )
        .await
        .unwrap();
        assert_eq!(options.status(), http::StatusCode::OK);
        assert_eq!(options.headers()["allow"], "OPTIONS, PROPFIND");
        assert_eq!(options.headers()["dav"], "1, 2");

        let propfind = run_handle(
            unavailable(),
            "PROPFIND /dav HTTP/1.1\r\nHost: localhost\r\nDepth: 0\r\nConnection: close\r\n\r\n",
            &[],
        )
        .await
        .unwrap();
        assert_eq!(propfind.status(), http::StatusCode::MULTI_STATUS);

        for descriptor in super::super::METHOD_DESCRIPTORS
            .iter()
            .filter(|descriptor| descriptor.root.is_none())
        {
            let raw = format!(
                "{} /dav HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                descriptor.name
            );
            let reply = run_handle(unavailable(), &raw, &[]).await.unwrap();
            assert_eq!(
                reply.status(),
                http::StatusCode::METHOD_NOT_ALLOWED,
                "{}",
                descriptor.name
            );
            assert!(!reply.headers().contains_key("allow"));
            assert_eq!(
                reply
                    .into_body()
                    .collect()
                    .await
                    .unwrap()
                    .to_bytes()
                    .as_ref(),
                b"mount an individual share under /dav/SHARE/"
            );
        }
        for path in ["/dav", "/dav/docs/file"] {
            let raw =
                format!("PATCH {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            let reply = run_handle(unavailable(), &raw, &[]).await.unwrap();
            assert_eq!(reply.status(), http::StatusCode::METHOD_NOT_ALLOWED);
            assert!(!reply.headers().contains_key("allow"));
            assert_eq!(
                reply
                    .into_body()
                    .collect()
                    .await
                    .unwrap()
                    .to_bytes()
                    .as_ref(),
                b"unsupported DAV method"
            );
        }
    }

    #[test]
    fn head_validation_retains_query_precedence_and_finite_depth() {
        let query = Request::builder()
            .method("PATCH")
            .uri("/dav?x=1")
            .body(())
            .unwrap();
        let HeadValidation::Reject(reply) = validate_request_head(&query) else {
            panic!("query should be rejected before method admission");
        };
        assert_eq!(reply.status(), http::StatusCode::BAD_REQUEST);

        for depth in [None, Some("infinity"), Some("2"), Some("")] {
            let mut request = Request::builder().method("PROPFIND").uri("/dav/docs");
            if let Some(depth) = depth {
                request = request.header("depth", depth);
            }
            let HeadValidation::Reject(reply) = validate_request_head(&request.body(()).unwrap())
            else {
                panic!("invalid depth {depth:?} was admitted");
            };
            assert_eq!(reply.status(), http::StatusCode::FORBIDDEN);
            assert_eq!(
                reply.headers()["content-type"],
                "application/xml; charset=utf-8"
            );
        }
        for depth in ["0", "1"] {
            let request = Request::builder()
                .method("PROPFIND")
                .uri("/dav/docs")
                .header("depth", depth)
                .body(())
                .unwrap();
            assert!(matches!(
                validate_request_head(&request),
                HeadValidation::Admit(_)
            ));
        }
    }

    #[tokio::test]
    async fn mounted_options_allow_remains_resource_specific() {
        // The upstream DAV handler filters its registered methods according to
        // resource kind; do not replace that behavior with a static Allow.
        let storage = || StubStorage {
            shares: Ok(vec![auth::user::storage::Share {
                id: "docs".into(),
                name: "Docs".into(),
                host: "localhost".into(),
                port: 2049,
                read_only: false,
                export_path: "/docs".into(),
            }]),
        };
        let allowed = [
            ("docs", "", "share"),
            ("docs", "file", "share"),
            ("docs", "file", "get"),
            ("docs", "directory", "share"),
            ("docs", "directory", "get"),
            ("docs", "missing", "share"),
        ];
        for (path, expected) in [
            (
                "file",
                "HEAD,GET,PUT,OPTIONS,PROPFIND,COPY,MOVE,DELETE,LOCK,UNLOCK",
            ),
            ("directory", "OPTIONS,PROPFIND,COPY,MOVE,DELETE,LOCK,UNLOCK"),
            ("missing", "OPTIONS,MKCOL,PUT,LOCK"),
        ] {
            let raw = format!(
                "OPTIONS /dav/docs/{path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            );
            let reply = run_handle(storage(), &raw, &allowed).await.unwrap();
            assert_eq!(reply.status(), http::StatusCode::OK, "{path}");
            assert_eq!(reply.headers()["allow"], expected, "{path}");
            for name in reply.headers()["allow"].to_str().unwrap().split(',') {
                let method = http::Method::from_bytes(name.as_bytes()).unwrap();
                let descriptor = MethodDescriptor::lookup(&method).unwrap();
                assert!(super::super::mounted_methods().contains(descriptor.dav));
            }
        }
    }

    type QName = (&'static str, &'static str);
    type PropertyGroups = BTreeMap<u16, BTreeSet<(String, String)>>;

    // Pin the capability difference independently of ROOT_PROPERTIES and the
    // dependency implementation. All mounted resources in this fixture are
    // read-only directories without dead properties or quota information.
    // Columns: QName, virtual root, mounted allprop, mounted propname/named.
    const CAPABILITIES: &[(QName, bool, bool, bool)] = &[
        (("DAV:", "displayname"), true, false, false),
        (("DAV:", "resourcetype"), true, true, true),
        (("DAV:", "getcontenttype"), false, true, true),
        (("DAV:", "getetag"), false, true, true),
        (("DAV:", "getlastmodified"), false, true, true),
        (("DAV:", "lockdiscovery"), false, true, true),
        (("DAV:", "supportedlock"), false, true, true),
        (("DAV:", "supported-privilege-set"), false, false, true),
        (
            ("http://apache.org/dav/props/", "executable"),
            false,
            false,
            true,
        ),
    ];

    #[derive(Clone, Copy)]
    enum ExpectedSelection<'a> {
        All,
        Names,
        Named(&'a [QName]),
        Error(u16),
    }

    fn expected_groups(expected: ExpectedSelection<'_>, virtual_root: bool) -> PropertyGroups {
        let mut groups = PropertyGroups::new();
        let mut add = |status, (namespace, local): QName| {
            groups
                .entry(status)
                .or_default()
                .insert((namespace.into(), local.into()));
        };
        match expected {
            ExpectedSelection::All | ExpectedSelection::Names => {
                for &(name, root, all, named) in CAPABILITIES {
                    let supported = if virtual_root {
                        root
                    } else if matches!(expected, ExpectedSelection::All) {
                        all
                    } else {
                        named
                    };
                    if supported {
                        add(200, name);
                    }
                }
            }
            ExpectedSelection::Named(names) => {
                for &name in names {
                    let supported = CAPABILITIES.iter().any(|&(qname, root, _, named)| {
                        name == qname && if virtual_root { root } else { named }
                    });
                    add(if supported { 200 } else { 404 }, name);
                }
            }
            ExpectedSelection::Error(_) => {}
        }
        groups
    }

    fn named_body(names: &[QName]) -> String {
        let mut body = String::from(r#"<D:propfind xmlns:D="DAV:"><D:prop>"#);
        for &(namespace, local) in names {
            if namespace.is_empty() {
                body.push_str(&format!("<{local}/>"));
            } else {
                body.push_str(&format!(r#"<P:{local} xmlns:P="{namespace}"/>"#));
            }
        }
        body.push_str("</D:prop></D:propfind>");
        body
    }

    fn response_groups(resource: &Element) -> PropertyGroups {
        let mut groups = PropertyGroups::new();
        for stat in resource.children.iter().filter_map(XMLNode::as_element) {
            if stat.name != "propstat" {
                continue;
            }
            let status = stat.get_child("status").unwrap().get_text().unwrap();
            let code = status.split_whitespace().nth(1).unwrap().parse().unwrap();
            let names = stat
                .get_child("prop")
                .unwrap()
                .children
                .iter()
                .filter_map(XMLNode::as_element)
                .map(|p| (p.namespace.clone().unwrap_or_default(), p.name.clone()))
                .collect();
            assert!(groups.insert(code, names).is_none(), "duplicate propstat");
        }
        groups
    }

    fn parity_storage() -> StubStorage {
        let share = |id: &str, name: &str| auth::user::storage::Share {
            id: id.into(),
            name: name.into(),
            host: "localhost".into(),
            port: 2049,
            read_only: true,
            export_path: format!("/{id}"),
        };
        StubStorage {
            shares: Ok(vec![
                share("docs", "Docs & Notes"),
                share("hidden", "Hidden"),
            ]),
        }
    }

    async fn parity_reply(path: &str, depth: Option<&str>, body: &str) -> (u16, Bytes) {
        use http_body_util::BodyExt;
        let mut request = format!(
            "PROPFIND {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: {}\r\n",
            body.len()
        );
        if let Some(depth) = depth {
            request.push_str(&format!("Depth: {depth}\r\n"));
        }
        request.push_str("\r\n");
        request.push_str(body);
        let allowed = [
            ("docs", "", "share"),
            ("docs", "directory/", "list"),
            ("docs", "directory", "get"),
            ("docs", "directory/child/", "list"),
            ("docs", "directory/child", "get"),
        ];
        match run_handle(parity_storage(), &request, &allowed).await {
            Ok(reply) => (
                reply.status().as_u16(),
                reply.into_body().collect().await.unwrap().to_bytes(),
            ),
            // This is the same external status authority used by the gateway
            // for body-boundary failures before the DAV dispatcher runs.
            Err(error) => (error.http_status(), Bytes::new()),
        }
    }

    #[tokio::test]
    async fn virtual_root_propfind_selection_parity() {
        use ExpectedSelection::*;
        let allprop = r#"<D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>"#;
        let propname = r#"<propfind xmlns="DAV:"><propname/></propfind>"#;
        let common = [("DAV:", "resourcetype")];
        let unknown = [
            ("DAV:", "unknown"),
            ("urn:test", "displayname"),
            ("", "unknown"),
        ];
        let mut mixed: Vec<QName> = CAPABILITIES.iter().map(|&(name, ..)| name).collect();
        mixed.extend(unknown);
        let at_limit = format!(
            "{allprop}{}",
            " ".repeat(body::CONTROL_BODY_LIMIT - allprop.len())
        );
        let oversized = format!("{at_limit} ");
        let nested_body = |depth: usize| {
            format!(
                r#"<D:propfind xmlns:D="DAV:"><D:prop>{}{}</D:prop></D:propfind>"#,
                "<D:unknown>".repeat(depth - 2),
                "</D:unknown>".repeat(depth - 2),
            )
        };
        let nested_unknown = [("DAV:", "unknown")];
        let cases = [
            ("empty", String::new(), All),
            ("allprop", allprop.into(), All),
            ("propname", propname.into(), Names),
            ("named common", named_body(&common), Named(&common)),
            ("named unknown", named_body(&unknown), Named(&unknown)),
            ("named mixed", named_body(&mixed), Named(&mixed)),
            ("named empty", named_body(&[]), Named(&[])),
            ("at control body limit", at_limit, All),
            ("oversized", oversized, Error(400)),
            (
                "at XML nesting limit",
                nested_body(64),
                Named(&nested_unknown),
            ),
            ("above XML nesting limit", nested_body(65), Error(400)),
            (
                "malformed",
                r#"<D:propfind xmlns:D="DAV:"><D:prop>"#.into(),
                Error(400),
            ),
            (
                "wrong XML root",
                r#"<propfind xmlns="urn:test"><allprop/></propfind>"#.into(),
                Error(400),
            ),
            (
                "missing selection",
                r#"<propfind xmlns="DAV:"/>"#.into(),
                Error(400),
            ),
            (
                "doctype",
                format!("<!DOCTYPE propfind>{allprop}"),
                Error(400),
            ),
        ];
        for depth in ["0", "1"] {
            for (label, body, expected) in &cases {
                let mut kind_groups = Vec::new();
                let mut statuses = Vec::new();
                for (path, virtual_root, hrefs) in [
                    ("/dav", true, ["/dav/", "/dav/docs/"]),
                    (
                        "/dav/docs/directory/",
                        false,
                        ["/dav/docs/directory/", "/dav/docs/directory/child/"],
                    ),
                ] {
                    let (status, bytes) = parity_reply(path, Some(depth), body).await;
                    statuses.push(status);
                    let context = format!("{label}, Depth {depth}, {path}");
                    if let Error(expected_status) = expected {
                        assert_eq!(status, *expected_status, "{context}");
                        continue;
                    }
                    assert_eq!(status, 207, "{context}");
                    let multistatus = Element::parse(bytes.as_ref()).unwrap();
                    assert_eq!(multistatus.name, "multistatus", "{context}");
                    assert_eq!(multistatus.namespace.as_deref(), Some("DAV:"), "{context}");
                    let resources: Vec<_> = multistatus
                        .children
                        .iter()
                        .filter_map(XMLNode::as_element)
                        .collect();
                    let count = if depth == "0" { 1 } else { 2 };
                    assert_eq!(resources.len(), count, "{context}");
                    let expected_groups = expected_groups(*expected, virtual_root);
                    for (resource, href) in resources.into_iter().zip(hrefs) {
                        assert_eq!(resource.name, "response", "{context}");
                        assert_eq!(
                            resource.get_child("href").unwrap().get_text().unwrap(),
                            href,
                            "{context}"
                        );
                        let groups = response_groups(resource);
                        assert_eq!(groups, expected_groups, "{context}, {href}");
                        if virtual_root {
                            let dav_props = resource
                                .children
                                .iter()
                                .filter_map(XMLNode::as_element)
                                .filter_map(|stat| stat.get_child("prop"))
                                .flat_map(|prop| {
                                    prop.children.iter().filter_map(XMLNode::as_element)
                                });
                            for prop in dav_props {
                                if matches!(expected, Names) {
                                    assert!(
                                        prop.children.is_empty(),
                                        "{context}: propname must not return values"
                                    );
                                } else if prop.namespace.as_deref() == Some("DAV:")
                                    && prop.name == "displayname"
                                {
                                    let displayname = if href == "/dav/" {
                                        "Shares"
                                    } else {
                                        "Docs & Notes"
                                    };
                                    assert_eq!(prop.get_text().unwrap(), displayname, "{context}");
                                } else if prop.namespace.as_deref() == Some("DAV:")
                                    && prop.name == "resourcetype"
                                {
                                    assert!(prop.get_child("collection").is_some(), "{context}");
                                }
                            }
                        }
                    }
                    kind_groups.push(expected_groups.keys().copied().collect::<Vec<_>>());
                }
                assert_eq!(statuses[0], statuses[1], "{label}, Depth {depth}");
                if !matches!(expected, Error(_)) {
                    assert_eq!(kind_groups[0], kind_groups[1], "{label}, Depth {depth}");
                }
            }
        }
        for depth in [None, Some("infinity"), Some("2")] {
            let root = parity_reply("/dav", depth, allprop).await;
            let mounted = parity_reply("/dav/docs/directory/", depth, allprop).await;
            assert_eq!(root.0, 403);
            assert_eq!(mounted, root);
        }
    }

    #[tokio::test]
    async fn webdav_share_discovery_distinguishes_backend_failure_from_empty_and_missing() {
        let root_req =
            "PROPFIND /dav HTTP/1.1\r\nHost: localhost\r\nDepth: 1\r\nConnection: close\r\n\r\n";
        let empty_root = run_handle(StubStorage { shares: Ok(vec![]) }, root_req, &[])
            .await
            .unwrap();
        assert_eq!(empty_root.status(), http::StatusCode::MULTI_STATUS);

        let failed_root = run_handle(
            StubStorage {
                shares: Err(Error::backend_message("catalog down")),
            },
            root_req,
            &[],
        )
        .await;
        assert!(matches!(failed_root, Err(Error::Backend(_))));

        let share_req = "PROPFIND /dav/docs/ HTTP/1.1\r\nHost: localhost\r\nDepth: 1\r\nConnection: close\r\n\r\n";
        let missing_share = run_handle(
            StubStorage { shares: Ok(vec![]) },
            share_req,
            &[("docs", "", "share")],
        )
        .await;
        assert!(matches!(missing_share, Err(Error::NotFound)));

        let failed_share = run_handle(
            StubStorage {
                shares: Err(Error::backend_message("catalog down")),
            },
            share_req,
            &[("docs", "", "share")],
        )
        .await;
        assert!(matches!(failed_share, Err(Error::Backend(_))));
    }

    struct CatalogProbe {
        reactor: std::thread::ThreadId,
        calls: std::sync::atomic::AtomicUsize,
        materializations: std::sync::atomic::AtomicUsize,
        entered: parking_lot::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
        release: parking_lot::Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    }

    impl contracts::containers::Directory for CatalogProbe {
        fn containers(
            &self,
            kind: contracts::containers::Kind,
        ) -> Result<Vec<contracts::containers::Container>> {
            use contracts::containers::{Container, Kind};
            use std::sync::atomic::Ordering;
            assert_ne!(std::thread::current().id(), self.reactor);
            assert_eq!(kind, Kind::Share);
            self.calls.fetch_add(1, Ordering::SeqCst);
            if let Some(entered) = self.entered.lock().take() {
                entered.send(()).unwrap();
                self.release
                    .lock()
                    .take()
                    .unwrap()
                    .recv_timeout(std::time::Duration::from_secs(10))
                    .expect("catalog RPC should be released by the reactor");
            }
            Ok((0..512)
                .map(|slot| Container {
                    kind,
                    name: format!("s{slot}"),
                    id: format!("share-s{slot}"),
                    dataset: u64::from(slot) + 1,
                    revision: 1,
                    slot,
                    read_only: true,
                    creation_token: None,
                })
                .collect())
        }

        fn create(
            &self,
            _: contracts::containers::Create,
        ) -> Result<contracts::containers::Container> {
            Err(Error::Unauthorized)
        }

        fn delete(&self, _: contracts::containers::Kind, _: &str, _: u64) -> Result<()> {
            Err(Error::Unauthorized)
        }

        fn enter(&self, _: model::DatasetId) -> Result<Box<dyn Send + Sync>> {
            panic!("read-only admission must not acquire a file lease");
        }
    }

    struct ProbePolicy(Arc<CatalogProbe>);

    impl auth::user::remote_files::RemoteFilesPolicy for ProbePolicy {
        fn is_share_read_only(&self, share: &contracts::containers::Container) -> bool {
            use std::sync::atomic::Ordering;
            assert_ne!(std::thread::current().id(), self.0.reactor);
            self.0.materializations.fetch_add(1, Ordering::SeqCst);
            share.read_only
        }
    }

    #[tokio::test]
    async fn catalog_discovery_uses_bounded_workers_and_only_materializes_requested_shares() {
        use auth::user::remote_files::RemoteFilesStorage;
        use http_body_util::BodyExt;
        use std::{sync::atomic::Ordering, time::Duration};

        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let probe = Arc::new(CatalogProbe {
            reactor: std::thread::current().id(),
            calls: 0.into(),
            materializations: 0.into(),
            entered: parking_lot::Mutex::new(Some(entered_tx)),
            release: parking_lot::Mutex::new(Some(release_rx)),
        });
        let storage = RemoteFilesStorage::with_policy(
            probe.clone(),
            Arc::new(|_| panic!("metadata-only admission must not open a file port")),
            "localhost".into(),
            2049,
            ProbePolicy(probe.clone()),
        );
        let gw = test_gateway(Arc::new(storage));
        let root =
            "PROPFIND /dav HTTP/1.1\r\nHost: localhost\r\nDepth: 0\r\nConnection: close\r\n\r\n";
        let write = "PUT /dav/share-s511/file HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let allowed = [("share-s511", "", "share"), ("share-s511", "file", "put")];

        let depth_zero = run_gateway_handle(&gw, root, &allowed).await.unwrap();
        assert_eq!(depth_zero.status(), StatusCode::MULTI_STATUS);
        let denied = run_gateway_handle(&gw, write, &[]).await.unwrap();
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        assert_eq!(probe.calls.load(Ordering::SeqCst), 0);
        assert_eq!(probe.materializations.load(Ordering::SeqCst), 0);

        let first = run_gateway_handle(&gw, write, &allowed);
        let follower = async {
            tokio::time::timeout(Duration::from_secs(5), entered_rx)
                .await
                .expect("cold catalog RPC should start")
                .expect("cold catalog RPC started");
            let second = run_gateway_handle(&gw, write, &allowed);
            let release = async {
                // With the RPC held, the follower must acquire the second
                // worker permit before it can wait for the single flight.
                // The timeout is only a deadlock guard, not a timing budget.
                tokio::time::timeout(Duration::from_secs(5), async {
                    while gw.0.workers.available_permits() != 0 {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .expect("both catalog requests should occupy the worker lane");
                assert_eq!(probe.calls.load(Ordering::SeqCst), 1);
                assert_eq!(probe.materializations.load(Ordering::SeqCst), 0);
                release_tx.send(()).unwrap();
            };
            let (second, ()) = tokio::join!(second, release);
            second
        };
        let (first, second) = tokio::join!(first, follower);
        let warm = run_gateway_handle(&gw, write, &allowed).await;
        for result in [first, second, warm] {
            let reply = result.unwrap();
            assert_eq!(reply.status(), StatusCode::FORBIDDEN);
            assert_eq!(
                reply.into_body().collect().await.unwrap().to_bytes(),
                Bytes::from_static(b"read-only share")
            );
        }
        assert_eq!(probe.calls.load(Ordering::SeqCst), 1);
        assert_eq!(probe.materializations.load(Ordering::SeqCst), 3);

        let depth_one = root.replace("Depth: 0", "Depth: 1");
        let reply = run_gateway_handle(&gw, &depth_one, &allowed).await.unwrap();
        assert_eq!(reply.status(), StatusCode::MULTI_STATUS);
        let xml = reply.into_body().collect().await.unwrap().to_bytes();
        let xml = Element::parse(xml.as_ref()).unwrap();
        let hrefs: Vec<_> = xml
            .children
            .iter()
            .filter_map(XMLNode::as_element)
            .map(|response| response.get_child("href").unwrap().get_text().unwrap())
            .collect();
        assert_eq!(hrefs, ["/dav/", "/dav/share-s511/"]);
        assert_eq!(probe.calls.load(Ordering::SeqCst), 1);
        assert_eq!(probe.materializations.load(Ordering::SeqCst), 3 + 512);
    }

    mod dead_properties {
        use super::*;
        use auth::user::remote_files::RemoteFilesStorage;
        use contracts::{
            FileProperty,
            containers::{Container, Create, Directory, Kind},
            files::{
                EntryCondition, FilesError, FilesHandlePort, FilesNamespaceReadPort,
                FilesNamespaceWritePort, FilesPropertyPort, FilesReadIoPort, FilesResult,
                FilesTreePort, FilesWriteIoPort, PropertyChange, ROOT_INODE,
            },
            test_support::MemFiles,
        };
        use http_body_util::BodyExt;
        use parking_lot::Mutex;
        use std::sync::atomic::{AtomicBool, Ordering};

        struct Catalog;

        impl Directory for Catalog {
            fn containers(&self, kind: Kind) -> Result<Vec<Container>> {
                Ok(if kind == Kind::Share {
                    vec![Container {
                        kind,
                        id: "docs".into(),
                        name: "Docs".into(),
                        dataset: 30,
                        revision: 1,
                        slot: 1,
                        read_only: false,
                        creation_token: None,
                    }]
                } else {
                    Vec::new()
                })
            }

            fn enter(&self, _: model::DatasetId) -> Result<Box<dyn Send + Sync>> {
                Ok(Box::new(()))
            }

            fn create(&self, _: Create) -> Result<Container> {
                Err(Error::Unauthorized)
            }

            fn delete(&self, _: Kind, _: &str, _: u64) -> Result<()> {
                Err(Error::Unauthorized)
            }
        }

        struct CountingFiles {
            inner: MemFiles,
            reads: Mutex<BTreeMap<u64, usize>>,
            fail_next: AtomicBool,
        }

        impl FilesNamespaceReadPort for CountingFiles {
            contracts::delegate_files_namespace_read_port!(self => self.inner; all);
        }

        impl FilesNamespaceWritePort for CountingFiles {
            contracts::delegate_files_namespace_write_port!(self => self.inner; all);
        }

        impl FilesHandlePort for CountingFiles {
            contracts::delegate_files_handle_port!(self => self.inner; all);
        }

        impl FilesReadIoPort for CountingFiles {
            contracts::delegate_files_read_io_port!(self => self.inner; all);
        }

        impl FilesWriteIoPort for CountingFiles {
            contracts::delegate_files_write_io_port!(self => self.inner; all);
        }

        impl FilesTreePort for CountingFiles {
            contracts::delegate_files_tree_port!(self => self.inner; all);
        }

        impl FilesPropertyPort for CountingFiles {
            fn properties_get(&self, inode: u64) -> FilesResult<Vec<FileProperty>> {
                *self.reads.lock().entry(inode).or_default() += 1;
                if self.fail_next.swap(false, Ordering::SeqCst) {
                    return Err(FilesError::io("injected property read failure"));
                }
                self.inner.properties_get(inode)
            }

            contracts::delegate_files_property_port!(
                self => self.inner; properties_patch, metadata_for_version
            );
        }

        fn fixture() -> (crate::Gateway, Arc<CountingFiles>) {
            let files = Arc::new(CountingFiles {
                inner: MemFiles::new(30),
                reads: Mutex::new(BTreeMap::new()),
                fail_next: AtomicBool::new(false),
            });
            let port = files.clone();
            let gateway = test_gateway(Arc::new(RemoteFilesStorage::new(
                Arc::new(Catalog),
                Arc::new(move |_| port.clone()),
                "localhost".into(),
                2049,
                false,
            )));
            (gateway, files)
        }

        impl CountingFiles {
            fn assert_reads(&self, inodes: impl IntoIterator<Item = u64>) {
                let expected = inodes.into_iter().map(|inode| (inode, 1)).collect();
                assert_eq!(std::mem::take(&mut *self.reads.lock()), expected);
            }

            fn seed_properties(&self, parent: u64, name: &str, props: &[(&str, &str, &str)]) {
                let changes = props
                    .iter()
                    .map(|&(namespace, name, value)| PropertyChange {
                        set: true,
                        property: FileProperty {
                            namespace: namespace.into(),
                            name: name.into(),
                            value: if namespace.is_empty() {
                                format!("<{name}>{value}</{name}>").into_bytes()
                            } else {
                                format!(r#"<P:{name} xmlns:P="{namespace}">{value}</P:{name}>"#)
                                    .into_bytes()
                            },
                        },
                    })
                    .collect::<Vec<_>>();
                self.inner
                    .properties_patch(parent, name, EntryCondition::Any, &changes)
                    .unwrap();
            }
        }

        const FILE_ACCESS: &[(&str, &str, &str)] = &[
            ("docs", "", "share"),
            ("docs", "file", "get"),
            ("docs", "file", "put"),
        ];

        async fn send(
            gateway: &crate::Gateway,
            method: &str,
            path: &str,
            depth: &str,
            body: &str,
            access: &[(&str, &str, &str)],
        ) -> auth::webdav::Reply {
            let raw = format!(
                "{method} /dav/docs/{path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nDepth: {depth}\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            run_gateway_handle(gateway, &raw, access).await.unwrap()
        }

        async fn multistatus(reply: auth::webdav::Reply) -> Element {
            assert_eq!(reply.status(), StatusCode::MULTI_STATUS);
            let body = reply.into_body().collect().await.unwrap().to_bytes();
            Element::parse(body.as_ref()).unwrap()
        }

        fn resources(xml: &Element) -> impl Iterator<Item = &Element> {
            xml.children.iter().filter_map(XMLNode::as_element)
        }

        fn property_values(
            resource: &Element,
            status: u16,
            name: &str,
            namespace: &str,
        ) -> Vec<String> {
            resources(resource)
                .filter(|stat| stat.name == "propstat")
                .filter(|stat| {
                    stat.get_child("status")
                        .unwrap()
                        .get_text()
                        .unwrap()
                        .split_whitespace()
                        .nth(1)
                        .unwrap()
                        .parse::<u16>()
                        .unwrap()
                        == status
                })
                .flat_map(|stat| resources(stat.get_child("prop").unwrap()))
                .filter(|p| {
                    p.name == name && p.namespace.as_deref().unwrap_or_default() == namespace
                })
                .map(|p| p.get_text().unwrap_or_default().into_owned())
                .collect()
        }

        #[tokio::test]
        async fn named_allprop_propname_read_one_native_record_and_preserve_xml() {
            let (gateway, files) = fixture();
            let inode = files
                .inner
                .seed_file(ROOT_INODE, "file", b"data")
                .unwrap()
                .inode;
            files.seed_properties(
                ROOT_INODE,
                "file",
                &[
                    ("urn:one", "label", "one"),
                    ("urn:two", "label", "two"),
                    ("", "bare", "plain"),
                ],
            );
            let names = [
                ("urn:one", "label"),
                ("urn:two", "label"),
                ("", "bare"),
                ("urn:one", "missing"),
                ("DAV:", "getetag"),
            ];
            let named = named_body(&names);
            for (body, copies) in [
                (named.as_str(), 2),
                (r#"<D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>"#, 1),
                (
                    r#"<D:propfind xmlns:D="DAV:"><D:propname/></D:propfind>"#,
                    1,
                ),
            ] {
                let xml =
                    multistatus(send(&gateway, "PROPFIND", "file", "0", body, FILE_ACCESS).await)
                        .await;
                files.assert_reads([inode]);
                let resource = resources(&xml).next().unwrap();
                for (namespace, name, value) in [
                    ("urn:one", "label", "one"),
                    ("urn:two", "label", "two"),
                    ("", "bare", "plain"),
                ] {
                    // dav-server 0.12 emits named dead properties and then
                    // enumerates them; its propname enumeration includes XML.
                    // Preserve these upstream response semantics unchanged.
                    assert_eq!(
                        property_values(resource, 200, name, namespace),
                        vec![value; copies]
                    );
                }
                if copies == 2 {
                    assert_eq!(property_values(resource, 404, "missing", "urn:one"), [""]);
                }
            }

            let denied = send(
                &gateway,
                "PROPFIND",
                "file",
                "0",
                &named,
                &[("docs", "", "share")],
            )
            .await;
            assert_eq!(denied.status(), StatusCode::FORBIDDEN);
            files.assert_reads([]);
        }

        #[tokio::test]
        async fn native_record_at_property_count_and_byte_limits_is_read_once() {
            let (gateway, files) = fixture();
            let inode = files
                .inner
                .seed_file(ROOT_INODE, "file", b"")
                .unwrap()
                .inode;
            let count = contracts::files::MAX_PROPERTY_CHANGES;
            let namespace = "urn:one";
            let names = (0..count).map(|i| format!("p{i:02}")).collect::<Vec<_>>();
            let xml = |name: &str, value: &str| {
                format!(r#"<P:{name} xmlns:P="{namespace}">{value}</P:{name}>"#)
            };
            // Native encoding is a three-byte header followed by three
            // length-prefixed fields per property. Fill the 32 KiB record.
            let overhead = 3 + names
                .iter()
                .map(|name| 12 + namespace.len() + name.len() + xml(name, "").len())
                .sum::<usize>();
            let payload = 32 * 1024 - overhead;
            let values = (0..count)
                .map(|i| {
                    char::from(b'a' + (i % 26) as u8)
                        .to_string()
                        .repeat(payload / count + usize::from(i < payload % count))
                })
                .collect::<Vec<_>>();
            let props = names
                .iter()
                .zip(&values)
                .map(|(name, value)| (namespace, name.as_str(), value.as_str()))
                .collect::<Vec<_>>();
            files.seed_properties(ROOT_INODE, "file", &props);
            let mut body = format!(r#"<D:propfind xmlns:D="DAV:" xmlns:P="{namespace}"><D:prop>"#);
            for name in &names {
                body.push_str(&format!("<P:{name}/>"));
            }
            body.push_str("</D:prop></D:propfind>");

            let result =
                multistatus(send(&gateway, "PROPFIND", "file", "0", &body, FILE_ACCESS).await)
                    .await;
            files.assert_reads([inode]);
            let resource = resources(&result).next().unwrap();
            for (name, value) in names.iter().zip(&values) {
                assert_eq!(
                    property_values(resource, 200, name, namespace),
                    [value.as_str(), value.as_str()]
                );
            }
        }

        #[tokio::test]
        async fn depth_one_crosses_page_boundary_without_reusing_other_nodes_or_reading_denied_properties()
         {
            let (gateway, files) = fixture();
            let directory = files.inner.seed_dir(ROOT_INODE, "directory").unwrap();
            files.seed_properties(ROOT_INODE, "directory", &[("urn:one", "label", "parent")]);
            let mut expected_reads = vec![directory];
            let mut children = Vec::new();
            // More than one 64-entry directory page.
            for i in 0..65 {
                let name = format!("child-{i:02}");
                let attrs = files.inner.seed_file(directory, &name, b"").unwrap();
                expected_reads.push(attrs.inode);
                files.seed_properties(directory, &name, &[("urn:one", "label", &name)]);
                children.push((format!("directory/{name}"), name));
            }
            let empty = files.inner.seed_file(directory, "empty", b"").unwrap();
            expected_reads.push(empty.inode);
            files.inner.seed_file(directory, "hidden", b"").unwrap();
            files.seed_properties(directory, "hidden", &[("urn:one", "label", "hidden")]);
            files.inner.seed_dir(directory, "listed").unwrap();
            files.seed_properties(directory, "listed", &[("urn:one", "label", "private")]);

            let mut access = vec![
                ("docs", "", "share"),
                ("docs", "directory/", "list"),
                ("docs", "directory", "get"),
                ("docs", "directory/empty", "get"),
                ("docs", "directory/listed/", "list"),
            ];
            access.extend(
                children
                    .iter()
                    .map(|(path, _)| ("docs", path.as_str(), "get")),
            );
            let body = named_body(&[("urn:one", "label"), ("urn:one", "missing")]);
            let xml =
                multistatus(send(&gateway, "PROPFIND", "directory/", "1", &body, &access).await)
                    .await;
            files.assert_reads(expected_reads);
            let mut found = BTreeMap::new();
            for resource in resources(&xml) {
                let href = resource
                    .get_child("href")
                    .unwrap()
                    .get_text()
                    .unwrap()
                    .into_owned();
                assert_eq!(property_values(resource, 404, "missing", "urn:one"), [""]);
                assert!(
                    found
                        .insert(href, property_values(resource, 200, "label", "urn:one"))
                        .is_none()
                );
            }
            let mut expected = BTreeMap::from([
                (
                    "/dav/docs/directory/".into(),
                    vec!["parent".into(), "parent".into()],
                ),
                ("/dav/docs/directory/empty".into(), Vec::new()),
                ("/dav/docs/directory/listed/".into(), Vec::new()),
            ]);
            for (path, value) in children {
                expected.insert(format!("/dav/docs/{path}"), vec![value.clone(), value]);
            }
            assert_eq!(found, expected);
        }

        #[tokio::test]
        async fn failed_read_is_reused_for_this_node_but_next_request_is_fresh() {
            let (gateway, files) = fixture();
            let inode = files
                .inner
                .seed_file(ROOT_INODE, "file", b"")
                .unwrap()
                .inode;
            files.seed_properties(
                ROOT_INODE,
                "file",
                &[("urn:one", "label", "one"), ("urn:two", "label", "two")],
            );
            let body = named_body(&[("urn:one", "label"), ("urn:two", "label")]);
            files.fail_next.store(true, Ordering::SeqCst);

            let failed =
                multistatus(send(&gateway, "PROPFIND", "file", "0", &body, FILE_ACCESS).await)
                    .await;
            files.assert_reads([inode]);
            let resource = resources(&failed).next().unwrap();
            for ns in ["urn:one", "urn:two"] {
                assert_eq!(property_values(resource, 404, "label", ns), [""]);
                assert!(property_values(resource, 200, "label", ns).is_empty());
            }

            let recovered =
                multistatus(send(&gateway, "PROPFIND", "file", "0", &body, FILE_ACCESS).await)
                    .await;
            files.assert_reads([inode]);
            let resource = resources(&recovered).next().unwrap();
            assert_eq!(
                property_values(resource, 200, "label", "urn:one"),
                ["one", "one"]
            );
            assert_eq!(
                property_values(resource, 200, "label", "urn:two"),
                ["two", "two"]
            );
        }

        #[tokio::test]
        async fn proppatch_and_external_version_changes_are_visible_to_next_propfind() {
            let (gateway, files) = fixture();
            let inode = files
                .inner
                .seed_file(ROOT_INODE, "file", b"")
                .unwrap()
                .inode;
            files.seed_properties(
                ROOT_INODE,
                "file",
                &[
                    ("urn:one", "label", "before"),
                    ("urn:two", "label", "remove"),
                ],
            );
            let body = named_body(&[
                ("urn:one", "label"),
                ("urn:two", "label"),
                ("DAV:", "getetag"),
            ]);
            let before =
                multistatus(send(&gateway, "PROPFIND", "file", "0", &body, FILE_ACCESS).await)
                    .await;
            files.assert_reads([inode]);
            let resource = resources(&before).next().unwrap();
            assert_eq!(
                property_values(resource, 200, "label", "urn:one"),
                ["before", "before"]
            );
            let old_etag = property_values(resource, 200, "getetag", "DAV:");

            let patch = r#"<D:propertyupdate xmlns:D="DAV:" xmlns:A="urn:one" xmlns:B="urn:two"><D:set><D:prop><A:label>after</A:label></D:prop></D:set><D:remove><D:prop><B:label/></D:prop></D:remove></D:propertyupdate>"#;
            let patched =
                multistatus(send(&gateway, "PROPPATCH", "file", "0", patch, FILE_ACCESS).await)
                    .await;
            assert_eq!(
                response_groups(resources(&patched).next().unwrap()),
                BTreeMap::from([(
                    200,
                    BTreeSet::from([
                        ("urn:one".into(), "label".into()),
                        ("urn:two".into(), "label".into())
                    ])
                )])
            );
            files.assert_reads([]);

            let after =
                multistatus(send(&gateway, "PROPFIND", "file", "0", &body, FILE_ACCESS).await)
                    .await;
            files.assert_reads([inode]);
            let resource = resources(&after).next().unwrap();
            assert_eq!(
                property_values(resource, 200, "label", "urn:one"),
                ["after", "after"]
            );
            assert_eq!(property_values(resource, 404, "label", "urn:two"), [""]);
            let next_etag = property_values(resource, 200, "getetag", "DAV:");
            assert_ne!(old_etag, next_etag);

            files.seed_properties(ROOT_INODE, "file", &[("urn:one", "label", "external")]);
            let external =
                multistatus(send(&gateway, "PROPFIND", "file", "0", &body, FILE_ACCESS).await)
                    .await;
            files.assert_reads([inode]);
            let resource = resources(&external).next().unwrap();
            assert_eq!(
                property_values(resource, 200, "label", "urn:one"),
                ["external", "external"]
            );
            assert_ne!(property_values(resource, 200, "getetag", "DAV:"), next_etag);
        }
    }
}
