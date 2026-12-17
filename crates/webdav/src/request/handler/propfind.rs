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

