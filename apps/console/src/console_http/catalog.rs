//! Policy-filtered catalog responses; private backend positions remain sealed, fixed-size cursors.
mod browser;
use super::*;
use contracts::authz::Arn;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Query {
    bucket: Option<String>,
    #[serde(default)]
    prefix: String,
    after: Option<String>,
    #[serde(default = "page_limit")]
    limit: usize,
    #[serde(default)]
    folders: bool,
}
fn page_limit() -> usize {
    64
}
impl ConsoleHttpHandler {
    pub(super) async fn user_catalog<B>(
        &self,
        request: Request<B>,
        cookie: &str,
        csrf: &str,
        query: &str,
    ) -> Result<Response<Full<Bytes>>>
    where
        B: BodyExt<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let _permit = self.authority.enter_http_request()?;
        let post = request.method() == http::Method::POST;
        let access = self
            .authority
            .resolve_session_access(cookie, if post { Some(csrf) } else { None })
            .await?;
        self.authority
            .check_principal_read_allowed(&access.principal, Some(&access.upload_owner))?;
        if post && query == "browser=s3" {
            return self
                .browse_s3(cookie, access, body_json(request).await?)
                .await;
        }
        let q = parse_catalog_query(request, post, query).await?;
        let Some(catalog) = self.user_catalog.clone() else {
            return json(&serde_json::json!({"buckets":[],"objects":[],"next_cursor":null}));
        };
        let visible = visible_catalog_buckets(catalog.as_ref(), &access)?;
        let Some(bucket) = q.bucket.clone() else {
            return json(
                &serde_json::json!({"buckets":visible,"endpoint":self.authority.s3_endpoint()}),
            );
        };
        if !visible.contains(&bucket) {
            return Err(Error::Unauthorized);
        }
        let access = Arc::new(access);
        let page = self
            .catalog_page(cookie, catalog, access.clone(), &bucket, &q)
            .await?;
        self.build_catalog_response(&bucket, &q.prefix, page, &access)
    }

    async fn catalog_page(
        &self,
        cookie: &str,
        catalog: Arc<dyn crate::user_storage::Catalog>,
        access: Arc<auth::user::Access>,
        bucket: &str,
        q: &Query,
    ) -> Result<crate::user_storage::listing::Listing> {
        let revision = format!(
            "{}{}",
            access.revision.as_deref().unwrap_or(""),
            if q.folders { ":folders-v1" } else { "" }
        );
        let after =
            self.resolve_catalog_cursor(cookie, bucket, &q.prefix, &revision, q.after.clone())?;
        let mut page = self
            .fetch_catalog_page(catalog, access, bucket, q, after)
            .await?;
        page.next_cursor = page
            .next_cursor
            .map(|after| {
                self.authority
                    .seal_cursor(cookie, bucket, &q.prefix, &revision, &after)
            })
            .transpose()?;
        Ok(page)
    }

    fn resolve_catalog_cursor(
        &self,
        cookie: &str,
        bucket: &str,
        prefix: &str,
        revision: &str,
        after: Option<String>,
    ) -> Result<Option<String>> {
        match after {
            Some(token) if token.starts_with("c1.") => Some(
                self.authority
                    .open_cursor(cookie, bucket, prefix, revision, &token),
            )
            .transpose(),
            Some(_) => Err(Error::InvalidArgument(
                "opaque catalog cursor required".into(),
            )),
            None => Ok(None),
        }
    }

    async fn fetch_catalog_page(
        &self,
        catalog: Arc<dyn crate::user_storage::Catalog>,
        access: Arc<auth::user::Access>,
        bucket: &str,
        q: &Query,
        after: Option<String>,
    ) -> Result<crate::user_storage::listing::Listing> {
        let permit = self.authority.try_acquire_catalog_slot()?;
        let requested = bucket.to_owned();
        let prefix = q.prefix.clone();
        let limit = q.limit;
        let folders = q.folders;
        tokio::task::spawn_blocking(move || {
            let result = crate::user_storage::listing::list(
                catalog.as_ref(),
                &access,
                &requested,
                &prefix,
                after.as_deref(),
                limit,
                folders,
            );
            drop(catalog);
            drop(permit);
            result
        })
        .await
        .map_err(|_| Error::ResourceExhausted("catalog worker failed".into()))?
    }

    fn build_catalog_response(
        &self,
        bucket: &str,
        prefix: &str,
        page: crate::user_storage::listing::Listing,
        access: &auth::user::Access,
    ) -> Result<Response<Full<Bytes>>> {
        let enabled = self.user_objects.is_some();
        let directory = Arn::s3_object(bucket, prefix).to_gamja_arn();
        let can_upload =
            enabled && access.allows(contracts::iam_actions::s3::PUT_OBJECT, &directory);
        let objects = page
            .objects
            .into_iter()
            .map(|entry| {
                let resource = Arn::s3_object(bucket, &entry.key).to_gamja_arn();
                let available = enabled && entry.version.is_some();
                let mut value = serde_json::to_value(&entry).map_err(Error::backend)?;
                let delete = available
                    && access.allows(contracts::iam_actions::s3::DELETE_OBJECT, &resource);
                value["can_replace"] = (available
                    && access.allows(contracts::iam_actions::s3::PUT_OBJECT, &resource))
                .into();
                value["can_delete"] = delete.into();
                value["can_copy"] = available.into();
                value["can_move"] = delete.into();
                Ok(value)
            })
            .collect::<Result<Vec<_>>>()?;
        catalog_json(
            &serde_json::json!({"objects":objects,"prefixes":page.prefixes,"next_cursor":page.next_cursor,"can_upload":can_upload,"can_mkdir":can_upload&&self.user_objects.as_ref().is_some_and(|p|p.supports_mkdir(bucket)),"max_upload_bytes":self.uploads.as_ref().map_or(super::storage::MAX_UPLOAD,|p|p.max_bytes()),"resumable":self.uploads.is_some()}),
        )
    }
}

async fn parse_catalog_query<B>(request: Request<B>, post: bool, query: &str) -> Result<Query>
where
    B: BodyExt<Data = Bytes>,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let q = if post {
        body_json::<Query, _>(request).await?
    } else {
        let fields = form(query.as_bytes())?;
        let prefix = fields.get("prefix").cloned().unwrap_or_default();
        Query {
            bucket: fields.get("bucket").cloned(),
            folders: fields.get("folders").is_some_and(|v| v == "true"),
            after: fields
                .get("after_suffix")
                .map(|s| format!("{prefix}{s}"))
                .or_else(|| fields.get("after").cloned()),
            prefix,
            limit: fields
                .get("limit")
                .map(|n| n.parse())
                .transpose()
                .map_err(|_| Error::InvalidArgument("invalid catalog limit".into()))?
                .unwrap_or(64),
        }
    };
    if !(1..=64).contains(&q.limit)
        || q.prefix.len() > 4096
        || q.after.as_ref().is_some_and(|s| s.len() > 5600)
    {
        return Err(Error::InvalidArgument(
            "catalog request exceeds bounds".into(),
        ));
    }
    Ok(q)
}

fn visible_catalog_buckets(
    catalog: &dyn crate::user_storage::Catalog,
    access: &auth::user::Access,
) -> Result<Vec<String>> {
    let names = catalog.buckets();
    if names.len() > 128
        || names.iter().any(|n| {
            n.is_empty()
                || n.len() > 63
                || !n
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
        })
    {
        return Err(Error::InvalidArgument(
            "invalid catalog bucket names".into(),
        ));
    }
    Ok(names
        .into_iter()
        .filter(|name| {
            access.allows(
                contracts::iam_actions::s3::LIST_BUCKET,
                &Arn::s3_bucket(name).to_gamja_arn(),
            )
        })
        .collect())
}
