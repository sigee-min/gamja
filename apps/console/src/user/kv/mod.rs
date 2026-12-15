//! Read-only named-cluster browser. Every operation owns its authenticated connection.
mod request;
#[cfg(test)]
mod tests;
mod transport;
use async_trait::async_trait;
use dashboard::data_source::{
    Collection, CollectionSchema, Container, DataSource, DataSourceError as Error, FieldSpec,
    ItemKey, PageRequest, PageResult, Value,
};
use kvstore::{
    RespValue as Resp,
    engine::{MAX_DB_INDEX, MAX_KEY_BYTES},
};
pub(crate) use transport::Gateway;

type Result<T> = std::result::Result<T, Error>;
const PREVIEW: usize = 256 * 1024;
// Leave room for one lookahead row in the RESP frame.
const ITEMS: usize = kvstore::resp::MAX_FRAME_BYTES / contracts::table::MAX_ITEM_BYTES - 1;

fn denied() -> Error {
    Error::AccessDenied {
        message: "KV access denied".into(),
        request_id: None,
    }
}
fn backend() -> Error {
    Error::Backend {
        message: "KV gateway request failed".into(),
        request_id: None,
    }
}
fn invalid() -> Error {
    Error::InvalidArgument("Invalid KV key, database, pattern or cursor".into())
}

#[async_trait]
trait Session: Send {
    async fn command(&mut self, args: &[&[u8]]) -> Result<Resp>;
}
#[async_trait]
trait Connect: Send + Sync {
    async fn open(&self, cluster: &str) -> Result<Box<dyn Session>>;
}
struct KvBrowser<'a> {
    clusters: &'a [String],
    principal: &'a dyn Connect,
    pattern: &'a str,
    item_cursor: Option<&'a str>,
}
fn collection(cluster: &str, db: u8) -> Collection {
    Collection {
        id: db.to_string(),
        container_id: cluster.into(),
        namespace: None,
        name: format!("DB {db}"),
        kind: "database".into(),
    }
}
fn schema(c: &Collection) -> CollectionSchema {
    CollectionSchema {
        collection: c.clone(),
        fields: vec![FieldSpec {
            name: "key".into(),
            data_type: "bytes".into(),
            nullable: false,
            is_key: true,
            ordinal: 0,
        }],
        key_fields: vec!["key".into()],
        paging_supported: true,
        notice: None,
    }
}
fn cell(bytes: &[u8]) -> Value {
    match std::str::from_utf8(bytes) {
        Ok(text) if !text.chars().any(|c| c.is_control() && !c.is_whitespace()) => {
            Value::String(text.into())
        }
        _ => Value::Bytes(bytes.to_vec()),
    }
}
fn cursor(s: Option<&str>) -> Result<u64> {
    let raw = s.unwrap_or("0");
    if raw.len() > 20 || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid());
    }
    raw.parse().map_err(|_| invalid())
}
fn scan(reply: Resp, max: usize) -> Result<(Vec<Resp>, Option<String>)> {
    let Resp::Array(parts) = reply else {
        return Err(backend());
    };
    let Ok([Resp::BulkString(raw), Resp::Array(values)]) = <[_; 2]>::try_from(parts) else {
        return Err(backend());
    };
    if values.len() > max {
        return Err(backend());
    }
    let token = std::str::from_utf8(&raw).map_err(|_| backend())?;
    let n = cursor(Some(token)).map_err(|_| backend())?;
    Ok((values, (n != 0).then(|| token.to_owned())))
}
impl KvBrowser<'_> {
    async fn connect(&self, cluster: &str) -> Result<Box<dyn Session>> {
        if !self.clusters.iter().any(|c| c == cluster) {
            return Err(denied());
        }
        self.principal.open(cluster).await
    }
    async fn select(&self, c: &Collection) -> Result<Box<dyn Session>> {
        let db = c.id.parse::<u8>().map_err(|_| invalid())?;
        if db > MAX_DB_INDEX || *c != collection(&c.container_id, db) {
            return Err(invalid());
        }
        let mut conn = self.connect(&c.container_id).await?;
        if conn.command(&[b"SELECT", c.id.as_bytes()]).await? != Resp::ok() {
            return Err(backend());
        }
        Ok(conn)
    }
}

#[async_trait]
impl DataSource for KvBrowser<'_> {
    async fn list_containers(&self) -> Result<Vec<Container>> {
        let mut visible = Vec::new();
        for id in self.clusters {
            match self.connect(id).await {
                Ok(_) => visible.push(Container {
                    id: id.clone(),
                    name: id.clone(),
                    kind: "cluster".into(),
                    parent_id: None,
                    metadata: Default::default(),
                }),
                Err(Error::AccessDenied { .. }) => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(visible)
    }
    async fn list_collections(&self, id: &str) -> Result<Vec<Collection>> {
        self.connect(id).await?;
        Ok((0..=MAX_DB_INDEX).map(|db| collection(id, db)).collect())
    }
    async fn describe(&self, c: &Collection) -> Result<CollectionSchema> {
        self.select(c).await?;
        Ok(schema(c))
    }
    async fn page(&self, req: &PageRequest) -> Result<PageResult> {
        req.validate()?;
        if self.pattern.len() > MAX_KEY_BYTES * 2 {
            return Err(invalid());
        }
        let token = cursor(req.cursor.as_deref())?.to_string();
        let mut conn = self.select(&req.collection).await?;
        let reply = conn
            .command(&[
                b"SCAN",
                token.as_bytes(),
                b"MATCH",
                self.pattern.as_bytes(),
                b"COUNT",
                req.limit.to_string().as_bytes(),
            ])
            .await?;
        let (keys, next_cursor) = scan(reply, req.limit as usize)?;
        let rows = keys
            .into_iter()
            .map(|key| match key {
                Resp::BulkString(k) if k.len() <= MAX_KEY_BYTES => Ok(vec![cell(&k)]),
                _ => Err(backend()),
            })
            .collect::<Result<_>>()?;
        Ok(PageResult {
            schema: schema(&req.collection),
            rows,
            next_cursor,
            truncated: false,
        })
    }

    async fn get_item(&self, c: &Collection, item: &ItemKey) -> Result<Option<Vec<Value>>> {
        let [(field, value)] = item.values.as_slice() else {
            return Err(invalid());
        };
        let key = match value {
            Value::String(s) => s.as_bytes(),
            Value::Bytes(b) => b.as_slice(),
            _ => return Err(invalid()),
        };
        if field != "key" || key.len() > MAX_KEY_BYTES {
            return Err(invalid());
        }
        let offset = cursor(self.item_cursor)?;
        let mut conn = self.select(c).await?;
        let Resp::SimpleString(kind) = conn.command(&[b"TYPE", key]).await? else {
            return Err(backend());
        };
        let kind = std::str::from_utf8(&kind).map_err(|_| backend())?;
        let width = if matches!(kind, "hash" | "zset") {
            2
        } else {
            1
        };
        let start = offset.to_string();
        let (values, next) = match kind {
            "none" => return Ok(None),
            "string" => {
                if offset != 0 {
                    return Err(invalid());
                }
                match conn.command(&[b"GET", key]).await? {
                    Resp::Null => return Ok(None),
                    value => (vec![value], None),
                }
            }
            "hash" | "set" => {
                let cmd = if kind == "hash" { b"HSCAN" } else { b"SSCAN" };
                scan(
                    conn.command(&[
                        cmd,
                        key,
                        start.as_bytes(),
                        b"COUNT",
                        ITEMS.to_string().as_bytes(),
                    ])
                    .await?,
                    ITEMS * width,
                )?
            }
            "list" | "zset" => {
                let end = i64::try_from(offset)
                    .ok()
                    .and_then(|n| n.checked_add(ITEMS as i64))
                    .ok_or_else(invalid)?;
                let stop = end.to_string();
                let reply = if kind == "list" {
                    conn.command(&[b"LRANGE", key, start.as_bytes(), stop.as_bytes()])
                        .await?
                } else {
                    conn.command(&[
                        b"ZRANGE",
                        key,
                        start.as_bytes(),
                        stop.as_bytes(),
                        b"WITHSCORES",
                    ])
                    .await?
                };
                let Resp::Array(mut rows) = reply else {
                    return Err(backend());
                };
                if rows.len() > (ITEMS + 1) * width || !rows.len().is_multiple_of(width) {
                    return Err(backend());
                }
                let next = (rows.len() > ITEMS * width).then_some(stop);
                rows.truncate(ITEMS * width);
                (rows, next)
            }
            _ => return Err(backend()),
        };
        let Resp::Integer(ttl) = conn.command(&[b"PTTL", key]).await? else {
            return Err(backend());
        };
        if ttl == -2 {
            return Ok(None);
        }
        if ttl < -1 || !values.len().is_multiple_of(width) {
            return Err(backend());
        }
        let mut truncated = false;
        let mut cells = Vec::new();
        for value in values {
            let Resp::BulkString(bytes) = value else {
                return Err(backend());
            };
            truncated |= bytes.len() > PREVIEW;
            cells.push(cell(&bytes[..bytes.len().min(PREVIEW)]));
        }
        Ok(Some(vec![
            Value::String(kind.into()),
            Value::Int(ttl),
            Value::Array(cells),
            next.map_or(Value::Null, Value::String),
            Value::Bool(truncated),
        ]))
    }
}
