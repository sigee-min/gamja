use super::*;
use parking_lot::Mutex;
use std::sync::Arc;

#[derive(Clone, Default)]
struct Recorder(Arc<Mutex<Vec<String>>>);
#[async_trait]
impl Connect for Recorder {
    async fn open(&self, cluster: &str) -> Result<Box<dyn Session>> {
        assert_eq!(cluster, "alpha");
        Ok(Box::new(self.clone()))
    }
}
#[async_trait]
impl Session for Recorder {
    async fn command(&mut self, args: &[&[u8]]) -> Result<Resp> {
        self.0
            .lock()
            .push(String::from_utf8_lossy(args[0]).into_owned());
        Ok(match args[0] {
            b"SELECT" => Resp::ok(),
            b"SCAN" => {
                assert_eq!(
                    args,
                    [
                        b"SCAN".as_slice(),
                        b"42",
                        b"MATCH",
                        b"user:*",
                        b"COUNT",
                        b"1"
                    ]
                );
                Resp::Array(vec![
                    Resp::bulk("43"),
                    Resp::Array(vec![Resp::bulk(vec![255])]),
                ])
            }
            b"TYPE" if args[1] == b"private" => Resp::simple_string("string"),
            b"GET" if args[1] == b"private" => return Err(denied()),
            b"TYPE" => Resp::simple_string(args[1].to_vec()),
            b"GET" => Resp::bulk(vec![255; PREVIEW + 1]),
            b"PTTL" => Resp::integer(500),
            b"HSCAN" | b"SSCAN" => Resp::Array(vec![Resp::bulk("7"), Resp::Array(vec![])]),
            b"LRANGE" | b"ZRANGE" => {
                assert_eq!(args[2], b"0");
                assert_eq!(args[3], ITEMS.to_string().as_bytes());
                let width = if args[0] == b"ZRANGE" {
                    assert_eq!(args[4], b"WITHSCORES");
                    2
                } else {
                    1
                };
                Resp::Array(vec![Resp::bulk("1"); (ITEMS + 1) * width])
            }
            other => panic!("unexpected command {other:?}"),
        })
    }
}

#[tokio::test]
async fn only_bounded_reads_never_keys() -> Result<()> {
    let log = Recorder::default();
    let browser = KvBrowser {
        clusters: &["alpha".into()],
        principal: &log,
        pattern: "user:*",
        item_cursor: None,
    };
    let c = collection("alpha", 0);
    let mut req = PageRequest {
        collection: c.clone(),
        limit: 1,
        cursor: Some("42".into()),
    };
    let page = browser.page(&req).await?;
    assert_eq!(page.next_cursor.as_deref(), Some("43"));
    assert_eq!(page.rows[0][0], Value::Bytes(vec![255]));
    for limit in [0, 201] {
        req.limit = limit;
        assert!(browser.page(&req).await.is_err());
    }
    req.limit = 1;
    req.cursor = Some("-1".into());
    assert!(browser.page(&req).await.is_err());
    for kind in ["string", "hash", "set", "list", "zset"] {
        let key = ItemKey {
            values: vec![("key".into(), Value::String(kind.into()))],
        };
        let row = browser.get_item(&c, &key).await?.ok_or_else(backend)?;
        assert_eq!(row[1], Value::Int(500));
        let Value::Array(values) = &row[2] else {
            panic!()
        };
        match kind {
            "string" => {
                assert_eq!(values, &[Value::Bytes(vec![255; PREVIEW])]);
                assert_eq!(row[4], Value::Bool(true))
            }
            "hash" | "set" => assert_eq!(row[3], Value::String("7".into())),
            _ => {
                assert_eq!(row[3], Value::String(ITEMS.to_string()));
                assert_eq!(values.len(), if kind == "list" { ITEMS } else { ITEMS * 2 });
            }
        }
    }
    assert_eq!(
        *log.0.lock(),
        [
            "SELECT", "SCAN", "SELECT", "TYPE", "GET", "PTTL", "SELECT", "TYPE", "HSCAN", "PTTL",
            "SELECT", "TYPE", "SSCAN", "PTTL", "SELECT", "TYPE", "LRANGE", "PTTL", "SELECT",
            "TYPE", "ZRANGE", "PTTL"
        ]
    );
    log.0.lock().clear();
    let private = ItemKey {
        values: vec![("key".into(), Value::String("private".into()))],
    };
    assert_eq!(browser.get_item(&c, &private).await, Err(denied()));
    assert_eq!(*log.0.lock(), ["SELECT", "TYPE", "GET"]);
    Ok(())
}
