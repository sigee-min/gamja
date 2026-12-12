//! Single-authority `TablePort` DDB command engine and session state.

pub mod hash;
pub mod key_scan;
pub mod list;
pub mod schema;
pub mod set;
pub(crate) mod storage;
pub mod string;
pub mod zset;

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use contracts::table::{TableId, TablePort};
use model::cache::ShardedCache;
use model::time::Clock;

use crate::auth::AuthVerifier;
use crate::resp::{RespValue, RespVersion};

pub use schema::{
    ERR_NOAUTH, ERR_WRONGTYPE, KEYSPACE_STRIPES, KeyMeta, KeyType, Keyspace, MAX_CMD_KEYS,
    MAX_DB_INDEX, MAX_FIELD_BYTES, MAX_KEY_BYTES,
};

/// Per-connection mutable session state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionState {
    /// Monotonic connection identifier returned by `CLIENT ID` / `HELLO`.
    pub client_id: u64,
    /// Tenant namespace for key isolation.
    pub namespace: String,
    /// Cluster identifier for key isolation.
    pub cluster: String,
    /// Currently selected logical database (`0..=15`).
    pub db: u8,
    /// Negotiated wire protocol version (`Resp2` default, `Resp3` via `HELLO 3`).
    pub resp_version: RespVersion,
    /// Whether the session has passed authentication.
    pub authenticated: bool,
    /// Optional client name set via `CLIENT SETNAME` or `HELLO ... SETNAME`.
    pub client_name: Option<String>,
    /// Set to `true` after `QUIT` is processed.
    pub quit_requested: bool,
}

impl SessionState {
    /// Construct a new session state.
    ///
    /// When `auth_required` is `true`, `authenticated` starts `false` and all non-handshake
    /// commands return `-NOAUTH Authentication required.` until `AUTH` or `HELLO ... AUTH` passes.
    pub fn new(
        client_id: u64,
        namespace: impl Into<String>,
        cluster: impl Into<String>,
        auth_required: bool,
    ) -> Self {
        Self {
            client_id,
            namespace: namespace.into(),
            cluster: cluster.into(),
            db: 0,
            resp_version: RespVersion::Resp2,
            authenticated: !auth_required,
            client_name: None,
            quit_requested: false,
        }
    }

    /// Execute engine HELLO with the configured synchronous verifier.
    pub fn hello(&mut self, args: &[Bytes], verifier: Option<&dyn AuthVerifier>) -> RespValue {
        let hello = match Hello::parse(args) {
            Ok(hello) => hello,
            Err(err) => return err,
        };
        if let Some((user, password)) = hello.credentials() {
            let Some(verifier) = verifier else {
                return RespValue::error("ERR Client sent AUTH, but no password is set");
            };
            if let Err(msg) = verifier.verify(user, password) {
                return RespValue::error(msg);
            }
            self.authenticated = true;
        } else if !self.authenticated {
            return RespValue::error(ERR_NOAUTH);
        }
        hello.commit(self)
    }

    /// Return the active `(namespace, cluster, db)` keyspace.
    pub fn keyspace(&self) -> Keyspace {
        Keyspace {
            namespace: self.namespace.clone(),
            cluster: self.cluster.clone(),
            db: self.db,
        }
    }
}

/// Validated HELLO options. Credentials borrow the input and never enter session state.
pub struct Hello<'a> {
    version: Option<RespVersion>,
    credentials: Option<(&'a str, &'a str)>,
    name: Option<&'a str>,
}

impl<'a> Hello<'a> {
    /// Check the entire request before invoking either authentication provider.
    pub fn parse(args: &'a [Bytes]) -> Result<Self, RespValue> {
        let mut args = args.iter();
        let version = match args.next().map(Bytes::as_ref) {
            None => None,
            Some(b"2") => Some(RespVersion::Resp2),
            Some(b"3") => Some(RespVersion::Resp3),
            _ => return Err(RespValue::error("NOPROTO unsupported protocol version")),
        };
        let mut credentials = None;
        let mut name = None;
        while let Some(option) = args.next() {
            if option.eq_ignore_ascii_case(b"AUTH") {
                let (Some(user), Some(password)) = (args.next(), args.next()) else {
                    return Err(RespValue::error("ERR syntax error in HELLO AUTH"));
                };
                let (Ok(user), Ok(password)) =
                    (std::str::from_utf8(user), std::str::from_utf8(password))
                else {
                    return Err(RespValue::error("ERR invalid AUTH credentials"));
                };
                credentials = Some((user, password));
            } else if option.eq_ignore_ascii_case(b"SETNAME") {
                let raw = args
                    .next()
                    .ok_or_else(|| RespValue::error("ERR syntax error in HELLO SETNAME"))?;
                let value = std::str::from_utf8(raw)
                    .map_err(|_| RespValue::error("ERR invalid client name"))?;
                if value.len() > 128 {
                    return Err(RespValue::error(INVALID_CLIENT_NAME));
                }
                validate_client_name(value)?;
                name = Some(value);
            } else {
                return Err(RespValue::error("ERR syntax error"));
            }
        }
        Ok(Self {
            version,
            credentials,
            name,
        })
    }

    /// Credentials to verify before committing this request.
    pub fn credentials(&self) -> Option<(&'a str, &'a str)> {
        self.credentials
    }

    /// Finish negotiation without further fallible checks after successful auth.
    pub fn commit(self, session: &mut SessionState) -> RespValue {
        if let Some(name) = self.name {
            session.client_name = (!name.is_empty()).then(|| name.to_owned());
        }
        if let Some(version) = self.version {
            session.resp_version = version;
        }
        let proto_num = match session.resp_version {
            RespVersion::Resp2 => 2,
            RespVersion::Resp3 => 3,
        };
        RespValue::Map(vec![
            (RespValue::bulk("server"), RespValue::bulk("gamja-kvstore")),
            (RespValue::bulk("version"), RespValue::bulk("0.1.0")),
            (RespValue::bulk("proto"), RespValue::integer(proto_num)),
            (
                RespValue::bulk("id"),
                RespValue::integer(session.client_id as i64),
            ),
            (RespValue::bulk("mode"), RespValue::bulk("standalone")),
            (RespValue::bulk("role"), RespValue::bulk("master")),
            (RespValue::bulk("modules"), RespValue::Array(Vec::new())),
        ])
    }
}

/// Bounded capacity for active numeric `SCAN` continuation cursors.
const MAX_SCAN_CURSORS: usize = 4_096;

/// Continuation state associated with a numeric `SCAN` cursor token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ScanCursorState {
    pub stripe: u8,
    pub resume_after_sk: Option<String>,
}

/// Process-global monotonic sequence paired with a per-engine random nonce to form
/// non-reused 128-bit key lifetime identifiers (`KeyMeta::incarnation`).
static NEXT_INCARNATION_SEQ: AtomicU64 = AtomicU64::new(1);

fn random_engine_nonce() -> u64 {
    let nonce = RandomState::new().hash_one(std::process::id());
    if nonce == 0 { 1 } else { nonce }
}

/// Single-authority `TablePort` KVStore command engine.
pub struct KvEngine {
    table_id: TableId,
    table: Arc<dyn TablePort>,
    clock: Arc<dyn Clock>,
    auth: Option<Arc<dyn AuthVerifier>>,
    scan_cursors: ShardedCache<(Keyspace, u64), ScanCursorState>,
    next_scan_cursor: AtomicU64,
    engine_nonce: u64,
}

impl KvEngine {
    /// Create a new command engine parameterized by `table_id`, `TablePort`, `Clock`,
    /// and optional `AuthVerifier`.
    pub fn new(
        table_id: TableId,
        table: Arc<dyn TablePort>,
        clock: Arc<dyn Clock>,
        auth: Option<Arc<dyn AuthVerifier>>,
    ) -> Self {
        Self {
            table_id,
            table,
            clock,
            auth,
            scan_cursors: ShardedCache::new(MAX_SCAN_CURSORS),
            next_scan_cursor: AtomicU64::new(1),
            engine_nonce: random_engine_nonce(),
        }
    }

    /// Allocate a non-reused 128-bit lifetime identifier for a newly created key incarnation.
    pub(crate) fn next_incarnation(&self) -> u128 {
        let seq = NEXT_INCARNATION_SEQ.fetch_add(1, Ordering::Relaxed);
        (u128::from(self.engine_nonce) << 64) | u128::from(seq)
    }

    pub(crate) fn allocate_scan_cursor(&self, ks: &Keyspace, state: ScanCursorState) -> u64 {
        loop {
            let token = self.next_scan_cursor.fetch_add(1, Ordering::Relaxed);
            if token != 0 {
                self.scan_cursors.insert((ks.clone(), token), state);
                return token;
            }
        }
    }

    pub(crate) fn lookup_scan_cursor(&self, ks: &Keyspace, token: u64) -> Option<ScanCursorState> {
        self.scan_cursors.get(&(ks.clone(), token))
    }

    /// Return the configured `TableId`.
    pub const fn table_id(&self) -> TableId {
        self.table_id
    }

    /// Current deterministic wall-clock milliseconds from the injected `Clock`.
    pub fn now_ms(&self) -> u64 {
        self.clock.now_ms()
    }

    /// Decode a `RespValue` command frame and execute it against `session`.
    pub fn execute_frame(&self, session: &mut SessionState, frame: &RespValue) -> RespValue {
        let Some(args) = frame.into_command_args() else {
            return RespValue::error("ERR invalid command frame");
        };
        self.execute(session, &args)
    }

    /// Execute a parsed command slice `[cmd, arg1, arg2, ...]` against `session`.
    pub fn execute(&self, session: &mut SessionState, cmd: &[Bytes]) -> RespValue {
        let Some(raw_name) = cmd.first() else {
            return RespValue::error("ERR empty command");
        };
        let Ok(name_str) = std::str::from_utf8(raw_name) else {
            return RespValue::error("ERR invalid command name");
        };
        let name = name_str.to_ascii_uppercase();
        let args = &cmd[1..];

        // Handshake & disconnect commands allowed prior to authentication.
        match name.as_str() {
            "AUTH" => return self.cmd_auth(session, args),
            "HELLO" => return session.hello(args, self.auth.as_deref()),
            "QUIT" => return self.cmd_quit(session, args),
            _ => {}
        }

        if !session.authenticated {
            return RespValue::error(ERR_NOAUTH);
        }

        let ks = session.keyspace();
        match name.as_str() {
            // Connection commands
            "PING" => Self::cmd_ping(args),
            "SELECT" => Self::cmd_select(session, args),
            "CLIENT" => Self::cmd_client(session, args),
            // Key & SCAN commands
            "DEL" => key_scan::cmd_del(self, &ks, args),
            "EXISTS" => key_scan::cmd_exists(self, &ks, args),
            "EXPIRE" => key_scan::cmd_expire(self, &ks, args, false),
            "PEXPIRE" => key_scan::cmd_expire(self, &ks, args, true),
            "TTL" => key_scan::cmd_ttl(self, &ks, args, false),
            "PTTL" => key_scan::cmd_ttl(self, &ks, args, true),
            "TYPE" => key_scan::cmd_type(self, &ks, args),
            "SCAN" => key_scan::cmd_scan(self, &ks, args),
            // String commands
            "GET" => string::cmd_get(self, &ks, args),
            "SET" => string::cmd_set(self, &ks, args),
            "MGET" => string::cmd_mget(self, &ks, args),
            "MSET" => string::cmd_mset(self, &ks, args),
            "INCR" => string::cmd_incr_by(self, &ks, args, Some(1)),
            "DECR" => string::cmd_incr_by(self, &ks, args, Some(-1)),
            "INCRBY" => string::cmd_incr_by(self, &ks, args, None),
            // Hash commands
            "HGET" => hash::cmd_hget(self, &ks, args),
            "HSET" => hash::cmd_hset(self, &ks, args),
            "HMGET" => hash::cmd_hmget(self, &ks, args),
            "HGETALL" => hash::cmd_hgetall(self, &ks, args),
            "HDEL" => hash::cmd_hdel(self, &ks, args),
            "HINCRBY" => hash::cmd_hincrby(self, &ks, args),
            // List commands
            "LPUSH" => list::cmd_push(self, &ks, args, true),
            "RPUSH" => list::cmd_push(self, &ks, args, false),
            "LPOP" => list::cmd_pop(self, &ks, args, true),
            "RPOP" => list::cmd_pop(self, &ks, args, false),
            "LRANGE" => list::cmd_lrange(self, &ks, args),
            "LLEN" => list::cmd_llen(self, &ks, args),
            // Set commands
            "SADD" => set::cmd_sadd(self, &ks, args),
            "SREM" => set::cmd_srem(self, &ks, args),
            "SMEMBERS" => set::cmd_smembers(self, &ks, args),
            "SISMEMBER" => set::cmd_sismember(self, &ks, args),
            "SCARD" => set::cmd_scard(self, &ks, args),
            // ZSet commands
            "ZADD" => zset::cmd_zadd(self, &ks, args),
            "ZREM" => zset::cmd_zrem(self, &ks, args),
            "ZRANGE" => zset::cmd_zrange(self, &ks, args, session.resp_version),
            "ZSCORE" => zset::cmd_zscore(self, &ks, args),
            "ZCARD" => zset::cmd_zcard(self, &ks, args),
            // Explicit unsupported boundary
            _ => RespValue::error(format!("ERR unsupported command '{name}'")),
        }
    }

    fn cmd_auth(&self, session: &mut SessionState, args: &[Bytes]) -> RespValue {
        let (username, password) = match args.len() {
            1 => ("default", args[0].as_ref()),
            2 => {
                let Ok(u) = std::str::from_utf8(&args[0]) else {
                    return RespValue::error("ERR invalid username");
                };
                (u, args[1].as_ref())
            }
            _ => return arity_err("AUTH"),
        };
        let Ok(password_str) = std::str::from_utf8(password) else {
            return RespValue::error("ERR invalid password");
        };
        let Some(verifier) = &self.auth else {
            return RespValue::error("ERR Client sent AUTH, but no password is set");
        };
        match verifier.verify(username, password_str) {
            Ok(()) => {
                session.authenticated = true;
                RespValue::ok()
            }
            Err(msg) => RespValue::error(msg),
        }
    }

    fn cmd_quit(&self, session: &mut SessionState, args: &[Bytes]) -> RespValue {
        if !args.is_empty() {
            return arity_err("QUIT");
        }
        session.quit_requested = true;
        RespValue::ok()
    }

    fn cmd_ping(args: &[Bytes]) -> RespValue {
        match args.len() {
            0 => RespValue::pong(),
            1 => RespValue::BulkString(args[0].clone()),
            _ => arity_err("PING"),
        }
    }

    fn cmd_select(session: &mut SessionState, args: &[Bytes]) -> RespValue {
        if args.len() != 1 {
            return arity_err("SELECT");
        }
        let Ok(idx) = schema::parse_i64_arg(&args[0]) else {
            return RespValue::error("ERR value is not an integer or out of range");
        };
        if !(0..=i64::from(MAX_DB_INDEX)).contains(&idx) {
            return RespValue::error("ERR DB index is out of range");
        }
        session.db = idx as u8;
        RespValue::ok()
    }

    fn cmd_client(session: &mut SessionState, args: &[Bytes]) -> RespValue {
        let Some(sub_raw) = args.first() else {
            return arity_err("CLIENT");
        };
        let Ok(sub) = std::str::from_utf8(sub_raw) else {
            return RespValue::error("ERR invalid CLIENT subcommand");
        };
        let rest = &args[1..];
        match sub.to_ascii_uppercase().as_str() {
            "ID" => {
                if !rest.is_empty() {
                    return arity_err("CLIENT ID");
                }
                RespValue::integer(session.client_id as i64)
            }
            "GETNAME" => {
                if !rest.is_empty() {
                    return arity_err("CLIENT GETNAME");
                }
                match &session.client_name {
                    Some(name) => RespValue::bulk(name.clone()),
                    None => RespValue::Null,
                }
            }
            "SETNAME" => {
                if rest.len() != 1 {
                    return arity_err("CLIENT SETNAME");
                }
                let Ok(name) = std::str::from_utf8(&rest[0]) else {
                    return RespValue::error("ERR invalid client name");
                };
                if let Err(err) = validate_client_name(name) {
                    return err;
                }
                session.client_name = if name.is_empty() {
                    None
                } else {
                    Some(name.to_owned())
                };
                RespValue::ok()
            }
            "INFO" => {
                if !rest.is_empty() {
                    return arity_err("CLIENT INFO");
                }
                let name = session.client_name.as_deref().unwrap_or("");
                let resp = match session.resp_version {
                    RespVersion::Resp2 => 2,
                    RespVersion::Resp3 => 3,
                };
                RespValue::bulk(format!(
                    "id={} name={} db={} resp={}\n",
                    session.client_id, name, session.db, resp
                ))
            }
            other => RespValue::error(format!("ERR unsupported command 'CLIENT {other}'")),
        }
    }
}

/// Sort-key filter variants for bounded `QueryReq`.
pub(crate) enum QuerySkFilter<'a> {
    All,
    BeginsWith(&'a str),
    Between(&'a str, &'a str),
}

/// Format standard wrong-arity error.
pub(crate) fn arity_err(cmd: &str) -> RespValue {
    RespValue::error(format!("ERR wrong number of arguments for '{cmd}' command"))
}

const INVALID_CLIENT_NAME: &str =
    "ERR Client names cannot contain spaces, newlines or special characters.";

fn validate_client_name(name: &str) -> Result<(), RespValue> {
    if name.bytes().any(|b| b < 0x21) {
        return Err(RespValue::error(INVALID_CLIENT_NAME));
    }
    Ok(())
}
