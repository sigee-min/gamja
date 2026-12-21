//! Single-authority `TablePort` DDB command engine and session state.

mod connection;
mod generation;
pub mod hash;
pub mod key_scan;
pub mod list;
mod multi_get;
mod removal;
pub mod schema;
pub mod set;
pub(crate) mod storage;
pub mod string;
pub mod zset;

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use contracts::table::{
    TableId, TablePort,
    kv_branch::{Binding, KvBranchPort},
};
use model::cache::ShardedCache;
use model::time::Clock;

use crate::auth::AuthVerifier;
use crate::resp::{
    MAX_FRAME_BYTES, RespValue, RespVersion, encoded_len,
    encoder::{aggregate_header_len, map_header_len},
};

/// Bytes still available after the elements, excluding the variable-width
/// outer header. Recheck that header at each append, including digit changes.
#[derive(Clone, Copy)]
struct ReplyBudget {
    remaining: usize,
    version: RespVersion,
}

impl ReplyBudget {
    fn new(limit: usize, version: RespVersion) -> Self {
        Self {
            remaining: limit,
            version,
        }
    }

    fn exceeded() -> RespValue {
        RespValue::error("ERR collection exceeds response frame limit")
    }

    fn page_limit(&self, max: usize) -> usize {
        // TablePort limits rows, not bytes. One row is the smallest probe.
        (self.remaining / contracts::table::MAX_ITEM_BYTES).clamp(1, max)
    }

    fn next_batch<'a, T>(&self, rest: &mut &'a [T]) -> Option<&'a [T]> {
        if rest.is_empty() {
            return None;
        }
        let count = rest
            .len()
            .min(self.page_limit(contracts::table::MAX_BATCH_GET_ITEMS));
        rest.split_off(..count)
    }

    fn charge(&mut self, header: usize, values: &[RespValue]) -> Result<(), RespValue> {
        self.remaining = values
            .iter()
            .try_fold(self.remaining, |left, value| {
                left.checked_sub(encoded_len(value, self.version))
            })
            .filter(|left| *left >= header)
            .ok_or_else(Self::exceeded)?;
        Ok(())
    }

    fn reserve_scan_frame(&mut self, cursor: &RespValue) -> Result<(), RespValue> {
        let outer = aggregate_header_len(2);
        self.charge(
            outer + aggregate_header_len(0),
            std::slice::from_ref(cursor),
        )?;
        self.remaining -= outer;
        Ok(())
    }

    fn replace_scan_cursor(
        &mut self,
        reserved: &RespValue,
        cursor: &RespValue,
        count: usize,
    ) -> Result<(), RespValue> {
        self.remaining += encoded_len(reserved, self.version);
        self.charge(aggregate_header_len(count), std::slice::from_ref(cursor))
    }

    fn push_scored(
        &mut self,
        out: &mut Vec<RespValue>,
        pair: [RespValue; 2],
    ) -> Result<(), RespValue> {
        match self.version {
            RespVersion::Resp2 => {
                self.charge(aggregate_header_len(out.len() + pair.len()), &pair)?;
                out.extend(pair);
            }
            RespVersion::Resp3 => {
                self.remaining = self
                    .remaining
                    .checked_sub(aggregate_header_len(pair.len()))
                    .ok_or_else(Self::exceeded)?;
                self.charge(aggregate_header_len(out.len() + 1), &pair)?;
                out.push(RespValue::Array(Vec::from(pair)));
            }
        }
        Ok(())
    }

    fn push(&mut self, out: &mut Vec<RespValue>, value: RespValue) -> Result<(), RespValue> {
        self.charge(
            aggregate_header_len(out.len() + 1),
            std::slice::from_ref(&value),
        )?;
        out.push(value);
        Ok(())
    }

    fn empty(self, value: RespValue) -> RespValue {
        if encoded_len(&value, self.version) <= self.remaining {
            value
        } else {
            Self::exceeded()
        }
    }
}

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
    pub branch: Option<Binding>,
    /// Currently selected logical database (`0..=15`).
    pub db: u8,
    /// Active channel and pattern subscriptions bound to this database.
    pub sub_count: usize,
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
            branch: None,
            db: 0,
            sub_count: 0,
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

    fn set_client_name(&mut self, name: &str) {
        self.client_name = (!name.is_empty()).then(|| name.to_owned());
    }

    pub fn pubsub_scope(&self) -> Keyspace {
        let mut scope = self.keyspace();
        if let Some(binding) = &self.branch {
            scope.cluster.push('@');
            scope.cluster.push_str(&binding.incarnation);
        }
        scope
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
                name = Some(parse_client_name(raw)?);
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
            session.set_client_name(name);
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
pub(crate) enum ScanCursorState {
    Keys {
        stripe: u8,
        resume_after_sk: Option<String>,
    },
    Members {
        pk: String,
        prefix: String,
        sk: String,
    },
}

enum Storage {
    Main(Arc<dyn TablePort>),
    Branch(Arc<dyn KvBranchPort>, Binding),
}

/// Single-authority `TablePort` KVStore command engine.
pub struct KvEngine {
    table_id: TableId,
    table: Storage,
    clock: Arc<dyn Clock>,
    auth: Option<Arc<dyn AuthVerifier>>,
    scan_cursors: ShardedCache<(Keyspace, u64), ScanCursorState>,
    next_scan_cursor: AtomicU64,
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
            table: Storage::Main(table),
            clock,
            auth,
            scan_cursors: ShardedCache::new(MAX_SCAN_CURSORS),
            next_scan_cursor: AtomicU64::new(1),
        }
    }

    pub fn for_branch(&self, port: Arc<dyn KvBranchPort>, binding: Binding) -> Self {
        Self {
            table_id: self.table_id,
            table: Storage::Branch(port, binding),
            clock: self.clock.clone(),
            auth: self.auth.clone(),
            scan_cursors: ShardedCache::new(MAX_SCAN_CURSORS),
            next_scan_cursor: AtomicU64::new(1),
        }
    }

    fn next_scan_token(&self) -> u64 {
        loop {
            let token = self.next_scan_cursor.fetch_add(1, Ordering::Relaxed);
            if token != 0 {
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
        self.dispatch(
            session,
            cmd,
            ReplyBudget::new(MAX_FRAME_BYTES, session.resp_version),
        )
    }

    /// Limit collection replies to the remaining connection allowance.
    pub fn execute_with_budget(
        &self,
        session: &mut SessionState,
        cmd: &[Bytes],
        remaining: &mut usize,
    ) -> RespValue {
        let budget = ReplyBudget::new(*remaining, session.resp_version);
        let reply = self.dispatch(session, cmd, budget);
        *remaining = remaining.saturating_sub(encoded_len(&reply, session.resp_version));
        reply
    }

    fn dispatch(
        &self,
        session: &mut SessionState,
        cmd: &[Bytes],
        budget: ReplyBudget,
    ) -> RespValue {
        match (&self.table, &session.branch) {
            (Storage::Main(_), None) => {}
            (Storage::Branch(_, b), Some(bound))
                if bound == b
                    && b.selector.namespace == session.namespace
                    && b.selector.cluster == session.cluster => {}
            _ => return RespValue::error("NOPERM invalid branch binding"),
        }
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
            "HSCAN" | "SSCAN" => {
                key_scan::members(self, &ks, args, budget, &name).unwrap_or_else(|e| e)
            }
            "SCAN" => key_scan::cmd_scan(self, &ks, args, budget),
            // String commands
            "GET" => string::cmd_get(self, &ks, args),
            "SET" => string::cmd_set(self, &ks, args),
            "MGET" => string::cmd_mget(self, &ks, args, budget),
            "MSET" => string::cmd_mset(self, &ks, args),
            "INCR" => string::cmd_incr_by(self, &ks, args, Some(1)),
            "DECR" => string::cmd_incr_by(self, &ks, args, Some(-1)),
            "INCRBY" => string::cmd_incr_by(self, &ks, args, None),
            // Hash commands
            "HGET" => hash::cmd_hget(self, &ks, args),
            "HSET" => hash::cmd_hset(self, &ks, args),
            "HMGET" => hash::cmd_hmget(self, &ks, args, budget),
            "HGETALL" => hash::cmd_hgetall(self, &ks, args, budget),
            "HDEL" => hash::cmd_hdel(self, &ks, args),
            "HINCRBY" => hash::cmd_hincrby(self, &ks, args),
            // List commands
            "LPUSH" => list::cmd_push(self, &ks, args, true),
            "RPUSH" => list::cmd_push(self, &ks, args, false),
            "LPOP" => list::cmd_pop(self, &ks, args, true, budget),
            "RPOP" => list::cmd_pop(self, &ks, args, false, budget),
            "LRANGE" => list::cmd_lrange(self, &ks, args, budget),
            "LLEN" => self.cmd_cardinality(&ks, args, &name, KeyType::List),
            // Set commands
            "SADD" => set::cmd_sadd(self, &ks, args),
            "SREM" => set::cmd_srem(self, &ks, args),
            "SMEMBERS" => set::cmd_smembers(self, &ks, args, budget),
            "SISMEMBER" => set::cmd_sismember(self, &ks, args),
            "SCARD" => self.cmd_cardinality(&ks, args, &name, KeyType::Set),
            // ZSet commands
            "ZADD" => zset::cmd_zadd(self, &ks, args),
            "ZREM" => zset::cmd_zrem(self, &ks, args),
            "ZRANGE" => zset::cmd_zrange(self, &ks, args, budget),
            "ZSCORE" => zset::cmd_zscore(self, &ks, args),
            "ZCARD" => self.cmd_cardinality(&ks, args, &name, KeyType::ZSet),
            // Explicit unsupported boundary
            _ => RespValue::error(format!("ERR unsupported command '{name}'")),
        }
    }

    /// Encode `key`, load its live metadata once, and reject wrong key kinds.
    pub(super) fn read_collection_meta(
        &self,
        ks: &Keyspace,
        key: &[u8],
        expected: KeyType,
    ) -> Result<Option<(String, KeyMeta)>, RespValue> {
        let pk = schema::data_pk(ks, key)?;
        let Some(meta) = self.get_live_meta(&pk)? else {
            return Ok(None);
        };
        if meta.kind != expected {
            return Err(RespValue::error(ERR_WRONGTYPE));
        }
        Ok(Some((pk, meta)))
    }

    /// Shared cardinality dispatch for `LLEN`, `SCARD`, and `ZCARD`.
    fn cmd_cardinality(
        &self,
        ks: &Keyspace,
        args: &[Bytes],
        cmd: &str,
        expected: KeyType,
    ) -> RespValue {
        if args.len() != 1 {
            return arity_err(cmd);
        }
        match self.read_collection_meta(ks, &args[0], expected) {
            Ok(Some((_, meta))) => RespValue::integer(meta.len as i64),
            Ok(None) => RespValue::integer(0),
            Err(e) => e,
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

/// Validate arity, raw operand count, data key, and ordered unique operands.
pub(super) fn prepare_operands<'a>(
    ks: &Keyspace,
    args: &'a [Bytes],
    cmd: &str,
    noun: &str,
    validate: impl Fn(&[u8]) -> Result<(), RespValue>,
) -> Result<(String, Vec<&'a [u8]>), RespValue> {
    if args.len() < 2 {
        return Err(arity_err(cmd));
    }
    let operands = &args[1..];
    if operands.len() > MAX_CMD_KEYS {
        return Err(RespValue::error(format!(
            "ERR too many {noun} (max {MAX_CMD_KEYS})"
        )));
    }
    let pk = schema::data_pk(ks, &args[0])?;
    let mut seen = HashSet::with_capacity(operands.len());
    let mut unique = Vec::with_capacity(operands.len());
    for operand in operands {
        let raw = operand.as_ref();
        validate(raw)?;
        if seen.insert(raw) {
            unique.push(raw);
        }
    }
    Ok((pk, unique))
}

const INVALID_CLIENT_NAME: &str =
    "ERR Client names cannot contain spaces, newlines or special characters.";

/// Parse the UTF-8 name for HELLO and CLIENT SETNAME. The empty name clears it.
pub fn parse_client_name(raw: &[u8]) -> Result<&str, RespValue> {
    let name = std::str::from_utf8(raw).map_err(|_| RespValue::error("ERR invalid client name"))?;
    if name.len() > 128 || name.bytes().any(|b| b < 0x21) {
        return Err(RespValue::error(INVALID_CLIENT_NAME));
    }
    Ok(name)
}
