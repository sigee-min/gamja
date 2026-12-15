//! Connection commands for the KV engine.

use bytes::Bytes;

use super::{KvEngine, MAX_DB_INDEX, SessionState, arity_err, parse_client_name, schema};
use crate::resp::{RespValue, RespVersion};

impl KvEngine {
    pub(super) fn cmd_auth(&self, session: &mut SessionState, args: &[Bytes]) -> RespValue {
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

    pub(super) fn cmd_quit(&self, session: &mut SessionState, args: &[Bytes]) -> RespValue {
        if !args.is_empty() {
            return arity_err("QUIT");
        }
        session.quit_requested = true;
        RespValue::ok()
    }

    pub(super) fn cmd_ping(args: &[Bytes]) -> RespValue {
        match args.len() {
            0 => RespValue::pong(),
            1 => RespValue::BulkString(args[0].clone()),
            _ => arity_err("PING"),
        }
    }

    pub(super) fn cmd_select(session: &mut SessionState, args: &[Bytes]) -> RespValue {
        if args.len() != 1 {
            return arity_err("SELECT");
        }
        let Ok(idx) = schema::parse_i64_arg(&args[0]) else {
            return RespValue::error("ERR value is not an integer or out of range");
        };
        if !(0..=i64::from(MAX_DB_INDEX)).contains(&idx) {
            return RespValue::error("ERR DB index is out of range");
        }
        if session.sub_count > 0 && session.db != idx as u8 {
            return RespValue::error("ERR unsubscribe before changing databases");
        }
        session.db = idx as u8;
        RespValue::ok()
    }

    pub(super) fn cmd_client(session: &mut SessionState, args: &[Bytes]) -> RespValue {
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
                match parse_client_name(&rest[0]) {
                    Ok(name) => session.set_client_name(name),
                    Err(err) => return err,
                }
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
