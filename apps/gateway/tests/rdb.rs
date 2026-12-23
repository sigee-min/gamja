#![cfg(feature = "rdb")]
mod rdb {
    mod common;
    mod data_api_bounds;
    mod data_api_plane_isolation;
    mod pgwire_copy_bounds;
    mod pgwire_handshake_bounds;
    mod pgwire_tls_admission;
}

#[test]
fn pgwire_uuid_param_matches_sql_grammar() {
    use contracts::rdb::RdbValue::{Null, Uuid};
    use gamja_gateway::rdb::pgwire::types::decode_pg_param as dec;
    let want = 0xa0eebc99_9c0b_4ef8_bb6d_6bb9bd380a11_u128.to_be_bytes();
    for (raw, ok) in [
        ("a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11", true),
        ("  {a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11}  ", true),
        ("{a0ee-bc99-9c0b4ef8-bb6d6bb9-bd380a11}", true),
        ("-a0eebc999c0b4ef8bb6d6bb9bd380a11", false),
        ("a0eebc99--9c0b-4ef8-bb6d-6bb9bd380a11", false),
        ("a0eebc-999c0b4ef8bb6d6bb9bd380a11", false),
        ("{a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11", false),
    ] {
        let got = dec(Some(raw.as_bytes()), 2950, 0);
        if ok {
            assert_eq!(got.ok(), Some(Uuid(want)), "{raw}");
        } else {
            let err = got.err().map(|e| (e.sqlstate(), e.message));
            assert_eq!(err, Some(("22P02", format!("invalid uuid: {raw}"))));
        }
    }
    assert_eq!(dec(Some(&want), 2950, 1).ok(), Some(Uuid(want)));
    assert_eq!(
        dec(Some(&want[..15]), 2950, 1).err().map(|e| e.sqlstate()),
        Some("22P02")
    );
    assert_eq!(dec(None, 2950, 0).ok(), Some(Null));
    assert_eq!(dec(None, 2950, 1).ok(), Some(Null));
}

#[test]
fn pgwire_bytea_param_matches_sql_grammar() {
    use contracts::rdb::RdbValue::{Bytea, Null};
    use gamja_gateway::rdb::pgwire::types::decode_pg_param as dec;
    let err = Err(("22P02", "invalid hex bytea parameter".to_owned()));
    for (raw, want) in [
        ("\\x41", Ok(&b"A"[..])),
        ("\\X41", Ok(b"A")),
        ("\\xaB0f", Ok(b"\xab\x0f")),
        ("\\X00Ff", Ok(b"\x00\xff")),
        ("\\x", Ok(b"")),
        ("\\X", Ok(b"")),
        ("", Ok(b"")),
        ("abc", Ok(b"abc")),
        ("\\x0", err.clone()),
        ("\\X0", err.clone()),
        ("\\xgg", err.clone()),
        ("\\Xgg", err),
    ] {
        let got = dec(Some(raw.as_bytes()), 17, 0).map_err(|e| (e.sqlstate(), e.message));
        assert_eq!(got, want.map(|b| Bytea(b.to_vec())), "{raw}");
    }
    for b in [&b"\\X41"[..], b"\\Xgg", b"\\X0", b""] {
        assert_eq!(dec(Some(b), 17, 1).ok(), Some(Bytea(b.to_vec())));
    }
    let nulls = (dec(None, 17, 0).ok(), dec(None, 17, 1).ok());
    let arr = dec(Some(&[]), 1001, 1).err().map(|e| e.sqlstate());
    assert_eq!((nulls, arr), ((Some(Null), Some(Null)), Some("0A000")));
}

#[test]
fn pgwire_binary_param_needs_a_codec_for_its_declared_type() {
    use contracts::rdb::RdbValue::{Null, Text};
    use gamja_gateway::rdb::pgwire::types::decode_pg_param as dec;
    let text = Ok(Text("abcd".into()));
    for oid in [25, 1043, 1042, 19, 114, 705, 0] {
        assert_eq!(dec(Some(b"abcd"), oid, 1).ok(), text.clone().ok(), "{oid}");
        let err = dec(Some(b"\xff"), oid, 1).map_err(|e| e.sqlstate());
        assert_eq!(err, Err("22P02"), "{oid}");
    }
    for (raw, format, want) in [
        (Some(&b"abcd"[..]), 1, Err("0A000")),
        (Some(b"\xff"), 1, Err("0A000")),
        (Some(b"abcd"), 0, text),
        (None, 1, Ok(Null)),
    ] {
        let got = dec(raw, 1082, format).map_err(|e| e.sqlstate());
        assert_eq!(got, want, "{raw:?} {format}");
    }
}
