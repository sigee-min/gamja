use super::*;
use contracts::table::{MAX_NUMBER_EXPONENT, MAX_NUMBER_STR_BYTES};

const TABLE_ID: TableId = TableId(0x0102_0304_0506_0708);
const INDEX_ID: u32 = 0x1122_332f;
const DOC_ID: u32 = 0x8090_a0b0;
const SEQUENCE: u64 = 0xf102_0304_0506_0708;

#[test]
fn table_and_index_keys_match_golden_bytes() -> Result<()> {
    let pk = KeyScalar::String("p/".into());
    let sk = KeyScalar::Binary(vec![0, 0xff]);
    let key = TableKey {
        pk,
        sk: Some(sk.clone()),
    };
    assert_eq!(
        table_prefix(TABLE_ID)?,
        b"\x82tbl/\x01\x02\x03\x04\x05\x06\x07\x08"
    );
    assert_eq!(global_meta_key(b"x")?, b"\x82tbl/\0\0\0\0\0\0\0\0/meta/x");
    assert_eq!(
        row_key(TABLE_ID, &key)?,
        b"\x82tbl/\x01\x02\x03\x04\x05\x06\x07\x08/row/\x10p/\0\0/\x30\0\xff\xff\0\0",
    );
    assert_eq!(
        lsi_key(TABLE_ID, INDEX_ID, &key.pk, &sk, &sk)?,
        b"\x82tbl/\x01\x02\x03\x04\x05\x06\x07\x08/lsi/\x11\x22\x33//\x10p/\0\0/\x30\0\xff\xff\0\0/\x30\0\xff\xff\0\0",
    );
    assert_eq!(
        gsi_key(TABLE_ID, INDEX_ID, &key.pk, None, &key)?,
        b"\x82tbl/\x01\x02\x03\x04\x05\x06\x07\x08/gsi/\x11\x22\x33//\x10p/\0\0//\x10p/\0\0/\x30\0\xff\xff\0\0",
    );
    Ok(())
}

#[test]
fn numeric_keys_match_golden_bytes() -> Result<()> {
    let key = TableKey {
        pk: KeyScalar::Number("-12.30".into()),
        sk: Some(KeyScalar::Number("+1.250e-2".into())),
    };
    let zero = KeyScalar::Number("-0.00".into());
    let upper = KeyScalar::Number("4e99999".into());
    let sk = key.sk.as_ref().unwrap();

    assert_eq!(
        row_pk_prefix(TABLE_ID, &key.pk)?,
        b"\x82tbl/\x01\x02\x03\x04\x05\x06\x07\x08/row/\x20\x01\x7f\xff\xff\xfd\xce\xcd\xcc\xff/",
    );
    assert_eq!(
        key.encode_composite_key()?,
        b"\x20\x01\x7f\xff\xff\xfd\xce\xcd\xcc\xff\x20\x03\x7f\xff\xff\xff125\0",
    );
    assert_eq!(
        row_key(TABLE_ID, &key)?,
        b"\x82tbl/\x01\x02\x03\x04\x05\x06\x07\x08/row/\x20\x01\x7f\xff\xff\xfd\xce\xcd\xcc\xff/\x20\x03\x7f\xff\xff\xff125\0",
    );
    assert_eq!(
        lsi_key(TABLE_ID, INDEX_ID, &key.pk, &zero, sk)?,
        b"\x82tbl/\x01\x02\x03\x04\x05\x06\x07\x08/lsi/\x11\x22\x33//\x20\x01\x7f\xff\xff\xfd\xce\xcd\xcc\xff/\x20\x02/\x20\x03\x7f\xff\xff\xff125\0",
    );
    assert_eq!(
        gsi_key(TABLE_ID, INDEX_ID, &upper, Some(&zero), &key)?,
        b"\x82tbl/\x01\x02\x03\x04\x05\x06\x07\x08/gsi/\x11\x22\x33//\x20\x03\x80\x01\x86\xa04\0/\x20\x02/\x20\x01\x7f\xff\xff\xfd\xce\xcd\xcc\xff/\x20\x03\x7f\xff\xff\xff125\0",
    );
    assert_eq!(
        ttl_key(TABLE_ID, SEQUENCE, &key)?,
        b"\x82tbl/\x01\x02\x03\x04\x05\x06\x07\x08/ttl/\xf1\x02\x03\x04\x05\x06\x07\x08/\x20\x01\x7f\xff\xff\xfd\xce\xcd\xcc\xff/\x20\x03\x7f\xff\xff\xff125\0",
    );
    assert_eq!(
        mig_key(TABLE_ID, &key)?,
        b"\x82tbl/\x01\x02\x03\x04\x05\x06\x07\x08/mig/\x20\x01\x7f\xff\xff\xfd\xce\xcd\xcc\xff/\x20\x03\x7f\xff\xff\xff125\0",
    );
    assert_eq!(
        vec_delta_key(TABLE_ID, INDEX_ID, &key)?,
        b"\x82tbl/\x01\x02\x03\x04\x05\x06\x07\x08/vec_delta/\x11\x22\x33//\x20\x01\x7f\xff\xff\xfd\xce\xcd\xcc\xff/\x20\x03\x7f\xff\xff\xff125\0",
    );
    Ok(())
}

#[test]
fn scalar_encoders_enforce_decimal_bounds() -> Result<()> {
    assert_eq!(
        KeyScalar::Number("1e-100001".into()).encode_order_key()?,
        b"\x20\x03\x7f\xfe\x79\x601\0",
    );
    let at_limit = format!("{}1", "0".repeat(MAX_NUMBER_STR_BYTES - 1));
    assert_eq!(
        KeyScalar::Number(at_limit).encode_order_key()?,
        b"\x20\x03\x80\0\0\x011\0",
    );
    for raw in [
        String::new(),
        "１".into(),
        "1.2.3".into(),
        "1e+".into(),
        "1e100000".into(),
        "1e-100002".into(),
        format!("{}1", "0".repeat(MAX_NUMBER_STR_BYTES)),
    ] {
        let invalid = KeyScalar::Number(raw);
        let pk = KeyScalar::Number("1".into());
        let key = TableKey {
            pk: pk.clone(),
            sk: Some(invalid.clone()),
        };
        let valid_base = TableKey {
            pk: pk.clone(),
            sk: None,
        };
        let invalid_pk = TableKey {
            pk: invalid.clone(),
            sk: None,
        };
        for encoded in [
            invalid.encode_order_key(),
            invalid_pk.encode_partition_key(),
            key.encode_composite_key(),
            encode_scalar_prefix(&invalid),
            row_pk_prefix(TABLE_ID, &invalid),
            lsi_pk_prefix(TABLE_ID, INDEX_ID, &invalid),
            gsi_pk_prefix(TABLE_ID, INDEX_ID, &invalid),
            vec_delta_pk_prefix(TABLE_ID, INDEX_ID, &invalid),
            row_key(TABLE_ID, &invalid_pk),
            row_key(TABLE_ID, &key),
            lsi_key(TABLE_ID, INDEX_ID, &invalid, &pk, &pk),
            lsi_key(TABLE_ID, INDEX_ID, &pk, &invalid, &pk),
            lsi_key(TABLE_ID, INDEX_ID, &pk, &pk, &invalid),
            gsi_key(TABLE_ID, INDEX_ID, &invalid, None, &valid_base),
            gsi_key(TABLE_ID, INDEX_ID, &pk, Some(&invalid), &valid_base),
            gsi_key(TABLE_ID, INDEX_ID, &pk, None, &invalid_pk),
            gsi_key(TABLE_ID, INDEX_ID, &pk, None, &key),
            ttl_key(TABLE_ID, SEQUENCE, &key),
            mig_key(TABLE_ID, &key),
            vec_delta_key(TABLE_ID, INDEX_ID, &key),
        ] {
            assert!(
                matches!(encoded, Err(Error::InvalidArgument(_))),
                "{invalid:?}"
            );
        }
    }
    assert!(matches!(
        encode_scalar_prefix(&KeyScalar::Number("1".into())),
        Err(Error::InvalidArgument(_)),
    ));
    Ok(())
}

#[test]
fn pair_encoders_keep_partition_and_sort_key_limits() -> Result<()> {
    use contracts::table::{MAX_PARTITION_KEY_BYTES, MAX_SORT_KEY_BYTES};

    let mut key = TableKey {
        pk: KeyScalar::Binary(vec![0; MAX_PARTITION_KEY_BYTES]),
        sk: Some(KeyScalar::String("x".repeat(MAX_SORT_KEY_BYTES))),
    };
    row_key(TABLE_ID, &key)?;
    key.sk = Some(KeyScalar::Binary(vec![0; MAX_SORT_KEY_BYTES]));
    row_key(TABLE_ID, &key)?;
    for scalar in [
        KeyScalar::String("x".repeat(MAX_SORT_KEY_BYTES + 1)),
        KeyScalar::Binary(vec![0; MAX_SORT_KEY_BYTES + 1]),
    ] {
        // A standalone scalar can be valid while the same value exceeds the pair's sort-key bound.
        scalar.encode_order_key()?;
        key.sk = Some(scalar);
        for encoded in [
            key.encode_composite_key(),
            row_key(TABLE_ID, &key),
            gsi_key(
                TABLE_ID,
                INDEX_ID,
                &KeyScalar::Number("0".into()),
                None,
                &key,
            ),
            ttl_key(TABLE_ID, SEQUENCE, &key),
            mig_key(TABLE_ID, &key),
            vec_delta_key(TABLE_ID, INDEX_ID, &key),
        ] {
            assert!(matches!(encoded, Err(Error::InvalidArgument(_))));
        }
    }
    for pk in [
        KeyScalar::String("x".repeat(MAX_PARTITION_KEY_BYTES + 1)),
        KeyScalar::Binary(vec![0; MAX_PARTITION_KEY_BYTES + 1]),
    ] {
        assert!(matches!(
            row_pk_prefix(TABLE_ID, &pk),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            encode_scalar_prefix(&pk),
            Err(Error::InvalidArgument(_))
        ));
    }
    Ok(())
}

#[test]
fn vector_keys_match_golden_bytes() -> Result<()> {
    let key = TableKey {
        pk: KeyScalar::String("p".into()),
        sk: None,
    };
    assert_eq!(
        vec_delta_key(TABLE_ID, INDEX_ID, &key)?,
        b"\x82tbl/\x01\x02\x03\x04\x05\x06\x07\x08/vec_delta/\x11\x22\x33//\x10p\0\0/",
    );
    assert_eq!(
        vec_list_extent_key(TABLE_ID, INDEX_ID, DOC_ID)?,
        b"\x82tbl/\x01\x02\x03\x04\x05\x06\x07\x08/vec_list/\x11\x22\x33//\x80\x90\xa0\xb0",
    );
    assert_eq!(
        vec_raw_extent_key(TABLE_ID, INDEX_ID, DOC_ID)?,
        b"\x82tbl/\x01\x02\x03\x04\x05\x06\x07\x08/vec_raw/\x11\x22\x33//\x80\x90\xa0\xb0",
    );
    assert_eq!(
        spfresh_dir_key(TABLE_ID, INDEX_ID)?,
        b"\x82tbl/\x01\x02\x03\x04\x05\x06\x07\x08/meta/spfresh_dir/\x11\x22\x33/",
    );
    assert_eq!(
        spfresh_map_key(TABLE_ID, INDEX_ID, b"\x10p\0\0")?,
        b"\x82tbl/\x01\x02\x03\x04\x05\x06\x07\x08/meta/spfresh_map/\x11\x22\x33//\x10p\0\0",
    );
    assert_eq!(
        spfresh_id_key(TABLE_ID, INDEX_ID, SEQUENCE)?,
        b"\x82tbl/\x01\x02\x03\x04\x05\x06\x07\x08/meta/spfresh_id/\x11\x22\x33//\xf1\x02\x03\x04\x05\x06\x07\x08",
    );
    Ok(())
}

fn assert_fixed_suffix<T: std::fmt::Debug + PartialEq>(
    encoded: Vec<u8>,
    golden: &[u8],
    value: T,
    decode: impl Fn(&[u8]) -> Result<T>,
) -> Result<()> {
    assert_eq!(encoded, golden);
    assert_eq!(decode(golden)?, value);
    for len in 0..golden.len() {
        assert!(
            matches!(decode(&golden[..len]), Err(Error::Corruption(_))),
            "truncated {golden:?} at {len}"
        );
    }
    let mut malformed = golden.to_vec();
    malformed.push(0);
    assert!(
        matches!(decode(&malformed), Err(Error::Corruption(_))),
        "trailing byte in {golden:?}"
    );
    malformed.pop();
    malformed[5] ^= 1;
    assert!(
        matches!(decode(&malformed), Err(Error::Corruption(_))),
        "wrong table ID in {golden:?}"
    );
    Ok(())
}

#[test]
fn hybrid_fixed_suffix_keys_match_golden_bytes_and_reject_malformed_keys() -> Result<()> {
    assert_fixed_suffix(
        doc_key_by_id(TABLE_ID, DOC_ID)?,
        b"\x82tbl/\x01\x02\x03\x04\x05\x06\x07\x08/meta/doc_key/\x80\x90\xa0\xb0",
        DOC_ID,
        |key| decode_doc_key_id(TABLE_ID, key),
    )?;
    assert_fixed_suffix(
        sparse_doc_key(TABLE_ID, INDEX_ID, DOC_ID)?,
        b"\x82tbl/\x01\x02\x03\x04\x05\x06\x07\x08/meta/sparse_doc/\x11\x22\x33//\x80\x90\xa0\xb0",
        DOC_ID,
        |key| decode_sparse_doc_id(TABLE_ID, INDEX_ID, key),
    )?;
    assert_fixed_suffix(
        sparse_extent_key(TABLE_ID, INDEX_ID, 31)?,
        b"\x82tbl/\x01\x02\x03\x04\x05\x06\x07\x08/svec/\x11\x22\x33//\0\0\0\x1f",
        31,
        |key| decode_sparse_extent_bucket_id(TABLE_ID, INDEX_ID, key),
    )?;
    assert_fixed_suffix(
        payload_doc_key(TABLE_ID, DOC_ID)?,
        b"\x82tbl/\x01\x02\x03\x04\x05\x06\x07\x08/payload_doc/\x80\x90\xa0\xb0",
        DOC_ID,
        |key| decode_payload_doc_id(TABLE_ID, key),
    )?;
    assert_fixed_suffix(
        mv_extent_key(TABLE_ID, INDEX_ID, DOC_ID)?,
        b"\x82tbl/\x01\x02\x03\x04\x05\x06\x07\x08/mv/\x11\x22\x33//\x80\x90\xa0\xb0",
        DOC_ID,
        |key| decode_mv_extent_doc_id(TABLE_ID, INDEX_ID, key),
    )?;
    let sparse = sparse_doc_key(TABLE_ID, INDEX_ID, DOC_ID)?;
    assert!(matches!(
        decode_sparse_doc_id(TABLE_ID, INDEX_ID + 1, &sparse),
        Err(Error::Corruption(_))
    ));
    let payload = payload_doc_key(TABLE_ID, DOC_ID)?;
    assert!(matches!(
        decode_doc_key_id(TABLE_ID, &payload),
        Err(Error::Corruption(_))
    ));
    Ok(())
}

#[test]
fn sequence_suffix_keys_match_golden_bytes_and_reject_malformed_keys() -> Result<()> {
    assert_fixed_suffix(
        cdc_key(TABLE_ID, SEQUENCE)?,
        b"\x82tbl/\x01\x02\x03\x04\x05\x06\x07\x08/cdc/\xf1\x02\x03\x04\x05\x06\x07\x08",
        SEQUENCE,
        |key| decode_cdc_key(TABLE_ID, key),
    )?;
    assert_fixed_suffix(
        mig_release_key(TABLE_ID, SEQUENCE)?,
        b"\x82tbl/\x01\x02\x03\x04\x05\x06\x07\x08/mig_rel/\xf1\x02\x03\x04\x05\x06\x07\x08",
        SEQUENCE,
        |key| decode_mig_release_key(TABLE_ID, key),
    )
}

#[test]
fn physical_key_limit_includes_the_entire_prefix() -> Result<()> {
    use volume::tree::MAX_KEY_BYTES;

    let cases = [
        (
            meta_prefix(TABLE_ID)?,
            meta_key as fn(TableId, &[u8]) -> Result<Vec<u8>>,
        ),
        (doc_map_prefix(TABLE_ID)?, doc_map_key),
        (
            spfresh_map_prefix(TABLE_ID, INDEX_ID)?,
            |table_id, bytes| spfresh_map_key(table_id, INDEX_ID, bytes),
        ),
    ];
    for (prefix, encode) in cases {
        let mut suffix = vec![b'x'; MAX_KEY_BYTES - prefix.len()];
        let key = encode(TABLE_ID, &suffix)?;
        assert_eq!(key.len(), MAX_KEY_BYTES);
        assert!(key.starts_with(&prefix));
        assert!(key.ends_with(&suffix));
        suffix.push(b'x');
        assert!(matches!(
            encode(TABLE_ID, &suffix),
            Err(Error::InvalidArgument(_))
        ));
    }
    Ok(())
}

#[test]
fn user_table_keys_reject_the_reserved_global_table_id() {
    let invalid = TableId(0);
    for key in [
        row_prefix(invalid),
        gsi_index_prefix(invalid, INDEX_ID),
        vec_list_extent_key(invalid, INDEX_ID, DOC_ID),
        payload_doc_key(invalid, DOC_ID),
    ] {
        assert!(matches!(key, Err(Error::InvalidArgument(_))));
    }
}

#[test]
fn numeric_keys_round_trip_at_literal_boundaries() -> Result<()> {
    for raw in ["-0.00", "+001.200e-3", "1030500", "-700.0300"] {
        let bytes = KeyScalar::Number(raw.into()).encode_order_key()?;
        let (decoded, tail) = decode_order_key(&bytes)?;
        assert!(tail.is_empty());
        assert_eq!(decoded.encode_order_key()?, bytes);
    }
    for sign in ["", "-"] {
        for precision in 1..=MAX_NUMBER_STR_BYTES - sign.len() {
            let digits = "7".repeat(precision);
            for point in [0, precision / 2, precision] {
                let mut mantissa = format!("{sign}{digits}");
                if point < precision {
                    mantissa.insert(sign.len() + point, '.');
                }
                for power in [
                    -MAX_NUMBER_EXPONENT - point as i32,
                    -100,
                    -99,
                    -10,
                    -9,
                    -1,
                    0,
                    1,
                    9,
                    10,
                    99,
                    100,
                    MAX_NUMBER_EXPONENT - point as i32,
                ] {
                    let mut raw = mantissa.clone();
                    if power != 0 {
                        raw.push_str(&format!("e{power}"));
                    }
                    if raw.len() > MAX_NUMBER_STR_BYTES {
                        continue;
                    }
                    let mut bytes = KeyScalar::Number(raw.clone()).encode_order_key()?;
                    let len = bytes.len();
                    bytes.extend_from_slice(b"/custom-739");
                    let (decoded, tail) = decode_order_key(&bytes)
                        .unwrap_or_else(|err| panic!("failed to decode {raw}: {err}"));
                    assert_eq!(tail, b"/custom-739");
                    assert_eq!(decoded.encode_order_key()?, bytes[..len], "{raw}");
                }
            }
        }
    }
    Ok(())
}

#[test]
fn malformed_numeric_keys_fail_closed() -> Result<()> {
    for raw in ["7", "-7"] {
        let bytes = KeyScalar::Number(raw.into()).encode_order_key()?;
        for end in 0..bytes.len() {
            assert!(matches!(
                decode_order_key(&bytes[..end]),
                Err(Error::Corruption(_))
            ));
        }
        let mask = *bytes.last().unwrap();
        for digits in ["", "07", "70", "x", &"1".repeat(MAX_NUMBER_STR_BYTES)] {
            let mut malformed = bytes[..6].to_vec();
            malformed.extend(digits.bytes().map(|b| b ^ mask));
            malformed.push(mask);
            assert!(matches!(
                decode_order_key(&malformed),
                Err(Error::Corruption(_))
            ));
        }
        let mut bad_exp = bytes;
        bad_exp[2..6].fill(mask);
        assert!(matches!(
            decode_order_key(&bad_exp),
            Err(Error::Corruption(_))
        ));
    }
    for bytes in [&b"\x20\x00"[..], b"\x20\x03\x80\0\0\x01"] {
        assert!(matches!(decode_order_key(bytes), Err(Error::Corruption(_))));
    }
    Ok(())
}
