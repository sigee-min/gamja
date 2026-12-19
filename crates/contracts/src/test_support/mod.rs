//! Minimal key-assertion helper retained in `contracts` for inline contract tests.
//!
//! All reusable in-memory port fakes live in the `contracts-test-support` crate.
//! The empty `test-support` feature remains only for `assert_required_keys` and
//! `table::{decision::TestDecisions, expr::count_expr_validations}`.

/// Check required keys against the serialized writer, including explicit nulls.
pub fn assert_required_keys<T: serde::Serialize + serde::de::DeserializeOwned>(
    record: &T,
    required: &[&str],
    nullable: &[&str],
) {
    let encode =
        |row: &T| serde_json::to_value(row).unwrap_or_else(|err| panic!("serialize record: {err}"));
    let decode =
        |value: &serde_json::Value| serde_json::from_slice::<T>(&serde_json::to_vec(value)?);
    let round_trip = |value: &serde_json::Value| {
        let row = decode(value).unwrap_or_else(|err| panic!("deserialize record: {err}"));
        assert_eq!(&encode(&row), value);
    };
    let current = encode(record);
    round_trip(&current);
    for &key in required.iter().chain(nullable) {
        let mut changed = current.clone();
        assert!(
            changed
                .as_object_mut()
                .and_then(|map| map.remove(key))
                .is_some(),
            "writer omitted {key}"
        );
        assert!(decode(&changed).is_err(), "accepted missing {key}");
        changed[key] = serde_json::Value::Null;
        if nullable.contains(&key) {
            round_trip(&changed);
        } else {
            assert!(decode(&changed).is_err(), "accepted null {key}");
        }
    }
}
