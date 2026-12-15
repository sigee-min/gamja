#[test]
fn ordered_keys_preserve_byte_order() {
    let keys = ["a", "a\0", "a\0x", "a\u{1}", "a-", "a/", "감"];
    let mut orig = keys.to_vec();
    orig.sort();
    let mut enc: Vec<_> = keys
        .into_iter()
        .map(|k| (super::super::ordered_key(k), k))
        .collect();
    enc.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(enc.into_iter().map(|(_, k)| k).collect::<Vec<_>>(), orig);
}
