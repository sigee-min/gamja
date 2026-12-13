use super::*;

fn grant(size: usize) -> Value {
    json!({"tenant":"t","user_id":"u","client_id":"c","redirect_uri":"https://example.org",
        "code_challenge":"challenge","code_challenge_method":"S256","passkey":{"signature":"x".repeat(size)}})
}

#[test]
fn authorize_moves_grant_fields_and_rejects_null_challenge() -> Result<()> {
    let body = grant(65536);
    let uri_ptr = req_str(&body, "redirect_uri")?.as_ptr();
    let grant_req = idp_oauth::decode_authorize(body)?;
    assert_eq!(grant_req.redirect_uri.as_ptr(), uri_ptr);
    let mut invalid = grant(0);
    invalid["code_challenge"] = Value::Null;
    assert!(matches!(
        idp_oauth::decode_authorize(invalid),
        Err(Error::InvalidArgument(_))
    ));
    Ok(())
}
