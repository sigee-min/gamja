use super::*;

#[test]
fn client_decode_moves_uri_and_outer_secret() -> Result<()> {
    for wrapped in [false, true] {
        for size in [16, 65536] {
            let mut body =
                json!({"tenant":"inner","client_id":"app","redirect_uris":["x".repeat(size)]});
            if wrapped {
                body = json!({"tenant":"outer","client":body});
            }
            body["client_secret"] = json!("secret");
            let client = body.get("client").unwrap_or(&body);
            let uri_ptr = client["redirect_uris"][0].as_str().map(str::as_ptr);
            let secret_ptr = req_str(&body, "client_secret")?.as_ptr();
            let (client, secret) = split_client(body)?;
            assert_eq!(req_str(&client, "tenant")?, "inner");
            let input = decode_client(client)?;
            assert_eq!(input.tenant, "inner");
            assert_eq!(Some(input.redirect_uris[0].as_ptr()), uri_ptr);
            assert_eq!(secret.as_deref(), Some("secret"));
            assert_eq!(secret.as_deref().map(str::as_ptr), Some(secret_ptr));
        }
    }
    Ok(())
}

#[test]
fn client_decode_preserves_secret_scope_and_validation() -> Result<()> {
    for invalid in [
        json!({"client":{"client_secret":"nested"}}),
        json!({"client":{"client_secret":"nested"},"client_secret":"outer"}),
        json!({"client_secret":null}),
        json!({"client_secret":""}),
        json!({"client_secret":42}),
    ] {
        assert!(split_client(invalid).is_err());
    }
    for body in [
        json!({"client":null,"tenant":"t","client_id":"c"}),
        json!({"tenant":"t","client_id":"c","client_secret_hash":"injected"}),
        json!({"client":{"tenant":42,"client_id":"c"}}),
    ] {
        assert!(matches!(
            split_client(body).and_then(|(client, _)| decode_client(client)),
            Err(Error::InvalidArgument(_))
        ));
    }
    Ok(())
}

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
