use gamja_gw_rdb::RdbGatewayConfig;

#[test]
fn flat_config_contract() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let cfg = gateway_kit::config::test_support::assert_flat_config::<RdbGatewayConfig>(
        env!("CARGO_BIN_EXE_gamja-gw-rdb"),
        &dir.path().join("gateway.toml"),
        5432,
        r#"data_api_bind = "127.0.0.1:18003"
pg_tls.mode = "direct""#,
        |input| Ok(toml::from_str(input)?),
    )?;
    assert_eq!(cfg.data_api_bind.port(), 18003);
    assert_eq!(cfg.pg_tls.mode, gamja_gw_rdb::PgTlsMode::Direct);
    assert!(serde_json::from_str::<RdbGatewayConfig>(r#"{"pg_tls":{"bad":1}}"#).is_err());
    Ok(())
}
