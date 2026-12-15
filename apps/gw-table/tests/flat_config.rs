use gamja_gw_table::TableGatewayConfig;

#[test]
fn flat_config_contract() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let cfg = gateway_kit::config::test_support::assert_flat_config::<TableGatewayConfig>(
        env!("CARGO_BIN_EXE_gamja-gw-table"),
        &dir.path().join("gateway.toml"),
        8000,
        r#"request_timeout_seconds = 4
default_rcu = 110
default_wcu = 55"#,
        |input| Ok(toml::from_str(input)?),
    )?;
    assert_eq!(cfg.effective_body_read_timeout_seconds(), 4);
    assert_eq!((cfg.default_rcu, cfg.default_wcu), (110, 55));
    Ok(())
}
