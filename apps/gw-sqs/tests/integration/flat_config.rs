use gamja_gw_sqs::SqsGatewayConfig;

#[test]
fn flat_config_contract() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let cfg = gateway_kit::config::test_support::assert_flat_config::<SqsGatewayConfig>(
        env!("CARGO_BIN_EXE_gamja-gw-sqs"),
        &dir.path().join("gateway.toml"),
        8085,
        r#"max_inflight_response_bytes = 402653184"#,
        |input| Ok(toml::from_str(input)?),
    )?;
    assert_eq!(cfg.max_inflight_response_bytes, 402653184);
    Ok(())
}
