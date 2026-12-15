fn main() -> serde_json::Result<()> {
    println!(
        "{}",
        serde_json::to_string_pretty(&stack::spec::json_schema())?
    );
    Ok(())
}
