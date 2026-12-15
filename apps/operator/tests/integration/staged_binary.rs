//! The shared CI test graph must also produce the executable used by process-spawning tests.

#[test]
fn staged_binary_is_executable() {
    let path = std::path::Path::new(env!("CARGO_BIN_EXE_gamja-operator"));
    assert!(
        path.is_file(),
        "missing staged executable: {}",
        path.display()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let metadata = path
            .metadata()
            .unwrap_or_else(|err| panic!("{}: {err}", path.display()));
        assert_ne!(
            metadata.permissions().mode() & 0o111,
            0,
            "not executable: {}",
            path.display()
        );
    }
}
