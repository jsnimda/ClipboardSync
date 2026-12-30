use std::process::Command;

#[test]
fn help_and_invalid_arguments_leave_storage_untouched() {
    let dir = tempfile::tempdir().unwrap();
    for (args, success) in [
        (&["--help"][..], true),
        (&["pair", "--help"], true),
        (&["pair", "listen", "-h"], true),
        (&["pair", "connect", "--help"], true),
        (&["pair"], false),
        (&["pair", "connect", "[::1]:0"], false),
        (&["pair", "listen", "bad"], false),
        (
            &["pair", "connect", "127.0.0.1:1", "--peer-key", "missing"],
            false,
        ),
    ] {
        let result = Command::new(env!("CARGO_BIN_EXE_clipsync"))
            .args(args)
            .current_dir(dir.path())
            .env("HOME", dir.path())
            .env("XDG_DATA_HOME", dir.path())
            .env("LOCALAPPDATA", dir.path())
            .output()
            .unwrap();
        assert_eq!(result.status.success(), success);
        if success {
            assert!(String::from_utf8(result.stdout).unwrap().contains("pair"));
        }
        assert!(dir.path().read_dir().unwrap().next().is_none());
    }
}
