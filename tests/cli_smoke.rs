use std::process::Command;

fn run(tmp: &std::path::Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_krantz"))
        .env("XDG_CONFIG_HOME", tmp.join("config"))
        .env("XDG_STATE_HOME", tmp.join("state"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn init_creates_config_and_categories() {
    let tmp = tempfile::tempdir().unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_krantz"))
        .env("XDG_CONFIG_HOME", tmp.path().join("config"))
        .env("XDG_STATE_HOME", tmp.path().join("state"))
        .arg("init")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(tmp.path().join("config/krantz/config.toml").is_file());
    assert!(tmp.path().join("config/krantz/categories.md").is_file());
}

#[test]
fn check_without_a_config_fails_on_the_first_check() {
    let tmp = tempfile::tempdir().unwrap();
    let out = run(tmp.path(), &["check"]);
    assert!(!out.status.success(), "check must exit non-zero");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.starts_with("fail: config:"),
        "the first check must fail and say why: {stdout}"
    );
    assert!(
        !stdout.contains("ok:"),
        "nothing may pass after a failure: {stdout}"
    );
}
