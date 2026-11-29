use std::process::Command;

fn run(tmp: &std::path::Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_krantz"))
        .env("XDG_CONFIG_HOME", tmp.join("config"))
        .env("XDG_STATE_HOME", tmp.join("state"))
        .env("XDG_DATA_HOME", tmp.join("data"))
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
fn init_without_journal_does_not_create_a_journal_root() {
    let tmp = tempfile::tempdir().unwrap();
    let out = run(tmp.path(), &["init"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !tmp.path().join("data/krantz/journal").exists(),
        "init must not create a journal root without --journal"
    );
}

#[test]
fn init_journal_creates_only_the_sample_project() {
    let tmp = tempfile::tempdir().unwrap();
    let out = run(tmp.path(), &["init", "--journal"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let project = tmp.path().join("data/krantz/journal/journal");
    assert!(project.join("PROJECT.md").is_file());
    assert!(
        !project.join("SUMMARY.md").exists(),
        "init --journal must not write a summary"
    );
    assert!(
        !project.join("threads").exists(),
        "init --journal must not write a thread"
    );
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

#[test]
fn classify_accepts_an_account_flag() {
    let tmp = tempfile::tempdir().unwrap();
    let eml = tmp.path().join("message.eml");
    std::fs::write(&eml, "From: a@b\r\nSubject: x\r\n\r\nbody\r\n").unwrap();
    let out = run(
        tmp.path(),
        &[
            "classify",
            "--eml",
            eml.to_str().unwrap(),
            "--account",
            "work",
            "--json",
        ],
    );
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("loading configuration"),
        "clap must accept --account and reach config loading: {stderr}"
    );
    assert!(
        !stderr.contains("unexpected argument"),
        "the CLI must accept --account: {stderr}"
    );
}

#[test]
fn classify_accepts_eml_and_reports_a_missing_config() {
    let tmp = tempfile::tempdir().unwrap();
    let eml = tmp.path().join("message.eml");
    std::fs::write(&eml, "From: a@b\r\nSubject: x\r\n\r\nbody\r\n").unwrap();
    let out = run(
        tmp.path(),
        &["classify", "--eml", eml.to_str().unwrap(), "--json"],
    );
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("loading configuration"),
        "clap must accept --eml and reach config loading: {stderr}"
    );
    assert!(
        !stderr.contains("unexpected argument"),
        "the CLI must accept --eml: {stderr}"
    );
}

#[test]
fn setup_without_a_tty_fails_and_points_at_init() {
    let tmp = tempfile::tempdir().unwrap();
    for args in [&["setup"][..], &["setup", "--force"][..]] {
        let out = run(tmp.path(), args);
        assert!(!out.status.success(), "setup must refuse without a TTY");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("krantz init"),
            "the refusal must point at the non-interactive alternative: {stderr}"
        );
        assert!(
            stderr.contains("terminal"),
            "the refusal must say a terminal is required: {stderr}"
        );
        assert!(
            !tmp.path().join("config/krantz/config.toml").exists(),
            "a refused setup must not write a config"
        );
    }
}
