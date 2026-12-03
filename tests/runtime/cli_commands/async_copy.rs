//! The `--async-copy-delay-seconds` setting (ADR-0068) through `azuifer config validate`.

use super::{azuifer, run, stderr};

#[test]
fn the_delay_is_accepted_up_to_fourteen_days_and_refused_beyond() {
    for seconds in ["0", "60", "1209600"] {
        let output = run(&["config", "validate", "--async-copy-delay-seconds", seconds]);
        assert!(output.status.success(), "{seconds}: {}", stderr(&output));
    }
    let output = run(&[
        "config",
        "validate",
        "--async-copy-delay-seconds",
        "1209601",
    ]);
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("async-copy-delay-seconds must be between 0 and 1209600"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn the_environment_and_the_file_set_it_with_the_command_line_winning() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("azuifer.toml");
    std::fs::write(&path, "async_copy_delay_seconds = 99999999\n").unwrap();
    let file = path.to_str().unwrap();

    let refused = run(&["config", "validate", "--config", file]);
    assert!(!refused.status.success());
    assert!(stderr(&refused).contains("async-copy-delay-seconds"));

    let overridden = run(&[
        "config",
        "validate",
        "--config",
        file,
        "--async-copy-delay-seconds",
        "30",
    ]);
    assert!(overridden.status.success(), "{}", stderr(&overridden));

    let by_environment = azuifer()
        .args(["config", "validate"])
        .env("AZUIFER_ASYNC_COPY_DELAY_SECONDS", "1209601")
        .output()
        .unwrap();
    assert!(!by_environment.status.success());
    assert!(stderr(&by_environment).contains("async-copy-delay-seconds"));
}

#[test]
fn a_seeded_container_may_name_the_version_level_immutability_flag() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("azuifer.toml");
    let key = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [7u8; 32]);
    std::fs::write(
        &path,
        format!(
            "[[accounts]]\nname = \"seedacct\"\nkeys = [\"{key}\"]\n\
             containers = [{{ name = \"vault\", immutable_storage_with_versioning = true }}]\n"
        ),
    )
    .unwrap();
    let output = run(&["config", "validate", "--config", path.to_str().unwrap()]);
    assert!(output.status.success(), "{}", stderr(&output));

    std::fs::write(
        &path,
        format!(
            "[[accounts]]\nname = \"seedacct\"\nkeys = [\"{key}\"]\n\
             containers = [{{ name = \"vault\", immutable_versioning = true }}]\n"
        ),
    )
    .unwrap();
    let typo = run(&["config", "validate", "--config", path.to_str().unwrap()]);
    assert!(
        !typo.status.success(),
        "a misspelt key must fail validation"
    );
}
