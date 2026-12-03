//! `azuifer init` against the real binary: every flag combination must produce a file that
//! `azuifer config validate` accepts (ADR-0065).

use super::*;

fn combinations() -> Vec<Vec<&'static str>> {
    (0..8)
        .map(|bits| {
            [(1, "--hns"), (2, "--versioning"), (4, "--seed")]
                .into_iter()
                .filter(|(bit, _)| bits & bit != 0)
                .map(|(_, flag)| flag)
                .collect()
        })
        .collect()
}

fn validate(config: &Path) -> Output {
    run(&["config", "validate", "--config", config.to_str().unwrap()])
}

#[test]
fn every_flag_combination_validates_written_to_a_file_or_to_standard_output() {
    let dir = tempfile::tempdir().unwrap();
    for flags in combinations() {
        let file = dir.path().join("from-file.toml");
        let _ = std::fs::remove_file(&file);
        let mut args = vec!["init", "--out", file.to_str().unwrap()];
        args.extend(&flags);
        let written = run(&args);
        assert!(written.status.success(), "{flags:?}: {}", stderr(&written));
        let checked = validate(&file);
        assert!(checked.status.success(), "{flags:?}: {}", stderr(&checked));

        let mut args = vec!["init", "--out", "-"];
        args.extend(&flags);
        let piped = run(&args);
        assert!(piped.status.success(), "{flags:?}: {}", stderr(&piped));
        let text = stdout(&piped);
        assert_eq!(
            text,
            std::fs::read_to_string(&file).unwrap(),
            "{flags:?}: standard output must be exactly the file, with nothing else"
        );
        let piped_file = dir.path().join("from-stdout.toml");
        std::fs::write(&piped_file, text).unwrap();
        assert!(validate(&piped_file).status.success(), "{flags:?}");
    }
}

#[test]
fn the_flags_turn_on_exactly_what_they_name() {
    let none = stdout(&run(&["init", "--out", "-"]));
    assert!(!none.lines().any(|line| line == "[[accounts]]"), "{none}");
    let all = stdout(&run(&[
        "init",
        "--out",
        "-",
        "--hns",
        "--versioning",
        "--seed",
    ]));
    for expected in [
        "hns = true",
        "versioning = true",
        "containers = [\"uploads\"]",
        "shares = [\"docs\"]",
    ] {
        assert!(all.contains(expected), "{expected}\n{all}");
    }
    let hns_only = stdout(&run(&["init", "--out", "-", "--hns"]));
    assert!(hns_only.contains("hns = true") && hns_only.contains("versioning = false"));
    assert!(!hns_only.contains("\ncontainers ="), "{hns_only}");
}

#[test]
fn it_writes_azuifer_toml_in_the_working_directory_by_default() {
    let dir = tempfile::tempdir().unwrap();
    let output = azuifer()
        .current_dir(dir.path())
        .arg("init")
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(stdout(&output).contains("Wrote azuifer.toml"));
    let file = dir.path().join("azuifer.toml");
    assert!(validate(&file).status.success());
    // Validation must not create the data directory the file names.
    assert!(!dir.path().join("azuifer-data").exists());
}

#[test]
fn it_refuses_to_overwrite_without_force_and_replaces_with_it() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("azuifer.toml");
    std::fs::write(&file, "# mine\n").unwrap();

    let refused = run(&["init", "--out", file.to_str().unwrap()]);
    assert!(!refused.status.success());
    let message = stderr(&refused);
    assert!(
        message.contains("already exists") && message.contains("--force"),
        "{message}"
    );
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "# mine\n");

    let forced = run(&["init", "--out", file.to_str().unwrap(), "--force", "--seed"]);
    assert!(forced.status.success(), "{}", stderr(&forced));
    assert!(
        std::fs::read_to_string(&file)
            .unwrap()
            .contains("containers = [\"uploads\"]")
    );
    assert!(validate(&file).status.success());
}

#[test]
fn a_missing_directory_or_a_directory_in_place_of_the_file_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("nope").join("azuifer.toml");
    let output = run(&["init", "--out", missing.to_str().unwrap()]);
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("could not write"),
        "{}",
        stderr(&output)
    );
    assert!(!dir.path().join("nope").exists());

    for force in [false, true] {
        let mut args = vec!["init", "--out", dir.path().to_str().unwrap()];
        if force {
            args.push("--force");
        }
        let output = run(&args);
        assert!(!output.status.success(), "force={force}");
        assert!(dir.path().is_dir());
    }
}

#[test]
fn a_generated_file_that_binds_beyond_loopback_refuses_the_public_key() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("azuifer.toml");
    assert!(
        run(&["init", "--out", file.to_str().unwrap(), "--seed"])
            .status
            .success()
    );
    let config = file.to_str().unwrap();

    let refused = run(&[
        "config", "validate", "--config", config, "--bind", "0.0.0.0",
    ]);
    assert!(!refused.status.success());
    assert!(
        stderr(&refused).contains("public development Shared Key"),
        "{}",
        stderr(&refused)
    );

    // The documented way out: a private key from the environment keeps the account and its seeds.
    let key = "dGVzdC1vbmx5LWF6dWlmZXItY2ktc2VydmljZS1rZXktMDE=";
    let accepted = azuifer()
        .env("AZUIFER_ACCOUNT_KEY", key)
        .args([
            "config", "validate", "--config", config, "--bind", "0.0.0.0",
        ])
        .output()
        .unwrap();
    assert!(accepted.status.success(), "{}", stderr(&accepted));
}
