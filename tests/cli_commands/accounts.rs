//! Per-account configuration (ADR-0043) from the command line: what `config validate`
//! accepts and refuses, and what `azuifer status` shows of each account.

use super::*;
use base64::{Engine as _, engine::general_purpose::STANDARD};

fn key(byte: u8) -> String {
    STANDARD.encode([byte; 32])
}

fn config(dir: &Path, name: &str, accounts: &str) -> String {
    let path = dir.join(name);
    std::fs::write(&path, accounts).unwrap();
    path.to_str().unwrap().to_owned()
}

fn validate(config: &str, extra: &[&str]) -> Output {
    let mut args = vec!["config", "validate", "--config", config, "--in-memory"];
    args.extend_from_slice(extra);
    run(&args)
}

#[test]
fn config_validate_accepts_a_per_account_profile_and_names_each_mistake() {
    let dir = tempfile::tempdir().unwrap();
    let account = |extra: &str| {
        format!(
            "[[accounts]]\nname = \"acct\"\nkeys = [\"{}\"]\n{extra}\n",
            key(1)
        )
    };
    let good = config(
        dir.path(),
        "good.toml",
        &account("hns = true\nversioning = true\nservices = [\"blob\", \"dfs\"]"),
    );
    let output = validate(&good, &[]);
    assert!(output.status.success(), "{}", stderr(&output));

    // The Data Lake service needs a namespace, from the flag or from the list.
    let no_namespace = config(dir.path(), "dfs.toml", &account("services = [\"dfs\"]"));
    let output = validate(&no_namespace, &[]);
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("lists the dfs service but has no hierarchical namespace"),
        "{}",
        stderr(&output)
    );
    let output = validate(&no_namespace, &["--hns-accounts", "acct"]);
    assert!(output.status.success(), "{}", stderr(&output));

    for (label, extra, message) in [
        ("empty", "services = []", "at least one service"),
        (
            "unknown",
            "services = [\"blob\", \"smtp\"]",
            "unknown service `smtp`",
        ),
        (
            "duplicate",
            "services = [\"blob\", \"blob\"]",
            "duplicate service `blob`",
        ),
    ] {
        let bad = config(dir.path(), &format!("{label}.toml"), &account(extra));
        let output = validate(&bad, &[]);
        assert!(!output.status.success(), "{label}");
        let error = stderr(&output);
        assert!(
            error.contains(message) && error.contains("account `acct`"),
            "{label}: {error}"
        );
        assert!(
            !error.contains(&key(1)),
            "{label}: an error must not show a key"
        );
    }

    for (label, extra) in [
        ("an unknown field", "namespace = true"),
        ("a string where a flag goes", "hns = \"yes\""),
        ("a string where a list goes", "services = \"blob\""),
    ] {
        let bad = config(dir.path(), "field.toml", &account(extra));
        let output = validate(&bad, &[]);
        assert!(!output.status.success(), "{label}");
        assert!(
            stderr(&output).contains("invalid configuration TOML"),
            "{label}: {}",
            stderr(&output)
        );
    }

    let twice = format!("{}{}", account(""), account("hns = true"));
    let duplicate = config(dir.path(), "twice.toml", &twice);
    let output = validate(&duplicate, &[]);
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("duplicate account"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn status_lists_each_account_and_what_it_enables_but_never_a_key() {
    let dir = tempfile::tempdir().unwrap();
    let (first, second) = (key(1), key(2));
    let file = config(
        dir.path(),
        "accounts.toml",
        &format!(
            "[[accounts]]\nname = \"lake\"\nkeys = [\"{first}\"]\nhns = true\nversioning = true\n\
             services = [\"blob\", \"dfs\"]\n\
             [[accounts]]\nname = \"mail\"\nkeys = [\"{first}\", \"{second}\"]\nservices = [\"queue\"]\n"
        ),
    );
    let server = Server::start(&["--in-memory", "--config", &file]);
    let output = run(&["status", "--admin-url", &server.admin]);
    assert!(output.status.success(), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("Accounts:"), "{text}");
    assert!(
        text.contains("lake") && text.contains("blob, dfs [hns, versioning]"),
        "{text}"
    );
    assert!(text.contains("mail") && text.contains("queue"), "{text}");
    for secret in [&first, &second] {
        assert!(!text.contains(secret.as_str()), "{text}");
    }

    let output = run(&["status", "--admin-url", &server.admin, "--json"]);
    let body = stdout(&output);
    for secret in [&first, &second] {
        assert!(!body.contains(secret.as_str()), "{body}");
    }
    let json: serde_json::Value = serde_json::from_str(&body).unwrap();
    let names: Vec<&str> = json["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|account| account["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["lake", "mail"], "accounts are listed by name");
    let mail = &json["accounts"][1];
    assert_eq!(
        mail.as_object().unwrap().len(),
        4,
        "name, hns, versioning, services: {mail}"
    );
}

#[test]
fn an_environment_key_replaces_only_the_keys_of_a_file_account() {
    let dir = tempfile::tempdir().unwrap();
    let file = config(
        dir.path(),
        "env.toml",
        &format!(
            "[[accounts]]\nname = \"acct\"\nkeys = [\"{}\"]\nservices = [\"dfs\"]\n",
            key(1)
        ),
    );
    let run_with_env = |hns: bool| {
        let mut command = azuifer();
        command
            .env("AZUIFER_ACCOUNT_NAME", "acct")
            .env("AZUIFER_ACCOUNT_KEY", key(2))
            .args(["config", "validate", "--config", &file, "--in-memory"]);
        if hns {
            command.args(["--hns-accounts", "acct"]);
        }
        command.output().unwrap()
    };
    // The file's `services` survived the environment key, so the namespace rule still applies.
    let output = run_with_env(false);
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("lists the dfs service"),
        "{}",
        stderr(&output)
    );
    let output = run_with_env(true);
    assert!(output.status.success(), "{}", stderr(&output));
}
