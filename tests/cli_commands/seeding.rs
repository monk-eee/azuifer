//! CLI `config validate` coverage for declarative startup resource seeding (ADR-0062).

use super::*;
use base64::{Engine as _, engine::general_purpose::STANDARD};

fn key(byte: u8) -> String {
    STANDARD.encode([byte; 32])
}

fn write_cfg(dir: &Path, name: &str, text: &str) -> String {
    let path = dir.join(name);
    std::fs::write(&path, text).unwrap();
    path.to_str().unwrap().to_owned()
}

fn validate(config: &str, extra: &[&str]) -> Output {
    let mut args = vec!["config", "validate", "--config", config, "--in-memory"];
    args.extend_from_slice(extra);
    run(&args)
}

#[test]
fn config_validate_checks_seed_names_duplicates_service_limits_and_never_leaks_keys() {
    let dir = tempfile::tempdir().unwrap();
    let k = key(3);
    let valid = write_cfg(
        dir.path(),
        "valid.toml",
        &format!(
            r#"
[[accounts]]
name = "appacct"
keys = ["{k}"]
hns = true
containers = ["uploads", {{ name = "public", public_access = "blob", metadata = {{ env = "dev" }} }}]
queues = ["jobs", {{ name = "audit", metadata = {{ owner = "sec" }} }}]
tables = ["Users", "Orders"]
shares = ["docs", {{ name = "posix", protocol = "NFS", quota_gib = 100 }}]
"#
        ),
    );
    let ok = validate(&valid, &[]);
    assert!(ok.status.success(), "{}", stderr(&ok));
    // Reusing the same config with `--services blob` still validates cleanly.
    let ok_subset = validate(&valid, &["--services", "blob"]);
    assert!(ok_subset.status.success(), "{}", stderr(&ok_subset));

    // Invalid names, case-insensitive table duplicates, disabled-service seeds, unknown fields.
    for (name, extra, needle) in [
        (
            "bad-container.toml",
            r#"containers = ["Bad_Container"]"#,
            "invalid container name",
        ),
        (
            "dup-table.toml",
            r#"tables = ["Orders", "orders"]"#,
            "duplicate table",
        ),
        (
            "bad-share-quota.toml",
            r#"shares = [{ name = "docs", quota_gib = 0 }]"#,
            "invalid quota_gib",
        ),
        (
            "disabled-queue.toml",
            r#"services = ["blob"]
queues = ["jobs"]"#,
            "excludes `queue`",
        ),
        (
            "unknown-nested.toml",
            r#"containers = [{ name = "okname", unknown_opt = 1 }]"#,
            "invalid configuration TOML",
        ),
    ] {
        let path = write_cfg(
            dir.path(),
            name,
            &format!("[[accounts]]\nname = \"appacct\"\nkeys = [\"{k}\"]\n{extra}\n"),
        );
        let out = validate(&path, &[]);
        assert!(!out.status.success(), "{name} should fail validation");
        let err = stderr(&out);
        assert!(
            err.contains(needle),
            "{name}: expected `{needle}` in `{err}`"
        );
        assert!(!err.contains(&k), "{name}: error leaked Shared Key: {err}");
    }
}
