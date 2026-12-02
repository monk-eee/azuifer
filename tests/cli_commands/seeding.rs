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
fn config_validate_checks_fixture_paths_types_and_limits_even_for_inactive_services() {
    let dir = tempfile::tempdir().unwrap();
    let k = key(3);
    let config = |entries: &str| {
        write_cfg(
            dir.path(),
            "fixtures.toml",
            &format!(
                "[[accounts]]\nname = \"fixtureacct\"\nkeys = [\"{k}\"]\nhns = true\n{entries}\n"
            ),
        )
    };
    let file = std::fs::File::create(dir.path().join("large.bin")).unwrap();
    file.set_len(4 * 1024 * 1024 + 1).unwrap();
    let blob = |fields: &str| {
        format!("containers = [{{ name = 'uploads', blobs = [{{ name = 'one', {fields} }}] }}]")
    };
    for (entry, why) in [
        (blob("file = '../outside'"), "relative path"),
        (blob("file = 'sub/../large.bin'"), "relative path"),
        (blob("file = '/absolute'"), "relative path"),
        (blob("file = 'aux.txt'"), "relative path"),
        (blob("file = 'C:\\\\outside'"), "relative path"),
        (blob("file = 'missing.bin'"), "fixture file"),
        (blob("file = 'large.bin'"), "size limit"),
        (blob("content = 'PRIVATE_FIXTURE', file = 'large.bin'"), "exactly one"),
        (blob("tags = { ok = 'tag' }"), "exactly one"),
        (blob("content = '', tags = { 'bad#tag' = 'x' }"), "tags"),
        (blob("content = '', content_type = \"bad\\nvalue\""), "content_type"),
        (blob("content = '', metadata = { 'bad-name' = 'x' }"), "metadata"),
        ("containers = [{name='uploads', blobs=[{name='x/../y', content=''}]}]".into(), "hierarchical"),
        ("shares = [{name='docs', files=[{path='A',content=''}, {path='a/b',content=''}]}]".into(), "directory"),
        ("shares = [{name='docs', files=[{path='a',content=''}, {path='A',content=''}]}]".into(), "duplicate"),
        ("queues = [{name='jobs', messages=[{content='x', ttl_seconds=1, visibility_timeout_seconds=1}]}]".into(), "TTL"),
        ("queues = [{name='jobs', messages=[{content='x', visibility_timeout_seconds=604801}]}]".into(), "visibility"),
        ("tables = [{name='Users', entities=[{PartitionKey='p'}]}]".into(), "entity"),
        ("tables = [{name='Users', entities=[{PartitionKey='p', RowKey='r', Value=nan}]}]".into(), "entity"),
        ("tables = [{name='Users', entities=[{PartitionKey='p', RowKey='r', Count='no', 'Count@odata.type'='Edm.Int32'}]}]".into(), "entity"),
        ("tables = [{name='Users', entities=[{PartitionKey='p',RowKey='r'}, {PartitionKey='p',RowKey='r'}]}]".into(), "duplicate"),
    ] {
        let out = validate(&config(&entry), &["--services", "queue"]);
        let err = stderr(&out);
        assert!(!out.status.success() && err.contains(why), "{entry}: {err}");
        assert!(!err.contains(&k) && !err.contains("PRIVATE_FIXTURE"), "{err}");
    }
    let out = validate(
        &config(&blob("content = 'four'")),
        &["--max-blob-bytes", "3"],
    );
    assert!(!out.status.success() && stderr(&out).contains("max-blob-bytes"));
}

#[test]
fn config_validate_counts_metadata_keys_and_values_added_not_multiplied() {
    let dir = tempfile::tempdir().unwrap();
    let k = key(3);
    let config = |value: usize| {
        write_cfg(
            dir.path(),
            "meta.toml",
            &format!(
                "[[accounts]]\nname = \"metaacct\"\nkeys = [\"{k}\"]\n\
                 containers = [{{ name = 'box', metadata = {{ abcdefgh = '{}' }} }}]\n",
                "v".repeat(value)
            ),
        )
    };
    let ok = validate(&config(8 * 1024 - 8), &[]);
    assert!(ok.status.success(), "{}", stderr(&ok));
    let over = validate(&config(8 * 1024 - 7), &[]);
    assert!(!over.status.success() && stderr(&over).contains("metadata exceeds"));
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
