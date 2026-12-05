use super::*;
use std::fs::{self, File};

#[test]
fn binary_sources_are_bounded_individually_and_across_the_plan() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("bytes.bin");
    let file = File::create(&source).unwrap();
    file.set_len(MAX_FILE_BYTES as u64 + 1).unwrap();
    let mut inputs = FixtureInputs::new(root.path());
    let load = |inputs: &mut FixtureInputs| {
        inputs.data(Some("bytes.bin".into()), None, None, Metadata::new())
    };
    let error = load(&mut inputs).err().unwrap().to_string();
    assert!(
        error.contains("fixture file exceeds the remaining size limit (4194304 bytes)"),
        "{error}"
    );
    file.set_len(MAX_FILE_BYTES as u64).unwrap();
    for _ in 0..4 {
        assert_eq!(load(&mut inputs).unwrap().bytes.len(), MAX_FILE_BYTES);
    }
    fs::write(source, [0xff]).unwrap();
    let error = load(&mut inputs).err().unwrap().to_string();
    assert!(
        error.contains("fixture file exceeds the remaining size limit (0 bytes)"),
        "{error}"
    );
    let error = inputs
        .data(None, Some("x".into()), None, Metadata::new())
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("fixture content exceeds"), "{error}");
    let error = inputs.charge(1).unwrap_err().to_string();
    assert!(error.contains("fixture payloads exceed 16 MiB"), "{error}");
}

#[test]
fn a_missing_source_names_the_fixture_file() {
    let root = tempfile::tempdir().unwrap();
    let error = FixtureInputs::new(root.path())
        .data(Some("missing.bin".into()), None, None, Metadata::new())
        .err()
        .unwrap()
        .to_string();
    assert!(
        error.contains("could not resolve fixture file `missing.bin`"),
        "{error}"
    );
}

#[test]
fn zero_length_fixtures_still_consume_an_entry() {
    let mut inputs = FixtureInputs::new(Path::new("."));
    let message = || MessageSpec {
        content: String::new(),
        ttl_seconds: None,
        visibility_timeout_seconds: None,
    };
    assert_eq!(
        inputs
            .messages((0..1024).map(|_| message()).collect())
            .unwrap()
            .len(),
        1024
    );
    assert!(inputs.messages(vec![message()]).is_err());
}

#[cfg(unix)]
#[test]
fn source_links_are_refused_at_the_leaf_and_in_parent_components() {
    use std::os::unix::fs::symlink;
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("data"), b"outside").unwrap();
    symlink(outside.path(), root.path().join("linked-dir")).unwrap();
    symlink(outside.path().join("data"), root.path().join("linked-file")).unwrap();
    for name in ["linked-dir/data", "linked-file"] {
        let error = FixtureInputs::new(root.path())
            .data(Some(name.into()), None, None, Metadata::new())
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("link"), "{name}: {error}");
    }
}
