use super::*;
use std::fs;

#[test]
fn binary_sources_are_bounded_individually_and_across_the_plan() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("bytes.bin");
    let file = File::create(&source).unwrap();
    file.set_len(MAX_FILE_BYTES as u64 + 1).unwrap();
    let mut inputs = FixtureInputs::new(root.path());
    let load = |inputs: &mut FixtureInputs<'_>| {
        inputs.data(Some("bytes.bin".into()), None, None, Metadata::new())
    };
    assert!(load(&mut inputs).is_err());
    file.set_len(MAX_FILE_BYTES as u64).unwrap();
    for _ in 0..4 {
        assert_eq!(load(&mut inputs).unwrap().bytes.len(), MAX_FILE_BYTES);
    }
    fs::write(source, [0xff]).unwrap();
    assert!(load(&mut inputs).is_err());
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
        assert!(read_relative(root.path(), name, MAX_FILE_BYTES).is_err());
    }
}
