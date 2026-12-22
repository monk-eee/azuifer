use super::*;
use std::fs::File;

#[test]
fn fixtures_share_one_memory_budget_whatever_their_number_or_size() {
    let root = tempfile::tempdir().unwrap();
    let file = File::create(root.path().join("bytes.bin")).unwrap();
    // Above the 4 MiB and 16 MiB that used to be fixed.
    let size = 6 * 1024 * 1024;
    file.set_len(size).unwrap();
    let memory = Budget::from(3 * size + 1);
    let mut inputs = FixtureInputs::new(root.path(), &memory);
    let load = |inputs: &mut FixtureInputs| {
        inputs.data(Some("bytes.bin".into()), None, None, Metadata::new())
    };
    for _ in 0..3 {
        assert_eq!(load(&mut inputs).unwrap().bytes.len() as u64, size);
    }
    let error = load(&mut inputs).err().unwrap().to_string();
    assert!(error.contains("`bytes.bin`"), "{error}");
    assert!(error.contains("the 1 bytes of memory left"), "{error}");
    assert!(error.contains("--memory-limit"), "{error}");
    inputs.charge(1).unwrap();
    let error = inputs.charge(1).unwrap_err().to_string();
    assert!(error.contains("--memory-limit"), "{error}");
    let held = inputs.into_held();
    assert!(memory.reserve(1).is_none(), "nothing is left for content");
    drop(held);
    assert!(memory.reserve(3 * size + 1).is_some());
}

#[test]
fn a_missing_source_names_the_fixture_file() {
    let root = tempfile::tempdir().unwrap();
    let error = FixtureInputs::new(root.path(), &Budget::from(1024))
        .data(Some("missing.bin".into()), None, None, Metadata::new())
        .err()
        .unwrap()
        .to_string();
    assert!(
        error.contains("could not resolve fixture file `missing.bin`"),
        "{error}"
    );
}

#[cfg(unix)]
#[test]
fn source_links_are_refused_at_the_leaf_and_in_parent_components() {
    use std::os::unix::fs::symlink;
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("data"), b"outside").unwrap();
    symlink(outside.path(), root.path().join("linked-dir")).unwrap();
    symlink(outside.path().join("data"), root.path().join("linked-file")).unwrap();
    for name in ["linked-dir/data", "linked-file"] {
        let error = FixtureInputs::new(root.path(), &Budget::from(1024))
            .data(Some(name.into()), None, None, Metadata::new())
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("link"), "{name}: {error}");
    }
}
