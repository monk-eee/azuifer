use std::{fs, path::Path, process::Command};

#[test]
fn credentials_require_explicit_access_and_cannot_be_implicitly_serialized() {
    let executable = std::env::current_exe().unwrap();
    let dependencies = executable
        .ancestors()
        .skip(1)
        .map(|directory| directory.join("deps"))
        .find(|directory| directory.is_dir())
        .expect("the running Cargo test must have a dependency directory");
    let privacy = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/privacy.rs");
    let scratch = tempfile::tempdir().unwrap();
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let cases = [
        (
            "explicit_access",
            "let _: &String = credential.expose(); let _ = format!(\"{credential:?} {credential}\");",
            None,
        ),
        (
            "implicit_access",
            "let _: &str = &credential;",
            Some("E0308"),
        ),
        ("private_storage", "let _ = &credential.0;", Some("E0616")),
        (
            "implicit_serialization",
            "let _ = serde_json::to_string(&credential);",
            Some("E0277"),
        ),
    ];

    // The positive control prevents missing tools or dependencies from passing the negatives.
    for (name, expression, expected_error) in cases {
        let source = scratch.path().join(format!("{name}.rs"));
        fs::write(
            &source,
            format!(
                "#[path = {privacy:?}] mod privacy;\n\
                 use privacy::Credential;\n\
                 fn main() {{\n\
                   let credential = Credential::new(String::from(\"synthetic-secret\"));\n\
                   {expression}\n\
                 }}\n"
            ),
        )
        .unwrap();
        let output = Command::new(&rustc)
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .args(["--edition=2024", "--emit=metadata", "--crate-name", name])
            .args(["--extern", "data_privacy", "--extern", "serde_json"])
            .arg("-L")
            .arg(format!("dependency={}", dependencies.display()))
            .arg("-o")
            .arg(scratch.path().join(format!("{name}.rmeta")))
            .arg(source)
            .output()
            .unwrap();
        let diagnostics = String::from_utf8_lossy(&output.stderr);
        match expected_error {
            None => assert!(output.status.success(), "{name}: {diagnostics}"),
            Some(code) => {
                assert!(!output.status.success(), "{name} unexpectedly compiled");
                assert!(diagnostics.contains(code), "{name}: {diagnostics}");
            }
        }
    }
}
