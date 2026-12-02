use std::{fs, path::Path, process::Command};

#[test]
fn credentials_require_explicit_access_and_cannot_be_implicitly_serialized() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let privacy = root.join("crates/azuifer-core/src/privacy.rs");
    let executable = std::env::current_exe().unwrap();
    let scratch = tempfile::tempdir_in(executable.parent().unwrap()).unwrap();
    let manifest: toml::Value =
        toml::from_str(&fs::read_to_string(root.join("Cargo.toml")).unwrap()).unwrap();
    let dependencies = ["data_privacy", "serde_json"]
        .into_iter()
        .map(|name| {
            (
                name.to_owned(),
                manifest["workspace"]["dependencies"][name].clone(),
            )
        })
        .collect::<toml::Table>();
    let dependencies =
        toml::Table::from_iter([("dependencies".to_owned(), toml::Value::Table(dependencies))]);
    fs::write(
        scratch.path().join("Cargo.toml"),
        format!(
            "[package]\nname = \"privacy-contract\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\
             [workspace]\n{}",
            toml::to_string(&dependencies).unwrap()
        ),
    )
    .unwrap();
    fs::copy(root.join("Cargo.lock"), scratch.path().join("Cargo.lock")).unwrap();
    fs::create_dir(scratch.path().join("src")).unwrap();
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let cases = [
        (
            "explicit_access",
            "let _: &String = credential.expose(); let _ = credential.redacted(); \
             let _ = format!(\"{credential:?} {credential}\"); \
             let _ = serde_json::to_string(credential.expose()).unwrap();",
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
        let source = scratch.path().join("src/main.rs");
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
        let output = Command::new(&cargo)
            .current_dir(root)
            .args(["check", "--offline", "--quiet", "--manifest-path"])
            .arg(scratch.path().join("Cargo.toml"))
            .env("CARGO_TARGET_DIR", scratch.path().join("target"))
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
