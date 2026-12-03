//! `azuifer init`: write a commented starter `azuifer.toml` (ADR-0065).

use crate::error::{Result, bail};
use ohno::IntoAppError as _;
use std::{
    fs::OpenOptions,
    io::Write as _,
    path::{Path, PathBuf},
};

/// The public development Shared Key. Loopback-only: Azuifer refuses it on any other bind.
pub(crate) const PUBLIC_DEV_KEY: &str =
    "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==";

#[derive(Clone, Copy, Default)]
pub(crate) struct Choices {
    pub(crate) hns: bool,
    pub(crate) versioning: bool,
    pub(crate) seed: bool,
}

const SETTINGS: &str = r##"# Azuifer configuration. Check it with: azuifer config validate --config azuifer.toml
# Every line below is a documented setting; unset keys keep their defaults.

# Listen on this machine only. A non-loopback address (for example "0.0.0.0" in a container)
# also needs a private account key; see the [[accounts]] note below.
bind = "127.0.0.1"

# Blob. Queue, Table, DFS and Files default to the next ports (10001 to 10004); the admin
# listener (/healthz, /readyz, /status) defaults to 10005.
port = 10000
admin_port = 10005

# Keep state here between runs. For throwaway state, delete this line and use: in_memory = true
location = "./azuifer-data"

# SDKs newer than the 2023-11-03 baseline send a newer x-ms-version. Delete this line to
# test a client pinned to the baseline.
skip_api_version_check = true

# More settings, each documented in `azuifer serve --help`:
# services = "blob,queue,table"          # run a subset
# compatibility_mode = "lenient"         # tolerate non-semantic unknown headers
# share_retention_days = 7               # keep deleted Azure Files shares restorable
# prometheus = true                      # /metrics on the admin port
"##;

const NO_ACCOUNT: &str = r##"
# The built-in account is devstoreaccount1 with the public development key, usable on
# loopback only. To declare accounts, hierarchical namespaces, versioning or startup
# resources, add an [[accounts]] entry; `azuifer init --hns --versioning --seed` writes one.
"##;

fn account(choices: Choices) -> String {
    let mut text = format!(
        r##"
# An account. The key below is the well-known public development key: Azuifer accepts it only
# on a loopback bind. For a container or any other bind, keep this entry and replace its key
# by setting AZUIFER_ACCOUNT_KEY (Base64 of 32 to 64 bytes); the name defaults to
# devstoreaccount1, and the settings and seeds below are kept.
[[accounts]]
name = "devstoreaccount1"
keys = ["{PUBLIC_DEV_KEY}"]
hns = {}          # Data Lake: container names double as DFS filesystems
versioning = {}   # Blob versioning
"##,
        choices.hns, choices.versioning
    );
    if choices.seed {
        text.push_str(
            r##"
# Created at startup if missing, never changed or deleted afterwards (ADR-0062).
containers = ["uploads"]
queues = ["jobs"]
tables = ["Items"]
shares = ["docs"]
"##,
        );
    } else {
        text.push_str(
            r##"
# Resources to create at startup (ADR-0062), for example:
# containers = ["uploads"]
# queues = ["jobs"]
# tables = ["Items"]
# shares = ["docs"]
"##,
        );
    }
    text
}

pub(crate) fn render(choices: Choices) -> String {
    let mut text = String::from(SETTINGS);
    if choices.hns || choices.versioning || choices.seed {
        text.push_str(&account(choices));
    } else {
        text.push_str(NO_ACCOUNT);
    }
    text
}

/// Writes the file, or standard output for `-`. Without `force` an existing file is refused.
pub(crate) fn init(out: &Path, force: bool, choices: Choices) -> Result<()> {
    let text = render(choices);
    if out == Path::new("-") {
        return std::io::stdout()
            .write_all(text.as_bytes())
            .into_app_err("could not write to standard output");
    }
    let mut options = OpenOptions::new();
    options.write(true);
    if force {
        options.create(true).truncate(true);
    } else {
        options.create_new(true);
    }
    let mut file = match options.open(out) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => bail!(
            "{} already exists; rerun with --force to replace it",
            out.display()
        ),
        Err(error) => {
            return Err(error).into_app_err_with(|| format!("could not write {}", out.display()));
        }
    };
    file.write_all(text.as_bytes())
        .into_app_err_with(|| format!("could not write {}", out.display()))?;
    println!("Wrote {}", out.display());
    Ok(())
}

pub(crate) fn default_out() -> PathBuf {
    PathBuf::from("azuifer.toml")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, Options};

    fn combinations() -> Vec<Choices> {
        (0..8)
            .map(|bits| Choices {
                hns: bits & 1 != 0,
                versioning: bits & 2 != 0,
                seed: bits & 4 != 0,
            })
            .collect()
    }

    fn load(path: &Path) -> Config {
        let mut options = Options::default();
        options.config = Some(path.to_path_buf());
        Config::load(options).unwrap()
    }

    #[test]
    fn every_combination_loads_and_enables_exactly_what_was_asked() {
        let dir = tempfile::tempdir().unwrap();
        for choices in combinations() {
            let path = dir.path().join("azuifer.toml");
            let _ = std::fs::remove_file(&path);
            init(&path, false, choices).unwrap();
            let config = load(&path);
            let account = azuifer_core::domain::AccountName::parse("devstoreaccount1").unwrap();
            assert_eq!(config.hns_accounts.contains(&account), choices.hns);
            assert_eq!(
                config.versioning_accounts.contains(&account),
                choices.versioning
            );
            let seeded = config.seeds.accounts();
            if choices.seed {
                let (name, seeds) = &seeded[0];
                assert_eq!(name.as_str(), "devstoreaccount1");
                assert_eq!(
                    (
                        seeds.containers.len(),
                        seeds.queues.len(),
                        seeds.tables.len(),
                        seeds.shares.len()
                    ),
                    (1, 1, 1, 1)
                );
            } else {
                assert!(seeded.is_empty());
            }
            assert!(!config.dev_key_on_non_loopback);
        }
    }

    #[test]
    fn an_existing_file_is_kept_unless_forced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("azuifer.toml");
        std::fs::write(&path, "keep me").unwrap();
        let error = init(&path, false, Choices::default()).unwrap_err();
        assert!(error.to_string().contains("--force"), "{error:#}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "keep me");
        init(&path, true, Choices::default()).unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            render(Choices::default())
        );
    }

    #[test]
    fn a_missing_directory_is_an_error_and_creates_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing").join("azuifer.toml");
        let error = init(&path, false, Choices::default()).unwrap_err();
        assert!(error.to_string().contains("could not write"), "{error:#}");
        assert!(!dir.path().join("missing").exists());
    }
}
