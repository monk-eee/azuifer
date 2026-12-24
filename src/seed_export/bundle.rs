//! The bundle on disk: `azuifer.toml` plus numbered payload files under `fixtures/`.
//!
//! Payload files get generated names (`fixtures/0001.bin`), never names taken from a blob or
//! file, so no stored name can escape the bundle or collide on a case-insensitive filesystem.

use super::read::{Account, Pairs};
use crate::commands::PUBLIC_DEV_KEY;
use crate::error::{Result, bail, ensure};
use azuniverse_runtime::write_new_private_file;
use ohno::IntoAppError as _;
use serde::Serialize;
use std::{
    fs::{self, OpenOptions},
    io::Write as _,
    path::Path,
};

const HEADER: &str = "\
# Exported by `azuifer seed export`. Check it with:
#   azuifer config validate --config azuifer.toml
# and serve it with `azuifer serve --config azuifer.toml`. Payloads live under fixtures/ and
# are read relative to this file (ADR-0071). Account keys are NOT copied unless the export was
# asked to (--include-keys): the placeholder below is the public development key, which Azuifer
# accepts on loopback only. Replace it before using a non-loopback address.
";

/// What the bundle records about an account besides its data.
pub(super) struct Settings {
    pub(super) name: String,
    pub(super) hns: bool,
    pub(super) versioning: bool,
    pub(super) keys: Vec<String>,
}

pub(super) struct Written {
    pub(super) payload_files: usize,
    pub(super) payload_bytes: usize,
}

#[derive(Serialize)]
struct Document {
    accounts: Vec<AccountOut>,
}

#[derive(Serialize)]
struct AccountOut {
    name: String,
    keys: Vec<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    hns: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    versioning: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    containers: Vec<ContainerOut>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    queues: Vec<QueueOut>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    tables: Vec<TableOut>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    shares: Vec<ShareOut>,
}

#[derive(Serialize)]
struct ContainerOut {
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    public_access: Option<String>,
    #[serde(skip_serializing_if = "Pairs::is_empty")]
    metadata: Pairs,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    blobs: Vec<BlobOut>,
}

#[derive(Serialize)]
struct BlobOut {
    name: String,
    file: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    content_type: String,
    #[serde(skip_serializing_if = "Pairs::is_empty")]
    metadata: Pairs,
    #[serde(skip_serializing_if = "Pairs::is_empty")]
    tags: Pairs,
}

#[derive(Serialize)]
struct QueueOut {
    name: String,
    #[serde(skip_serializing_if = "Pairs::is_empty")]
    metadata: Pairs,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    messages: Vec<MessageOut>,
}

#[derive(Serialize)]
struct MessageOut {
    content: String,
    ttl_seconds: i64,
}

#[derive(Serialize)]
struct TableOut {
    name: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    entities: Vec<String>,
}

#[derive(Serialize)]
struct ShareOut {
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    quota_gib: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    protocol: Option<&'static str>,
    #[serde(skip_serializing_if = "Pairs::is_empty")]
    metadata: Pairs,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    files: Vec<FileOut>,
}

#[derive(Serialize)]
struct FileOut {
    path: String,
    file: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    content_type: String,
    #[serde(skip_serializing_if = "Pairs::is_empty")]
    metadata: Pairs,
}

/// A relative payload path made only of ASCII letters, digits and dots, with no empty, `.` or
/// `..` component: safe to join under the bundle on Linux, macOS and Windows.
fn validate_relative(relative: &str) -> Result<()> {
    ensure!(!relative.is_empty(), "an empty payload path");
    for part in relative.split('/') {
        ensure!(
            !part.is_empty()
                && part != "."
                && part != ".."
                && !part.ends_with('.')
                && part.chars().all(|c| c.is_ascii_alphanumeric() || c == '.'),
            "{relative:?} is not a portable relative path"
        );
    }
    Ok(())
}

struct Payloads<'a> {
    directory: &'a Path,
    written: Written,
}

impl Payloads<'_> {
    /// Writes `bytes` to the next numbered file and returns its path relative to the bundle.
    fn add(&mut self, bytes: &[u8]) -> Result<String> {
        self.written.payload_files += 1;
        let relative = format!("fixtures/{:04}.bin", self.written.payload_files);
        validate_relative(&relative)?;
        let target = self.directory.join(&relative);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&target)
            .into_app_err_with(|| format!("could not create {}", target.display()))?;
        file.write_all(bytes)
            .into_app_err_with(|| format!("could not write {}", target.display()))?;
        self.written.payload_bytes += bytes.len();
        Ok(relative)
    }
}

/// Makes `out` ready: a missing directory is created, an empty one is used, and a non-empty one
/// needs `force`, which replaces only `azuifer.toml` and `fixtures/` and leaves other files alone.
fn prepare(out: &Path, force: bool) -> Result<()> {
    match fs::symlink_metadata(out) {
        Ok(metadata) => {
            ensure!(
                metadata.is_dir(),
                "{} exists and is not a directory",
                out.display()
            );
            let occupied = fs::read_dir(out)
                .into_app_err_with(|| format!("could not read {}", out.display()))?
                .next()
                .is_some();
            if occupied {
                ensure!(
                    force,
                    "{} is not empty; use a new directory or rerun with --force to replace \
                     azuifer.toml and fixtures/ in it",
                    out.display()
                );
                remove_owned(&out.join("azuifer.toml"), false)?;
                remove_owned(&out.join("fixtures"), true)?;
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
        Err(error) => {
            return Err(error).into_app_err_with(|| format!("could not inspect {}", out.display()));
        }
    }
    fs::create_dir_all(out.join("fixtures"))
        .into_app_err_with(|| format!("could not create {}", out.display()))
}

fn remove_owned(path: &Path, directory: bool) -> Result<()> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(error)
                .into_app_err_with(|| format!("could not inspect {}", path.display()));
        }
    };
    if directory && metadata.is_dir() {
        fs::remove_dir_all(path)
    } else if !directory && metadata.is_file() {
        fs::remove_file(path)
    } else {
        bail!(
            "{} is not a regular {}; remove it by hand",
            path.display(),
            if directory { "directory" } else { "file" }
        )
    }
    .into_app_err_with(|| format!("could not remove {}", path.display()))
}

pub(super) fn write(
    out: &Path,
    force: bool,
    accounts: Vec<(Settings, Account)>,
) -> Result<Written> {
    prepare(out, force)?;
    let own_keys = accounts
        .iter()
        .flat_map(|(settings, _)| &settings.keys)
        .any(|key| key != PUBLIC_DEV_KEY);
    let mut payloads = Payloads {
        directory: out,
        written: Written {
            payload_files: 0,
            payload_bytes: 0,
        },
    };
    let mut document = Document {
        accounts: Vec::new(),
    };
    for (settings, mut data) in accounts {
        data.containers.sort_by(|a, b| a.name.cmp(&b.name));
        data.queues.sort_by(|a, b| a.name.cmp(&b.name));
        data.tables.sort_by(|a, b| a.name.cmp(&b.name));
        data.shares.sort_by(|a, b| a.name.cmp(&b.name));
        let mut account = AccountOut {
            name: settings.name,
            keys: settings.keys,
            hns: settings.hns,
            versioning: settings.versioning,
            containers: Vec::new(),
            queues: Vec::new(),
            tables: Vec::new(),
            shares: Vec::new(),
        };
        for container in data.containers {
            let mut blobs = Vec::new();
            for blob in container.blobs {
                blobs.push(BlobOut {
                    file: payloads.add(&blob.bytes)?,
                    name: blob.name,
                    content_type: blob.content_type,
                    metadata: blob.metadata,
                    tags: blob.tags,
                });
            }
            account.containers.push(ContainerOut {
                name: container.name,
                public_access: container.public_access,
                metadata: container.metadata,
                blobs,
            });
        }
        for queue in data.queues {
            account.queues.push(QueueOut {
                name: queue.name,
                metadata: queue.metadata,
                messages: queue
                    .messages
                    .into_iter()
                    .map(|message| MessageOut {
                        content: message.content,
                        ttl_seconds: message.ttl_seconds,
                    })
                    .collect(),
            });
        }
        for table in data.tables {
            account.tables.push(TableOut {
                name: table.name,
                entities: table.entities,
            });
        }
        for share in data.shares {
            let mut files = Vec::new();
            for file in share.files {
                files.push(FileOut {
                    file: payloads.add(&file.bytes)?,
                    path: file.path,
                    content_type: file.content_type,
                    metadata: file.metadata,
                });
            }
            account.shares.push(ShareOut {
                name: share.name,
                quota_gib: share.quota_gib,
                protocol: share.nfs.then_some("NFS"),
                metadata: share.metadata,
                files,
            });
        }
        document.accounts.push(account);
    }
    let body = toml::to_string_pretty(&document).into_app_err("could not render azuifer.toml")?;
    let target = out.join("azuifer.toml");
    let text = format!("{HEADER}{body}");
    if own_keys {
        write_new_private_file(&target, text.as_bytes())
    } else {
        fs::File::create_new(&target).and_then(|mut file| file.write_all(text.as_bytes()))
    }
    .into_app_err_with(|| format!("could not write {}", target.display()))?;
    Ok(payloads.written)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_portable_relative_paths_are_accepted() {
        for good in ["fixtures/0001.bin", "a.b/c1"] {
            assert!(validate_relative(good).is_ok(), "{good}");
        }
        for bad in [
            "", "/abs", "../x", "a/../b", "a//b", "./a", "a\\b", "C:/x", "a b", "nul.", "a/", "é",
        ] {
            assert!(validate_relative(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn an_occupied_directory_needs_force_and_only_owned_entries_are_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("bundle");
        fs::create_dir_all(out.join("fixtures")).unwrap();
        fs::write(out.join("azuifer.toml"), "old").unwrap();
        fs::write(out.join("fixtures/0001.bin"), "old").unwrap();
        fs::write(out.join("notes.txt"), "mine").unwrap();
        let refused = prepare(&out, false).unwrap_err().to_string();
        assert!(refused.contains("--force"), "{refused}");
        assert!(out.join("azuifer.toml").exists());
        prepare(&out, true).unwrap();
        assert!(!out.join("azuifer.toml").exists());
        assert!(!out.join("fixtures/0001.bin").exists());
        assert_eq!(fs::read_to_string(out.join("notes.txt")).unwrap(), "mine");
        let file = dir.path().join("file");
        fs::write(&file, "x").unwrap();
        assert!(prepare(&file, true).is_err());
    }

    #[test]
    fn a_missing_output_is_created_and_a_mismatched_owned_entry_is_left_for_the_user() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("new").join("bundle");
        prepare(&out, false).unwrap();
        assert!(out.join("fixtures").is_dir());
        remove_owned(&dir.path().join("absent"), true).unwrap();
        remove_owned(&dir.path().join("absent"), false).unwrap();

        let shadow = dir.path().join("shadow");
        fs::create_dir_all(shadow.join("azuifer.toml")).unwrap();
        fs::write(shadow.join("fixtures"), "not a directory").unwrap();
        let error = prepare(&shadow, true).unwrap_err().to_string();
        assert!(error.contains("not a regular file"), "{error}");
        assert!(shadow.join("azuifer.toml").is_dir());
        fs::remove_dir(shadow.join("azuifer.toml")).unwrap();
        let error = prepare(&shadow, true).unwrap_err().to_string();
        assert!(error.contains("not a regular directory"), "{error}");
        assert!(shadow.join("fixtures").is_file());
    }
}
