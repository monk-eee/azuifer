use super::{SeedPlan, validate_metadata};
use crate::error::FromAnyhow as _;
use crate::error::{Result, bail, ensure};
use crate::store_guard as guard;
use axum::http::HeaderValue;
use azuifer_core::domain::{AccountName, BlobPath, Metadata};
use azuifer_core::tags::{self, Tags};
use azuifer_files::{EntryPath, Protocol, SeedFile};
use azuifer_queue::NewMessage;
use azuifer_table::SeedEntity;
use ohno::IntoAppError as _;
use serde::Deserialize;
use std::{collections::HashSet, fs::File, io::Read as _, path::Path, sync::Arc};

const MAX_FILE_BYTES: usize = 4 * 1024 * 1024;
#[cfg(test)]
mod tests;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct BlobSpec {
    name: String,
    content: Option<String>,
    file: Option<String>,
    content_type: Option<String>,
    #[serde(default)]
    metadata: Metadata,
    #[serde(default)]
    tags: Tags,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FileSpec {
    path: String,
    content: Option<String>,
    file: Option<String>,
    content_type: Option<String>,
    #[serde(default)]
    metadata: Metadata,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct MessageSpec {
    content: String,
    ttl_seconds: Option<i64>,
    visibility_timeout_seconds: Option<i64>,
}

#[derive(Deserialize)]
#[serde(untagged)]
pub(super) enum EntitySpec {
    Json(String),
    Object(serde_json::Map<String, serde_json::Value>),
}

#[derive(Clone)]
pub(crate) struct FixtureData {
    pub(crate) bytes: Arc<[u8]>,
    pub(crate) content_type: Option<String>,
    pub(crate) metadata: Metadata,
}

#[derive(Clone)]
pub(crate) struct BlobSeed {
    pub(crate) name: BlobPath,
    pub(crate) data: FixtureData,
    pub(crate) tags: Tags,
}

#[derive(Clone)]
pub(crate) struct FileSeed {
    pub(crate) path: EntryPath,
    pub(crate) data: FixtureData,
}

impl FileSeed {
    pub(crate) fn as_seed_file(&self) -> SeedFile<'_> {
        SeedFile {
            path: &self.path,
            bytes: &self.data.bytes,
            content_type: self.data.content_type.as_deref(),
            metadata: &self.data.metadata,
        }
    }
}

pub(crate) struct FixtureInputs<'a> {
    root: &'a Path,
    bytes_left: usize,
    items_left: usize,
}

fn portable_component(part: &str) -> bool {
    if part.is_empty()
        || part.ends_with(['.', ' '])
        || part
            .chars()
            .any(|c| c.is_control() || matches!(c, '\\' | ':' | '<' | '>' | '"' | '|' | '?' | '*'))
    {
        return false;
    }
    // Windows resolves device names even with an extension, e.g. NUL.txt.
    let stem = part
        .split_once('.')
        .map_or(part, |(stem, _)| stem)
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    !matches!(
        stem.as_str(),
        "CON" | "NUL" | "AUX" | "PRN" | "CONIN$" | "CONOUT$"
    ) && !stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"))
        .is_some_and(|number| {
            matches!(
                number,
                "1" | "2"
                    | "3"
                    | "4"
                    | "5"
                    | "6"
                    | "7"
                    | "8"
                    | "9"
                    | "\u{b9}"
                    | "\u{b2}"
                    | "\u{b3}"
            )
        })
}

fn read_relative(root: &Path, name: &str, limit: usize) -> Result<Vec<u8>> {
    ensure!(
        name.split('/').all(portable_component),
        "fixture file must be a portable relative path without traversal"
    );
    let mut parts = name.split('/').peekable();
    let mut path = root.to_path_buf();
    while let Some(part) = parts.next() {
        path.push(part);
        if parts.peek().is_some() {
            guard::require_directory(&path)?;
        }
    }
    guard::require_file_if_present(&path)?;
    let canonical = path
        .canonicalize()
        .into_app_err_with(|| format!("could not resolve fixture file `{name}`"))?;
    let root = if root.as_os_str().is_empty() {
        Path::new(".")
    } else {
        root
    };
    ensure!(
        canonical.starts_with(root.canonicalize()?),
        "fixture file is outside the configuration directory"
    );
    let file = File::open(canonical)
        .into_app_err_with(|| format!("could not open fixture file `{name}`"))?;
    let metadata = file.metadata()?;
    ensure!(metadata.is_file(), "fixture source is not a regular file");
    ensure!(
        metadata.len() <= limit as u64,
        "fixture file exceeds the remaining size limit ({limit} bytes)"
    );
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= limit,
        "fixture file exceeds the remaining size limit ({limit} bytes)"
    );
    Ok(bytes)
}

impl<'a> FixtureInputs<'a> {
    pub(crate) fn new(root: &'a Path) -> Self {
        Self {
            root,
            bytes_left: 16 * 1024 * 1024,
            items_left: 1024,
        }
    }

    fn charge(&mut self, length: usize) -> Result<()> {
        ensure!(
            self.items_left > 0,
            "configuration exceeds 1024 data fixtures"
        );
        ensure!(length <= self.bytes_left, "fixture payloads exceed 16 MiB");
        self.items_left -= 1;
        self.bytes_left -= length;
        Ok(())
    }

    fn data(
        &mut self,
        file: Option<String>,
        content: Option<String>,
        content_type: Option<String>,
        metadata: Metadata,
    ) -> Result<FixtureData> {
        if let Some(value) = &content_type {
            ensure!(
                !value.is_empty() && value.is_ascii() && HeaderValue::from_str(value).is_ok(),
                "invalid fixture content_type"
            );
        }
        let limit = self.bytes_left.min(MAX_FILE_BYTES);
        let bytes = match (file, content) {
            (Some(path), None) => read_relative(self.root, &path, limit)?,
            (None, Some(text)) => {
                ensure!(
                    text.len() <= limit,
                    "fixture content exceeds the remaining size limit ({limit} bytes)"
                );
                text.into_bytes()
            }
            _ => bail!("a fixture requires exactly one of `file` and `content`"),
        };
        self.charge(bytes.len())?;
        Ok(FixtureData {
            bytes: bytes.into(),
            content_type,
            metadata,
        })
    }

    pub(super) fn blobs(&mut self, account: &str, specs: Vec<BlobSpec>) -> Result<Vec<BlobSeed>> {
        let mut names = HashSet::new();
        specs
            .into_iter()
            .map(|spec| {
                let name = BlobPath::parse(spec.name)
                    .map_err(|_| ohno::app_err!("invalid fixture blob name"))?;
                ensure!(
                    names.insert(name.as_str().to_owned()),
                    "duplicate fixture blob name"
                );
                let metadata = validate_metadata(account, "blob", name.as_str(), spec.metadata)?;
                tags::validate(&spec.tags)
                    .map_err(|_| ohno::app_err!("invalid blob fixture tags"))?;
                Ok(BlobSeed {
                    name,
                    data: self.data(spec.file, spec.content, spec.content_type, metadata)?,
                    tags: spec.tags,
                })
            })
            .collect()
    }

    pub(super) fn files(
        &mut self,
        account: &str,
        protocol: Protocol,
        specs: Vec<FileSpec>,
    ) -> Result<Vec<FileSeed>> {
        let mut paths = HashSet::new();
        let mut files = Vec::new();
        for spec in specs {
            let path = EntryPath::parse(&spec.path, protocol == Protocol::Nfs)
                .map_err(|_| ohno::app_err!("invalid share fixture path"))?;
            ensure!(
                !path.is_root() && !spec.path.ends_with('/'),
                "fixture path must name a file"
            );
            ensure!(paths.insert(path.folded()), "duplicate share fixture path");
            let metadata = validate_metadata(account, "file", &spec.path, spec.metadata)?;
            files.push(FileSeed {
                path,
                data: self.data(spec.file, spec.content, spec.content_type, metadata)?,
            });
        }
        check_parents(&paths)?;
        Ok(files)
    }

    pub(super) fn messages(&mut self, specs: Vec<MessageSpec>) -> Result<Vec<NewMessage>> {
        specs
            .into_iter()
            .map(|spec| {
                self.charge(spec.content.len())?;
                NewMessage::fixture(
                    spec.content,
                    spec.ttl_seconds,
                    spec.visibility_timeout_seconds,
                )
                .app()
            })
            .collect()
    }

    pub(super) fn entities(&mut self, specs: Vec<EntitySpec>) -> Result<Vec<SeedEntity>> {
        let mut keys = HashSet::new();
        specs
            .into_iter()
            .map(|spec| {
                let bytes = match spec {
                    EntitySpec::Json(text) => text.into_bytes(),
                    EntitySpec::Object(map) => {
                        ensure!(
                            map.values()
                                .all(|v| v.is_string() || v.is_number() || v.is_boolean()),
                            "fixture entity TOML properties must be scalar EDM values"
                        );
                        serde_json::to_vec(&map)?
                    }
                };
                self.charge(bytes.len())?;
                let entity = SeedEntity::parse(&bytes).app()?;
                let (partition, row) = entity.keys();
                ensure!(
                    keys.insert((partition.to_owned(), row.to_owned())),
                    "duplicate fixture entity key"
                );
                Ok(entity)
            })
            .collect()
    }
}

fn check_parents(paths: &HashSet<String>) -> Result<()> {
    for name in paths {
        for (i, _) in name.match_indices('/') {
            ensure!(
                !paths.contains(&name[..i]),
                "fixture file is also declared as a directory"
            );
        }
    }
    Ok(())
}

impl SeedPlan {
    pub(crate) fn check_blobs(&self, hns: &HashSet<AccountName>, limit: u64) -> Result<()> {
        for (account, seeds) in self.accounts() {
            for container in &seeds.containers {
                let mut paths = HashSet::new();
                for blob in &container.blobs {
                    ensure!(
                        blob.data.bytes.len() as u64 <= limit,
                        "blob fixture exceeds max-blob-bytes"
                    );
                    if hns.contains(account) {
                        blob.name.check_hns().map_err(|_| {
                            ohno::app_err!("invalid hierarchical fixture blob path")
                        })?;
                        paths.insert(blob.name.as_str().to_owned());
                    }
                }
                check_parents(&paths)?;
            }
        }
        Ok(())
    }
}
