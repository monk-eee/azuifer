//! `azuifer seed export`: write the data of a stopped instance as a seed bundle (ADR-0073).
//!
//! The exporter starts a private copy of this binary on the data directory, bound to loopback on
//! ephemeral ports with reduced-validation bearer tokens, and reads the services through their own
//! wire handlers. It stops that copy before returning. Nothing is read from the storage files
//! directly, so what a service would answer to a client is what the bundle records.

mod bundle;
mod read;
mod wire;

use crate::error::{Result, bail, ensure};
use crate::{
    commands::PUBLIC_DEV_KEY,
    config::{Config, Options},
};
use azuniverse_runtime::write_private_file;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ohno::IntoAppError as _;
use std::{
    collections::BTreeMap,
    io::{BufRead as _, BufReader, Read},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex, mpsc},
    time::{Duration, Instant},
};

const START_TIMEOUT: Duration = Duration::from_secs(60);
const STOP_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_STDERR: usize = 16 * 1024;
/// What a store writes under the data directory: one of these means there is state to export.
const STATE_ENTRIES: [&str; 4] = ["metadata.sqlite3", "queue", "table", "file"];

pub(crate) struct Args {
    pub(crate) out: PathBuf,
    pub(crate) force: bool,
    pub(crate) accounts: Vec<String>,
    pub(crate) include_keys: bool,
}

struct Instance {
    child: Child,
    urls: BTreeMap<String, String>,
}

fn check_location(location: &Path, out: &Path) -> Result<()> {
    let metadata = std::fs::metadata(location).into_app_err_with(|| {
        format!(
            "the data directory {} does not exist; pass --location",
            location.display()
        )
    })?;
    ensure!(
        metadata.is_dir(),
        "{} is not a directory",
        location.display()
    );
    ensure!(
        STATE_ENTRIES
            .iter()
            .any(|entry| location.join(entry).symlink_metadata().is_ok()),
        "no Azuifer state under {}",
        location.display()
    );
    let (location, out) = (std::path::absolute(location)?, std::path::absolute(out)?);
    ensure!(
        !out.starts_with(&location),
        "the bundle directory {} must not be inside the data directory {}",
        out.display(),
        location.display()
    );
    Ok(())
}

/// The configuration the private instance runs with: the selected accounts and nothing else, so
/// it seeds nothing into the data it reads.
fn private_config(accounts: &[(String, Vec<String>, bool, bool)]) -> String {
    let mut text = String::new();
    for (name, keys, hns, versioning) in accounts {
        let keys = keys
            .iter()
            .map(|key| format!("\"{key}\""))
            .collect::<Vec<_>>()
            .join(", ");
        text.push_str(&format!(
            "[[accounts]]\nname = \"{name}\"\nkeys = [{keys}]\nhns = {hns}\nversioning = {versioning}\n\n"
        ));
    }
    text
}

/// Starts the reader and waits for it to report its listeners. Blocking: run it off the runtime.
fn start(location: &Path, config: &Path) -> Result<Instance> {
    let mut command = Command::new(std::env::current_exe().into_app_err("could not find azuifer")?);
    for (name, _) in std::env::vars_os() {
        let upper = name.to_string_lossy().to_ascii_uppercase();
        if upper.starts_with("AZUIFER_") || upper.starts_with("AZURITE_") {
            command.env_remove(name);
        }
    }
    command
        .args(["serve", "--config"])
        .arg(config)
        .arg("--location")
        .arg(location)
        .args([
            "--services",
            "blob,queue,table,file",
            "--port",
            "0",
            "--admin-port",
            "0",
            "--oauth",
            "basic",
            "--skip-api-version-check",
            "--shutdown-on-stdin-eof",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().into_app_err("could not start the reader")?;
    let stdout = child.stdout.take().into_app_err("no reader output")?;
    let stderr = child.stderr.take().into_app_err("no reader errors")?;
    let errors = Errors::capture(stderr);
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if sender.send(line).is_err() {
                break;
            }
        }
    });
    let mut urls = BTreeMap::new();
    let deadline = Instant::now() + START_TIMEOUT;
    let reason = loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match receiver.recv_timeout(left) {
            Ok(line) => {
                if let Some((name, url)) = line.split_once("_url=") {
                    urls.insert(name.to_owned(), url.to_owned());
                    if name == "admin" {
                        // The receiver is dropped on return; the reader thread then ends with it.
                        return Ok(Instance { child, urls });
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => break "did not become ready in time",
            Err(mpsc::RecvTimeoutError::Disconnected) => break "stopped before it was ready",
        }
    };
    let _ = child.kill();
    let _ = child.wait();
    bail!("the reader {reason}: {}", errors.finish())
}

/// The reader's standard error, copied off its pipe as it arrives.
struct Errors {
    text: Arc<Mutex<Vec<u8>>>,
    copier: std::thread::JoinHandle<()>,
}

impl Errors {
    fn capture(mut source: impl Read + Send + 'static) -> Self {
        let text = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&text);
        let copier = std::thread::spawn(move || {
            let mut chunk = [0u8; 4096];
            while let Ok(read) = source.read(&mut chunk) {
                if read == 0 {
                    break;
                }
                if let Ok(mut text) = sink.lock()
                    && text.len() < MAX_STDERR
                {
                    text.extend_from_slice(&chunk[..read]);
                }
            }
        });
        Self { text, copier }
    }

    /// Everything the reader wrote. Call it once the reader has exited: the copier is still
    /// moving the last bytes when its standard output closes, and reading before it ends loses
    /// the very message that says why the reader stopped.
    fn finish(self) -> String {
        let _ = self.copier.join();
        let text = self
            .text
            .lock()
            .map(|text| text.clone())
            .unwrap_or_default();
        String::from_utf8_lossy(&text).trim().to_owned()
    }
}

/// Asks the reader to stop by closing its input, and kills it if it does not. Blocking.
fn stop(mut instance: Instance) {
    drop(instance.child.stdin.take());
    let deadline = Instant::now() + STOP_TIMEOUT;
    while Instant::now() < deadline {
        if matches!(instance.child.try_wait(), Ok(Some(_))) {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = instance.child.kill();
    let _ = instance.child.wait();
}

fn url(urls: &BTreeMap<String, String>, service: &str) -> Result<String> {
    urls.get(service)
        .cloned()
        .into_app_err_with(|| format!("the reader did not report a {service} listener"))
}

async fn read_account(
    client: &wire::Client,
    name: &str,
    budget: &mut read::Budget,
) -> Result<read::Account> {
    Ok(read::Account {
        containers: read::containers(client, name, budget).await?,
        queues: read::queues(client, name, budget).await?,
        tables: read::tables(client, name).await?,
        shares: read::shares(client, name, budget).await?,
    })
}

pub(crate) async fn export(options: Options, args: Args) -> Result<()> {
    let config = azuifer_core::exec::spawn_blocking(move || Config::load(options))
        .await
        .into_app_err("configuration loading did not complete")??;
    let Some(location) = config.location.clone() else {
        bail!("seed export reads a persistent data directory, not an in-memory instance");
    };
    check_location(&location, &args.out)?;
    let mut known: Vec<String> = config
        .accounts
        .keys()
        .map(|name| name.as_str().to_owned())
        .collect();
    known.sort();
    for wanted in &args.accounts {
        ensure!(
            known.contains(wanted),
            "unknown account `{wanted}`; the configuration defines: {}",
            known.join(", ")
        );
    }
    let selected: Vec<(String, Vec<String>, bool, bool)> = known
        .iter()
        .filter(|name| args.accounts.is_empty() || args.accounts.contains(name))
        .filter_map(|name| {
            let (account, keys) = config.accounts.iter().find(|(a, _)| a.as_str() == name)?;
            Some((
                name.clone(),
                keys.iter().map(|key| STANDARD.encode(key)).collect(),
                config.hns_accounts.contains(account),
                config.versioning_accounts.contains(account),
            ))
        })
        .collect();
    let scratch = tempfile::tempdir().into_app_err("could not create a scratch directory")?;
    let config_path = scratch.path().join("reader.toml");
    // It holds the account keys, and everybody can look into the temporary folder on Unix.
    write_private_file(&config_path, private_config(&selected).as_bytes())
        .into_app_err("could not write the reader configuration")?;

    let (reader_location, reader_config) = (location.clone(), config_path.clone());
    let instance =
        azuifer_core::exec::spawn_blocking(move || start(&reader_location, &reader_config))
            .await
            .into_app_err("starting the reader did not complete")??;
    let result = async {
        let client = wire::Client::new(
            url(&instance.urls, "blob")?,
            url(&instance.urls, "queue")?,
            url(&instance.urls, "table")?,
            url(&instance.urls, "file")?,
        )?;
        let mut budget = read::Budget::new(config.memory.limit());
        let mut accounts = Vec::new();
        for (name, keys, hns, versioning) in &selected {
            let data = read_account(&client, name, &mut budget).await?;
            let keys = if args.include_keys {
                keys.clone()
            } else {
                vec![PUBLIC_DEV_KEY.to_owned()]
            };
            accounts.push((
                bundle::Settings {
                    name: name.clone(),
                    hns: *hns,
                    versioning: *versioning,
                    keys,
                },
                data,
            ));
        }
        Ok::<_, ohno::AppError>((accounts, budget.skipped))
    }
    .await;
    let _ = azuifer_core::exec::spawn_blocking(move || stop(instance)).await;
    let (accounts, skipped) = result?;
    let counts = summarize(&accounts);
    let written = bundle::write(&args.out, args.force, accounts)?;
    println!(
        "Exported {counts} to {} ({} payload files, {} bytes).",
        args.out.display(),
        written.payload_files,
        written.payload_bytes
    );
    if !args.include_keys {
        println!(
            "Account keys were not copied; azuifer.toml holds the public development key as a placeholder."
        );
    }
    for note in &skipped {
        println!("Skipped {note}");
    }
    println!("{NOT_EXPORTED}");
    Ok(())
}

const NOT_EXPORTED: &str = "Never exported: blob snapshots, versions, soft-deleted and uncommitted data, \
page and append blobs, blob leases, ETags and timestamps, empty HNS directories and ACLs, \
invisible queue messages, share snapshots, NFS and SMB file attributes, and file metadata \
name case (HTTP lower-cases it). Validate with: azuifer config validate --config <bundle>/azuifer.toml";

fn summarize(accounts: &[(bundle::Settings, read::Account)]) -> String {
    let (mut containers, mut blobs, mut queues, mut messages) = (0, 0, 0, 0);
    let (mut tables, mut entities, mut shares, mut files) = (0, 0, 0, 0);
    for (_, account) in accounts {
        containers += account.containers.len();
        blobs += account
            .containers
            .iter()
            .map(|c| c.blobs.len())
            .sum::<usize>();
        queues += account.queues.len();
        messages += account
            .queues
            .iter()
            .map(|q| q.messages.len())
            .sum::<usize>();
        tables += account.tables.len();
        entities += account
            .tables
            .iter()
            .map(|t| t.entities.len())
            .sum::<usize>();
        shares += account.shares.len();
        files += account.shares.iter().map(|s| s.files.len()).sum::<usize>();
    }
    format!(
        "{} accounts: {containers} containers ({blobs} blobs), {queues} queues ({messages} messages), \
         {tables} tables ({entities} entities), {shares} shares ({files} files)",
        accounts.len()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reader_error_that_arrives_late_is_still_reported() {
        struct Slow(Vec<&'static [u8]>);
        impl Read for Slow {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                std::thread::sleep(Duration::from_millis(150));
                let Some(part) = self.0.pop() else {
                    return Ok(0);
                };
                buf[..part.len()].copy_from_slice(part);
                Ok(part.len())
            }
        }
        let errors = Errors::capture(Slow(vec![
            b" in use\n",
            b"the storage directory is already",
        ]));
        assert_eq!(errors.finish(), "the storage directory is already in use");
        assert_eq!(Errors::capture(Slow(Vec::new())).finish(), "");
    }

    #[test]
    fn the_reader_configuration_names_only_accounts_and_their_switches() {
        let text = private_config(&[("acct".into(), vec!["a2V5".into()], true, false)]);
        assert_eq!(
            text,
            "[[accounts]]\nname = \"acct\"\nkeys = [\"a2V5\"]\nhns = true\nversioning = false\n\n"
        );
    }

    #[test]
    fn the_summary_adds_up_every_account() {
        use read::{Account, Blob, Container, File, Message, Queue, Share, Table};
        let settings = || bundle::Settings {
            name: "acct".into(),
            hns: false,
            versioning: false,
            keys: vec![],
        };
        let blob = || Blob {
            name: "b".into(),
            content_type: String::new(),
            metadata: Default::default(),
            tags: Default::default(),
            bytes: vec![],
        };
        let account = |scale: usize| Account {
            containers: (0..scale)
                .map(|_| Container {
                    name: "c".into(),
                    public_access: None,
                    metadata: Default::default(),
                    blobs: (0..2).map(|_| blob()).collect(),
                })
                .collect(),
            queues: (0..scale)
                .map(|_| Queue {
                    name: "q".into(),
                    metadata: Default::default(),
                    messages: (0..3)
                        .map(|_| Message {
                            content: String::new(),
                            ttl_seconds: -1,
                        })
                        .collect(),
                })
                .collect(),
            tables: (0..scale)
                .map(|_| Table {
                    name: "t".into(),
                    entities: vec![String::new(); 4],
                })
                .collect(),
            shares: (0..scale)
                .map(|_| Share {
                    name: "s".into(),
                    quota_gib: None,
                    nfs: false,
                    metadata: Default::default(),
                    files: (0..5)
                        .map(|_| File {
                            path: "f".into(),
                            content_type: String::new(),
                            metadata: Default::default(),
                            bytes: vec![],
                        })
                        .collect(),
                })
                .collect(),
        };
        let summary = summarize(&[(settings(), account(2)), (settings(), account(3))]);
        assert_eq!(
            summary,
            "2 accounts: 5 containers (10 blobs), 5 queues (15 messages), \
             5 tables (20 entities), 5 shares (25 files)"
        );
    }

    #[test]
    fn a_missing_or_empty_data_directory_and_a_bundle_inside_it_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let missing = check_location(&dir.path().join("absent"), &dir.path().join("out"));
        assert!(missing.unwrap_err().to_string().contains("does not exist"));
        let empty = check_location(dir.path(), &dir.path().join("out"));
        assert!(empty.unwrap_err().to_string().contains("no Azuifer state"));
        std::fs::write(dir.path().join("metadata.sqlite3"), "").unwrap();
        let inside = check_location(dir.path(), &dir.path().join("out"));
        assert!(
            inside
                .unwrap_err()
                .to_string()
                .contains("must not be inside")
        );
        let other = tempfile::tempdir().unwrap();
        assert!(check_location(dir.path(), &other.path().join("out")).is_ok());
    }
}
