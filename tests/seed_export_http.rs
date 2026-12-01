//! `azuifer seed export` (ADR-0073): fill a persistent data directory through the built binary,
//! export it, boot a new instance from the bundle and check that nothing changed.

use base64::{
    Engine as _, engine::general_purpose::STANDARD, engine::general_purpose::URL_SAFE_NO_PAD,
};
use reqwest::blocking::Client;
use std::{
    collections::BTreeMap,
    fs,
    io::{BufRead as _, BufReader},
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    time::Duration,
};

const ACCOUNT: &str = "exportacct";
const OTHER: &str = "otheracct";

fn binary() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_azuifer"));
    for (name, _) in std::env::vars_os() {
        let upper = name.to_string_lossy().to_ascii_uppercase();
        if upper.starts_with("AZUIFER_") || upper.starts_with("AZURITE_") {
            command.env_remove(name);
        }
    }
    command
}

fn token() -> String {
    let part = |value: serde_json::Value| URL_SAFE_NO_PAD.encode(value.to_string());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let tenant = "72f988bf-86f1-41af-91ab-2d7cd011db47";
    format!(
        "{}.{}.",
        part(serde_json::json!({"alg": "none", "typ": "JWT"})),
        part(serde_json::json!({
            "iss": format!("https://sts.windows.net/{tenant}/"),
            "aud": "https://storage.azure.com",
            "iat": now, "nbf": now - 60, "exp": now + 3600,
            "oid": "11111111-2222-3333-4444-555555555555", "tid": tenant,
        }))
    )
}

struct Server {
    child: Child,
    urls: BTreeMap<String, String>,
    client: Client,
}

impl Server {
    fn start(config: &Path, location: &Path) -> Self {
        let mut child = binary()
            .args(["serve", "--config"])
            .arg(config)
            .arg("--location")
            .arg(location)
            .args([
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
            .spawn()
            .expect("start Azuifer");
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let mut urls = BTreeMap::new();
        for line in lines.by_ref() {
            let line = line.unwrap();
            if let Some((name, url)) = line.split_once("_url=") {
                urls.insert(name.to_owned(), url.to_owned());
                if name == "admin" {
                    break;
                }
            }
        }
        std::thread::spawn(move || lines.for_each(drop));
        Self {
            child,
            urls,
            client: Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(20))
                .build()
                .unwrap(),
        }
    }

    fn request(
        &self,
        method: &str,
        service: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Vec<u8>,
    ) -> reqwest::blocking::Response {
        let url = format!("{}/{ACCOUNT}/{path}", self.urls[service]);
        let mut request = self
            .client
            .request(method.parse().unwrap(), url)
            .bearer_auth(token())
            .header("x-ms-version", "2024-11-04");
        if service == "file" {
            request = request.header("x-ms-file-request-intent", "backup");
        }
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        request.body(body).send().expect("request completed")
    }

    fn get(
        &self,
        service: &str,
        path: &str,
        headers: &[(&str, &str)],
    ) -> reqwest::blocking::Response {
        let response = self.request("GET", service, path, headers, Vec::new());
        assert!(
            response.status().is_success(),
            "GET {path}: {}",
            response.status()
        );
        response
    }

    fn stop(mut self) {
        drop(self.child.stdin.take());
        assert!(self.child.wait().unwrap().success());
    }
}

fn json(response: reqwest::blocking::Response) -> serde_json::Value {
    serde_json::from_slice(&response.bytes().unwrap()).unwrap()
}

fn payload() -> Vec<u8> {
    (0..=255u8).cycle().take(3000).collect()
}

fn seed_config(dir: &Path) -> PathBuf {
    fs::create_dir_all(dir.join("input")).unwrap();
    fs::write(dir.join("input/bin.dat"), payload()).unwrap();
    fs::write(dir.join("input/doc.bin"), b"share bytes \x00\xff").unwrap();
    let key = STANDARD.encode([7u8; 32]);
    let other = STANDARD.encode([8u8; 32]);
    let text = format!(
        r#"
[[accounts]]
name = "{ACCOUNT}"
keys = ["{key}"]

[[accounts.containers]]
name = "assets"
metadata = {{ team = "core" }}
blobs = [
  {{ name = "images/logo.bin", file = "input/bin.dat", content_type = "image/x-test", metadata = {{ origin = "fixture" }}, tags = {{ stage = "dev", owner = "qa" }} }},
  {{ name = "welcome.txt", content = "Welcome ü!", content_type = "text/plain" }},
]

[[accounts.containers]]
name = "public"
public_access = "blob"

[[accounts.queues]]
name = "jobs"
metadata = {{ tier = "fast" }}
messages = [
  {{ content = "index-assets", ttl_seconds = -1 }},
  {{ content = "check-later", ttl_seconds = 3600 }},
]

[[accounts.tables]]
name = "Products"
entities = [
  {{ PartitionKey = "demo", RowKey = "one", Active = true, Name = "caf\u00e9", Units = "5000000000", "Units@odata.type" = "Edm.Int64", Ratio = 2.5, Raw = "AQID", "Raw@odata.type" = "Edm.Binary", When = "2026-01-02T03:04:05Z", "When@odata.type" = "Edm.DateTime" }},
]

[[accounts.shares]]
name = "docs"
quota_gib = 5
metadata = {{ team = "docs" }}
files = [
  {{ path = "guides/start.bin", file = "input/doc.bin", content_type = "application/x-doc", metadata = {{ author = "me" }} }},
  {{ path = "top.txt", content = "top" }},
]

[[accounts]]
name = "{OTHER}"
keys = ["{other}"]

[[accounts.containers]]
name = "elsewhere"
blobs = [{{ name = "x.txt", content = "other account" }}]
"#
    );
    let path = dir.join("seed.toml");
    fs::write(&path, text).unwrap();
    path
}

fn export(config: &Path, location: &Path, out: &Path, extra: &[&str]) -> Output {
    binary()
        .arg("--config")
        .arg(config)
        .arg("--location")
        .arg(location)
        .args(["seed", "export", "--out"])
        .arg(out)
        .args(extra)
        .output()
        .unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Every file of a bundle by relative path, with finite message lifetimes normalised.
fn tree(root: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut files = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else {
                let name = path
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                let mut bytes = fs::read(&path).unwrap();
                if name == "azuifer.toml" {
                    let text = String::from_utf8(bytes).unwrap();
                    let normalised: Vec<String> = text
                        .lines()
                        .map(|line| match line.strip_prefix("ttl_seconds = ") {
                            Some(value) if value != "-1" => "ttl_seconds = T".to_owned(),
                            _ => line.to_owned(),
                        })
                        .collect();
                    bytes = normalised.join("\n").into_bytes();
                }
                files.insert(name, bytes);
            }
        }
    }
    files
}

#[test]
fn exported_data_boots_a_new_instance_that_matches_it() {
    let dir = tempfile::tempdir().unwrap();
    let config = seed_config(dir.path());
    let data = dir.path().join("data");

    // Fill the first instance: fixtures from the configuration, then data only the store has.
    let server = Server::start(&config, &data);
    let created = server.request(
        "PUT",
        "blob",
        "assets/runtime%20dir/%C3%BC%20file.txt",
        &[
            ("x-ms-blob-type", "BlockBlob"),
            ("content-type", "text/x-runtime"),
            ("x-ms-meta-kind", "runtime"),
        ],
        b"runtime bytes".to_vec(),
    );
    assert_eq!(created.status(), 201);
    let message = server.request(
        "POST",
        "queue",
        "jobs/messages",
        &[("content-type", "application/xml")],
        b"<QueueMessage><MessageText>runtime-job</MessageText></QueueMessage>".to_vec(),
    );
    assert_eq!(message.status(), 201);
    let entity = server.request(
        "POST",
        "table",
        "Products",
        &[
            ("content-type", "application/json"),
            ("accept", "application/json;odata=nometadata"),
        ],
        br#"{"PartitionKey":"demo","RowKey":"two","Count":7}"#.to_vec(),
    );
    assert_eq!(entity.status(), 201, "{}", entity.text().unwrap());

    // The exporter cannot read a directory a running instance holds.
    let bundle = dir.path().join("bundle");
    let busy = export(&config, &data, &bundle, &[]);
    assert!(!busy.status.success());
    assert!(stderr(&busy).contains("in use"), "{}", stderr(&busy));
    assert!(!bundle.exists(), "a failed export leaves nothing behind");
    server.stop();

    let output = export(&config, &data, &bundle, &["--account", ACCOUNT]);
    assert!(output.status.success(), "{}", stderr(&output));
    let summary = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        summary.contains("1 accounts: 2 containers (3 blobs)"),
        "{summary}"
    );
    assert!(
        summary.contains("Account keys were not copied"),
        "{summary}"
    );
    let toml = fs::read_to_string(bundle.join("azuifer.toml")).unwrap();
    assert!(
        !toml.contains(OTHER) && !toml.contains(&STANDARD.encode([7u8; 32])),
        "{toml}"
    );
    assert!(toml.contains("fixtures/0001.bin"), "{toml}");

    let valid = binary()
        .args(["config", "validate", "--config"])
        .arg(bundle.join("azuifer.toml"))
        .output()
        .unwrap();
    assert!(valid.status.success(), "{}", stderr(&valid));

    // A brand-new instance from the bundle serves the same data.
    let copy = dir.path().join("data2");
    let server = Server::start(&bundle.join("azuifer.toml"), &copy);
    let logo = server.get("blob", "assets/images/logo.bin", &[]);
    assert_eq!(logo.headers()["content-type"], "image/x-test");
    assert_eq!(logo.headers()["x-ms-meta-origin"], "fixture");
    assert_eq!(logo.bytes().unwrap().to_vec(), payload());
    let tags = server
        .get("blob", "assets/images/logo.bin?comp=tags", &[])
        .text()
        .unwrap();
    assert!(
        tags.contains("<Key>stage</Key><Value>dev</Value>"),
        "{tags}"
    );
    assert!(tags.contains("<Key>owner</Key><Value>qa</Value>"), "{tags}");
    let runtime = server.get("blob", "assets/runtime%20dir/%C3%BC%20file.txt", &[]);
    assert_eq!(runtime.headers()["content-type"], "text/x-runtime");
    assert_eq!(runtime.headers()["x-ms-meta-kind"], "runtime");
    assert_eq!(runtime.text().unwrap(), "runtime bytes");
    assert_eq!(
        server
            .get("blob", "assets/welcome.txt", &[])
            .text()
            .unwrap(),
        "Welcome ü!"
    );
    let containers = server
        .get("blob", "?comp=list&include=metadata", &[])
        .text()
        .unwrap();
    assert!(
        containers.contains("<Name>public</Name>")
            && containers.contains("<PublicAccess>blob</PublicAccess>"),
        "{containers}"
    );
    assert!(
        containers.contains("<team>core</team>") && !containers.contains("elsewhere"),
        "{containers}"
    );

    let peek = server
        .get("queue", "jobs/messages?peekonly=true&numofmessages=32", &[])
        .text()
        .unwrap();
    let order: Vec<usize> = ["index-assets", "check-later", "runtime-job"]
        .iter()
        .map(|text| {
            peek.find(text)
                .unwrap_or_else(|| panic!("{text} in {peek}"))
        })
        .collect();
    assert!(order.windows(2).all(|pair| pair[0] < pair[1]), "{peek}");
    let queues = server
        .get("queue", "?comp=list&include=metadata", &[])
        .text()
        .unwrap();
    assert!(queues.contains("<tier>fast</tier>"), "{queues}");

    let full = [("accept", "application/json;odata=fullmetadata")];
    let one: serde_json::Value =
        json(server.get("table", "Products(PartitionKey='demo',RowKey='one')", &full));
    assert_eq!(one["Units"], "5000000000");
    assert_eq!(one["Units@odata.type"], "Edm.Int64");
    assert_eq!(
        (one["Raw"].as_str(), one["Raw@odata.type"].as_str()),
        (Some("AQID"), Some("Edm.Binary"))
    );
    assert_eq!(one["When@odata.type"], "Edm.DateTime");
    assert_eq!(
        (
            one["Active"].as_bool(),
            one["Ratio"].as_f64(),
            one["Name"].as_str()
        ),
        (Some(true), Some(2.5), Some("café"))
    );
    let two: serde_json::Value =
        json(server.get("table", "Products(PartitionKey='demo',RowKey='two')", &full));
    assert_eq!(two["Count"], 7);

    let doc = server.get("file", "docs/guides/start.bin", &[]);
    assert_eq!(doc.headers()["content-type"], "application/x-doc");
    assert_eq!(doc.headers()["x-ms-meta-author"], "me");
    assert_eq!(doc.bytes().unwrap().to_vec(), b"share bytes \x00\xff");
    assert_eq!(
        server.get("file", "docs/top.txt", &[]).text().unwrap(),
        "top"
    );
    let shares = server
        .get("file", "?comp=list&include=metadata", &[])
        .text()
        .unwrap();
    assert!(
        shares.contains("<Quota>5</Quota>") && shares.contains("<team>docs</team>"),
        "{shares}"
    );
    server.stop();

    // Exporting what the bundle produced gives the same bundle.
    let again = dir.path().join("bundle2");
    let output = export(&bundle.join("azuifer.toml"), &copy, &again, &[]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(tree(&bundle), tree(&again));
}

#[test]
fn an_occupied_bundle_directory_needs_force_and_keeps_unrelated_files() {
    let dir = tempfile::tempdir().unwrap();
    let config = seed_config(dir.path());
    let data = dir.path().join("data");
    Server::start(&config, &data).stop();
    let bundle = dir.path().join("bundle");
    let first = export(&config, &data, &bundle, &["--include-keys"]);
    assert!(first.status.success(), "{}", stderr(&first));
    let toml = fs::read_to_string(bundle.join("azuifer.toml")).unwrap();
    assert!(
        toml.contains(&STANDARD.encode([7u8; 32])) && toml.contains(&STANDARD.encode([8u8; 32])),
        "{toml}"
    );
    fs::write(bundle.join("notes.txt"), "mine").unwrap();
    let before = tree(&bundle);
    let refused = export(&config, &data, &bundle, &[]);
    assert!(!refused.status.success());
    assert!(stderr(&refused).contains("--force"), "{}", stderr(&refused));
    assert_eq!(tree(&bundle), before, "a refused export changes nothing");
    let replaced = export(&config, &data, &bundle, &["--force"]);
    assert!(replaced.status.success(), "{}", stderr(&replaced));
    assert_eq!(
        fs::read_to_string(bundle.join("notes.txt")).unwrap(),
        "mine"
    );
    assert!(
        !fs::read_to_string(bundle.join("azuifer.toml"))
            .unwrap()
            .contains(&STANDARD.encode([7u8; 32]))
    );
}

#[test]
fn a_missing_location_an_empty_directory_and_an_unknown_account_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let config = seed_config(dir.path());
    let out = dir.path().join("bundle");
    // Without --location the default `data` directory is used, as `serve` does.
    let no_location = binary()
        .current_dir(dir.path())
        .arg("--config")
        .arg(&config)
        .args(["seed", "export", "--out"])
        .arg(&out)
        .output()
        .unwrap();
    assert!(!no_location.status.success());
    assert!(
        stderr(&no_location).contains("does not exist; pass --location"),
        "{}",
        stderr(&no_location)
    );
    let memory = binary()
        .arg("--config")
        .arg(&config)
        .args(["--in-memory", "seed", "export", "--out"])
        .arg(&out)
        .output()
        .unwrap();
    assert!(
        stderr(&memory).contains("persistent data directory"),
        "{}",
        stderr(&memory)
    );
    let missing = export(&config, &dir.path().join("absent"), &out, &[]);
    assert!(
        stderr(&missing).contains("does not exist"),
        "{}",
        stderr(&missing)
    );
    let empty = dir.path().join("empty");
    fs::create_dir(&empty).unwrap();
    let nothing = export(&config, &empty, &out, &[]);
    assert!(
        stderr(&nothing).contains("no Azuifer state"),
        "{}",
        stderr(&nothing)
    );
    let data = dir.path().join("data");
    Server::start(&config, &data).stop();
    let unknown = export(&config, &data, &out, &["--account", "nobody"]);
    assert!(
        stderr(&unknown).contains("unknown account"),
        "{}",
        stderr(&unknown)
    );
    let inside = export(&config, &data, &data.join("bundle"), &[]);
    assert!(
        stderr(&inside).contains("must not be inside"),
        "{}",
        stderr(&inside)
    );
    assert!(!out.exists());
}
