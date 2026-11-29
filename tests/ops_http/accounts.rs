//! Per-account configuration (ADR-0043): `[[accounts]]` entries with `hns`, `versioning` and
//! `services`, the answer to a service an account is not enabled on, key-free status, and
//! key rotation across restarts of a persistent instance.

use super::*;
use hmac::{Hmac, KeyInit as _, Mac as _};
use reqwest::{Method, blocking::Response};
use std::{collections::BTreeMap, path::Path};

const VERSION: &str = "2023-11-03";

pub(super) fn key(byte: u8) -> String {
    STANDARD.encode([byte; 32])
}

pub(super) fn write_config(dir: &Path, name: &str, text: &str) -> String {
    let path = dir.join(name);
    std::fs::write(&path, text).unwrap();
    path.to_str().unwrap().to_owned()
}

/// A client that signs with `account`'s `key`: Shared Key for Blob, Data Lake, Queue and
/// Files, Shared Key Lite for Table.
pub(super) struct Signer<'a> {
    http: Client,
    server: &'a Server,
}

impl<'a> Signer<'a> {
    pub(super) fn new(server: &'a Server) -> Self {
        Self {
            http: client(),
            server,
        }
    }

    pub(super) fn send(
        &self,
        service: &str,
        (account, key): (&str, &str),
        method: Method,
        path: &str,
        extra: &[(&str, &str)],
        body: &[u8],
    ) -> Response {
        let base = self.server.url(service);
        let url = reqwest::Url::parse(&format!("{base}/{account}{path}")).unwrap();
        let mut headers: BTreeMap<String, String> = BTreeMap::from([
            (
                "x-ms-date".into(),
                httpdate::fmt_http_date(std::time::SystemTime::now()),
            ),
            ("x-ms-version".into(), VERSION.into()),
        ]);
        for (name, value) in extra {
            headers.insert(name.to_ascii_lowercase(), (*value).into());
        }
        let table = service == "table";
        let content_type = headers.get("content-type").cloned().unwrap_or_default();
        let length = if body.is_empty() {
            String::new()
        } else {
            body.len().to_string()
        };
        let signed = if table {
            // Shared Key Lite signs the `comp` parameter, and no other, with the resource.
            let comp = url
                .query_pairs()
                .find(|(name, _)| name == "comp")
                .map(|(_, value)| format!("?comp={value}"))
                .unwrap_or_default();
            format!("{}\n/{account}{}{comp}", headers["x-ms-date"], url.path())
        } else {
            let canonical: String = headers
                .iter()
                .filter(|(name, _)| name.starts_with("x-ms-"))
                .map(|(name, value)| format!("{name}:{value}\n"))
                .collect();
            let query: BTreeMap<_, _> = url.query_pairs().collect();
            let params: String = query
                .iter()
                .map(|(name, value)| format!("\n{name}:{value}"))
                .collect();
            format!(
                "{method}\n\n\n{length}\n\n{content_type}\n\n\n\n\n\n\n{canonical}/{account}{}{params}",
                url.path()
            )
        };
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&STANDARD.decode(key).unwrap()).unwrap();
        mac.update(signed.as_bytes());
        let scheme = if table { "SharedKeyLite" } else { "SharedKey" };
        headers.insert(
            "authorization".into(),
            format!(
                "{scheme} {account}:{}",
                STANDARD.encode(mac.finalize().into_bytes())
            ),
        );
        let mut request = self.http.request(method, url);
        for (name, value) in headers {
            request = request.header(name, value);
        }
        request.body(body.to_vec()).send().unwrap()
    }

    /// The status and, for a refusal, the error code.
    fn outcome(&self, service: &str, who: (&str, &str), path: &str) -> (u16, String) {
        let response = self.send(service, who, Method::GET, path, &[], b"");
        let code = response
            .headers()
            .get("x-ms-error-code")
            .map(|value| value.to_str().unwrap().to_owned())
            .unwrap_or_default();
        (response.status().as_u16(), code)
    }
}

/// The request that lists what an account holds, on each service.
fn listing(service: &str) -> &'static str {
    match service {
        "table" => "/Tables",
        "dfs" => "?resource=account",
        _ => "?comp=list",
    }
}

const FIVE: &[&str] = &["blob", "queue", "table", "dfs", "file"];

#[test]
fn each_account_is_limited_to_the_services_it_lists_and_status_never_shows_keys() {
    let dir = tempfile::tempdir().unwrap();
    let (lake, queues, all) = (key(1), key(2), key(3));
    let config = write_config(
        dir.path(),
        "accounts.toml",
        &format!(
            "[[accounts]]\nname = \"lake\"\nkeys = [\"{lake}\"]\nhns = true\nversioning = true\n\
             services = [\"dfs\", \"blob\"]\n\
             [[accounts]]\nname = \"queues\"\nkeys = [\"{queues}\"]\nservices = [\"queue\", \"table\"]\n\
             [[accounts]]\nname = \"everything\"\nkeys = [\"{all}\"]\n"
        ),
    );
    let server = Server::start(&["--config", &config], &[]);
    let http = client();
    let body = http
        .get(format!("{}/status", server.url("admin")))
        .send()
        .unwrap()
        .text()
        .unwrap();
    for secret in [&lake, &queues, &all] {
        assert!(!body.contains(secret), "status leaked a key: {body}");
    }
    assert!(!body.contains("\"keys\""), "{body}");
    let status: serde_json::Value = serde_json::from_str(&body).unwrap();
    let accounts: BTreeMap<&str, &serde_json::Value> = status["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|account| (account["name"].as_str().unwrap(), account))
        .collect();
    let services = |name: &str| -> Vec<&str> {
        accounts[name]["services"]
            .as_array()
            .unwrap()
            .iter()
            .map(|service| service.as_str().unwrap())
            .collect()
    };
    assert_eq!(accounts.len(), 3);
    assert_eq!(services("lake"), ["blob", "dfs"]);
    assert_eq!(
        (
            accounts["lake"]["hns"].as_bool(),
            accounts["lake"]["versioning"].as_bool()
        ),
        (Some(true), Some(true))
    );
    assert_eq!(services("queues"), ["queue", "table"]);
    assert_eq!(accounts["queues"]["hns"], false);
    assert_eq!(
        services("everything"),
        ["blob", "queue", "table", "file"],
        "no list means every running service, and Data Lake only with a namespace"
    );

    let signer = Signer::new(&server);
    let enabled = [
        ("lake", &lake, vec!["blob", "dfs"]),
        ("queues", &queues, vec!["queue", "table"]),
        ("everything", &all, vec!["blob", "queue", "table", "file"]),
    ];
    for (account, account_key, allowed) in &enabled {
        for service in FIVE {
            if *account == "everything" && *service == "dfs" {
                continue;
            }
            let (status, code) = signer.outcome(service, (account, account_key), listing(service));
            if allowed.contains(service) {
                assert_eq!(status, 200, "{account} on {service}: {code}");
            } else {
                let refusal = if *service == "dfs" {
                    "AuthorizationFailure"
                } else {
                    "AuthenticationFailed"
                };
                assert_eq!(
                    (status, code.as_str()),
                    (403, refusal),
                    "{account} must not be served by {service}"
                );
            }
        }
    }

    // The refusal is the answer an unknown account gets, so the two cannot be told apart.
    for (account, account_key, service) in [
        ("queues", &queues, "blob"),
        ("queues", &queues, "dfs"),
        ("queues", &queues, "file"),
        ("lake", &lake, "queue"),
        ("lake", &lake, "table"),
    ] {
        let disabled = signer.send(
            service,
            (account, account_key),
            Method::GET,
            listing(service),
            &[],
            b"",
        );
        let unknown = signer.send(
            service,
            ("ghost", account_key),
            Method::GET,
            listing(service),
            &[],
            b"",
        );
        assert_eq!(disabled.status(), unknown.status(), "{service}");
        let (disabled, unknown) = (disabled.text().unwrap(), unknown.text().unwrap());
        // The same code and text; only the request-id trailer differs by service.
        let strip = |body: String| {
            ["\\nRequestId:", "RequestId:", "</Message>", "\"}}"]
                .iter()
                .fold(body, |text, marker| {
                    text.split(marker).next().unwrap_or_default().to_owned()
                })
                .trim_end()
                .to_owned()
        };
        assert_eq!(strip(disabled), strip(unknown), "{service}");
    }

    // Each service answers in its own format.
    let refused = signer.send(
        "queue",
        ("lake", &lake),
        Method::GET,
        "?comp=list",
        &[],
        b"",
    );
    assert!(
        refused
            .text()
            .unwrap()
            .contains("<Code>AuthenticationFailed</Code>")
    );
    let refused = signer.send("table", ("lake", &lake), Method::GET, "/Tables", &[], b"");
    assert!(refused.text().unwrap().contains("\"AuthenticationFailed\""));
    let refused = signer.send(
        "dfs",
        ("queues", &queues),
        Method::GET,
        "?resource=account",
        &[],
        b"",
    );
    assert!(refused.text().unwrap().contains("\"AuthorizationFailure\""));

    // Host-style addressing names the account in the host and is limited the same way.
    let refused = http
        .get(format!("{}/?comp=list", server.url("blob")))
        .header("host", "queues.blob.localhost")
        .send()
        .unwrap();
    assert_eq!(refused.status(), 403);
    assert_eq!(refused.headers()["x-ms-error-code"], "AuthenticationFailed");
}

#[test]
fn a_list_and_a_per_account_flag_both_enable_a_namespace_and_versioning() {
    let dir = tempfile::tempdir().unwrap();
    let config = write_config(
        dir.path(),
        "union.toml",
        &format!(
            "[[accounts]]\nname = \"fromflag\"\nkeys = [\"{0}\"]\nhns = true\n\
             [[accounts]]\nname = \"fromlist\"\nkeys = [\"{0}\"]\n\
             [[accounts]]\nname = \"both\"\nkeys = [\"{0}\"]\nhns = true\nversioning = true\n\
             [[accounts]]\nname = \"neither\"\nkeys = [\"{0}\"]\n",
            key(1)
        ),
    );
    let server = Server::start(
        &[
            "--config",
            &config,
            "--hns-accounts",
            "fromlist,both",
            "--versioning-accounts",
            "fromlist,both",
        ],
        &[],
    );
    let status = status_json(&client(), &server);
    let flags: BTreeMap<String, (bool, bool)> = status["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|account| {
            (
                account["name"].as_str().unwrap().to_owned(),
                (
                    account["hns"].as_bool().unwrap(),
                    account["versioning"].as_bool().unwrap(),
                ),
            )
        })
        .collect();
    assert_eq!(flags["fromflag"], (true, false));
    assert_eq!(flags["fromlist"], (true, true));
    assert_eq!(
        flags["both"],
        (true, true),
        "naming it twice is not a duplicate"
    );
    assert_eq!(flags["neither"], (false, false));
}

/// Writes through every service the account has data in, then reads it all back as `who`.
struct Data<'a> {
    signer: &'a Signer<'a>,
}

impl Data<'_> {
    fn write(&self, who: (&str, &str)) {
        let ok = |response: Response, wanted: &[u16]| {
            assert!(
                wanted.contains(&response.status().as_u16()),
                "{}",
                response.text().unwrap()
            );
        };
        let blob = [("x-ms-blob-type", "BlockBlob")];
        ok(
            self.signer
                .send("blob", who, Method::PUT, "/box?restype=container", &[], b""),
            &[201],
        );
        ok(
            self.signer.send(
                "blob",
                who,
                Method::PUT,
                "/box/note.txt",
                &blob,
                b"blob data",
            ),
            &[201],
        );
        ok(
            self.signer
                .send("queue", who, Method::PUT, "/jobs", &[], b""),
            &[201],
        );
        ok(
            self.signer.send(
                "queue",
                who,
                Method::POST,
                "/jobs/messages",
                &[("content-type", "application/xml")],
                b"<QueueMessage><MessageText>queued</MessageText></QueueMessage>",
            ),
            &[201],
        );
        let json = [
            ("content-type", "application/json"),
            ("accept", "application/json;odata=nometadata"),
        ];
        ok(
            self.signer.send(
                "table",
                who,
                Method::POST,
                "/Tables",
                &json,
                br#"{"TableName":"rows"}"#,
            ),
            &[201, 204],
        );
        ok(
            self.signer.send(
                "table",
                who,
                Method::POST,
                "/rows",
                &json,
                br#"{"PartitionKey":"p","RowKey":"r","Note":"stored"}"#,
            ),
            &[201, 204],
        );
        ok(
            self.signer
                .send("file", who, Method::PUT, "/share?restype=share", &[], b""),
            &[201],
        );
        ok(
            self.signer.send(
                "file",
                who,
                Method::PUT,
                "/share/f.txt",
                &[("x-ms-type", "file"), ("x-ms-content-length", "10")],
                b"",
            ),
            &[201],
        );
        ok(
            self.signer.send(
                "file",
                who,
                Method::PUT,
                "/share/f.txt?comp=range",
                &[("x-ms-write", "update"), ("x-ms-range", "bytes=0-9")],
                b"file data!",
            ),
            &[201],
        );
    }

    /// Every stored item as read with `who`, or the status each read was refused with.
    fn read(&self, who: (&str, &str)) -> Result<[String; 4], Vec<u16>> {
        let get = |service: &str, path: &str, extra: &[(&str, &str)]| {
            let response = self
                .signer
                .send(service, who, Method::GET, path, extra, b"");
            (response.status().as_u16(), response.text().unwrap())
        };
        let json = [("accept", "application/json;odata=nometadata")];
        let reads = [
            get("blob", "/box/note.txt", &[]),
            get("queue", "/jobs/messages?peekonly=true", &[]),
            get("table", "/rows(PartitionKey='p',RowKey='r')", &json),
            get("file", "/share/f.txt", &[]),
        ];
        if reads.iter().all(|(status, _)| *status == 200) {
            Ok(reads.map(|(_, body)| body))
        } else {
            Err(reads.iter().map(|(status, _)| *status).collect())
        }
    }
}

fn assert_all_stored(items: &[String; 4]) {
    assert_eq!(items[0], "blob data");
    assert!(items[1].contains("queued"), "{}", items[1]);
    assert!(items[2].contains("stored"), "{}", items[2]);
    assert_eq!(items[3], "file data!");
}

#[test]
fn rotating_keys_across_restarts_keeps_every_service_s_data() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let data = data.to_str().unwrap();
    let (key1, key2) = (key(1), key(2));
    let start = |name: &str, keys: &[&String]| {
        let list = keys
            .iter()
            .map(|key| format!("\"{key}\""))
            .collect::<Vec<_>>()
            .join(", ");
        let config = write_config(
            dir.path(),
            name,
            &format!("[[accounts]]\nname = \"rotate\"\nkeys = [{list}]\n"),
        );
        Server::start(&["--config", &config, "--location", data], &[])
    };

    // One key: write through Blob, Queue, Table and Files.
    {
        let server = start("one.toml", &[&key1]);
        let signer = Signer::new(&server);
        Data { signer: &signer }.write(("rotate", &key1));
    }
    // Both keys: either one authenticates and reads what the first wrote.
    {
        let server = start("two.toml", &[&key1, &key2]);
        let signer = Signer::new(&server);
        let data = Data { signer: &signer };
        assert_all_stored(
            &data
                .read(("rotate", &key1))
                .expect("the old key still works"),
        );
        assert_all_stored(&data.read(("rotate", &key2)).expect("the new key works"));
    }
    // Only the new key: the old one is refused everywhere, and nothing was lost.
    {
        let server = start("three.toml", &[&key2]);
        let signer = Signer::new(&server);
        let data = Data { signer: &signer };
        assert_eq!(
            data.read(("rotate", &key1)).unwrap_err(),
            [403, 403, 403, 403]
        );
        assert_all_stored(
            &data
                .read(("rotate", &key2))
                .expect("the new key reads all data"),
        );
    }
}

/// A read-only account SAS for Blob, signed with `key`.
fn blob_read_sas(account: &str, key: &str) -> String {
    let expiry = "2099-01-01T00:00:00Z";
    let signed = format!("{account}\nr\nb\no\n\n{expiry}\n\n\n{VERSION}\n\n");
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&STANDARD.decode(key).unwrap()).unwrap();
    mac.update(signed.as_bytes());
    let signature = STANDARD.encode(mac.finalize().into_bytes());
    let signature: String = signature
        .bytes()
        .map(|byte| match byte {
            b'+' => "%2B".to_owned(),
            b'/' => "%2F".to_owned(),
            b'=' => "%3D".to_owned(),
            other => (other as char).to_string(),
        })
        .collect();
    format!("sv={VERSION}&ss=b&srt=o&sp=r&se={expiry}&sig={signature}")
}

#[test]
fn a_copy_cannot_read_an_account_whose_blob_service_is_disabled() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let data = data.to_str().unwrap();
    let (src_key, dst_key) = (key(1), key(2));
    let accounts = |source_services: &str| {
        write_config(
            dir.path(),
            "copy.toml",
            &format!(
                "[[accounts]]\nname = \"source\"\nkeys = [\"{src_key}\"]\n{source_services}\n\
                 [[accounts]]\nname = \"target\"\nkeys = [\"{dst_key}\"]\n"
            ),
        )
    };
    let copy = |server: &Server| {
        let signer = Signer::new(server);
        let url = format!(
            "{}/source/box/note.txt?{}",
            server.url("blob"),
            blob_read_sas("source", &src_key)
        );
        signer.send(
            "blob",
            ("target", &dst_key),
            Method::PUT,
            "/box/copy.txt",
            &[("x-ms-copy-source", &url)],
            b"",
        )
    };
    {
        let server = Server::start(&["--config", &accounts(""), "--location", data], &[]);
        let signer = Signer::new(&server);
        let who = ("source", src_key.as_str());
        signer.send("blob", who, Method::PUT, "/box?restype=container", &[], b"");
        let put = signer.send(
            "blob",
            who,
            Method::PUT,
            "/box/note.txt",
            &[("x-ms-blob-type", "BlockBlob")],
            b"hello",
        );
        assert_eq!(put.status(), 201);
        let to = ("target", dst_key.as_str());
        signer.send("blob", to, Method::PUT, "/box?restype=container", &[], b"");
        assert_eq!(
            copy(&server).status(),
            202,
            "the control: an enabled source is readable"
        );
    }
    let server = Server::start(
        &[
            "--config",
            &accounts("services = [\"queue\"]"),
            "--location",
            data,
        ],
        &[],
    );
    let refused = copy(&server);
    assert_eq!(refused.status(), 403);
    assert_eq!(
        refused.headers()["x-ms-error-code"],
        "CannotVerifyCopySource"
    );
}
