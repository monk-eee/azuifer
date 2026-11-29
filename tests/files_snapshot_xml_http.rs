//! Regression tests for ADR-0046:
//! - FileREST share-snapshot copy guards (`SnapshotAcrossSharesNotSupported` across shares of
//!   the same account and `FileSnapshotSourceSignedAccessNotSupported` on mixed SAS/non-SAS
//!   authorization for both `Copy File` and `Put Range From URL`).
//! - Cross-account disabled-service copy-source guard when a configured account disables `file`.
//! - XML 1.0 illegal-character (`U+FFFE`, `U+FFFF`) percent-encoding with `Encoded="true"` on
//!   `List Directories and Files` (`<Name>`, `<Prefix>`, and `<EnumerationResults DirectoryPath>`).

use base64::{Engine as _, engine::general_purpose::STANDARD};
use hmac::{Hmac, KeyInit as _, Mac as _};
use quick_xml::{Reader, events::Event};
use reqwest::{
    Method, Url,
    blocking::{Client, Response},
};
use sha2::Sha256;
use std::{
    collections::BTreeMap,
    io::{BufRead as _, BufReader},
    process::{Child, Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

const ACCOUNT: &str = "acctone";
const OTHER: &str = "accttwo";
const VERSION: &str = "2023-11-03";
const KEY_ONE: [u8; 32] = [51; 32];
const KEY_TWO: [u8; 32] = [52; 32];

struct Emulator {
    child: Child,
    file: String,
    client: Client,
}

impl Emulator {
    fn start(config_toml: Option<&str>) -> (Self, Option<tempfile::TempDir>) {
        let mut command = Command::new(env!("CARGO_BIN_EXE_azuifer"));
        for (name, _) in std::env::vars_os() {
            if name
                .to_string_lossy()
                .to_ascii_uppercase()
                .starts_with("AZUIFER_")
            {
                command.env_remove(name);
            }
        }
        let dir = config_toml.map(|text| {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("azuifer.toml");
            std::fs::write(&path, text).unwrap();
            command.arg("--config").arg(&path);
            dir
        });
        if config_toml.is_none() {
            command
                .env("AZUIFER_ACCOUNT_NAME", ACCOUNT)
                .env("AZUIFER_ACCOUNT_KEY", STANDARD.encode(KEY_ONE));
        }
        command.args([
            "serve",
            "--in-memory",
            "--port",
            "0",
            "--file-port",
            "0",
            "--admin-port",
            "0",
            "--services",
            "file",
            "--shutdown-on-stdin-eof",
        ]);
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("start azuifer");
        let mut lines = BufReader::new(child.stdout.take().expect("stdout")).lines();
        let mut file = None;
        for line in lines.by_ref() {
            let line = line.expect("startup line");
            if let Some(url) = line.strip_prefix("file_url=") {
                file = Some(url.to_owned());
            } else if line.starts_with("admin_url=") {
                break;
            }
        }
        std::thread::spawn(move || lines.for_each(drop));
        (
            Self {
                child,
                file: file.expect("file_url"),
                client: Client::builder().no_proxy().build().unwrap(),
            },
            dir,
        )
    }

    fn key_req(
        &self,
        account: &str,
        key: &[u8],
        method: Method,
        path: &str,
        extra: &[(&str, &str)],
        body: &[u8],
    ) -> Response {
        let url = Url::parse(&format!("{}{path}", self.file)).unwrap();
        let date = httpdate::fmt_http_date(SystemTime::now());
        let mut headers: BTreeMap<String, String> = BTreeMap::from([
            ("x-ms-date".into(), date),
            ("x-ms-version".into(), VERSION.into()),
        ]);
        for (name, value) in extra {
            headers.insert((*name).to_ascii_lowercase(), (*value).into());
        }
        let canonical_headers: String = headers
            .iter()
            .filter(|(name, _)| name.starts_with("x-ms-"))
            .map(|(name, value)| format!("{name}:{value}\n"))
            .collect();
        let mut query_pairs: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (name, value) in url.query_pairs() {
            query_pairs
                .entry(name.to_ascii_lowercase())
                .or_default()
                .push(value.into_owned());
        }
        let mut canonical_query = String::new();
        for (name, mut values) in query_pairs {
            values.sort();
            canonical_query.push_str(&format!("\n{name}:{}", values.join(",")));
        }
        let length = if body.is_empty() {
            String::new()
        } else {
            body.len().to_string()
        };
        let to_sign = format!(
            "{}\n\n\n{length}\n\n\n\n\n\n\n\n\n{canonical_headers}/{account}{}{canonical_query}",
            method.as_str(),
            url.path()
        );
        let sig = sign(key, &to_sign);
        let mut request = self.client.request(method, url);
        for (name, value) in &headers {
            request = request.header(name, value);
        }
        request
            .header("authorization", format!("SharedKey {account}:{sig}"))
            .body(body.to_vec())
            .send()
            .unwrap()
    }

    fn sas_req(
        &self,
        method: Method,
        path: &str,
        sas: &str,
        extra: &[(&str, &str)],
        body: &[u8],
    ) -> Response {
        let sep = if path.contains('?') { '&' } else { '?' };
        let url = format!("{}{path}{sep}{sas}", self.file);
        let mut request = self.client.request(method, url);
        for (name, value) in extra {
            request = request.header(*name, *value);
        }
        request.body(body.to_vec()).send().unwrap()
    }

    fn create_share(&self, share: &str) {
        let r = self.key_req(
            ACCOUNT,
            &KEY_ONE,
            Method::PUT,
            &format!("/{ACCOUNT}/{share}?restype=share"),
            &[],
            b"",
        );
        assert_eq!(r.status(), 201, "create share {share}");
    }

    fn create_file(&self, share: &str, path: &str, content: &[u8]) {
        let target = format!("/{ACCOUNT}/{share}/{path}");
        let r = self.key_req(
            ACCOUNT,
            &KEY_ONE,
            Method::PUT,
            &target,
            &[
                ("x-ms-type", "file"),
                ("x-ms-content-length", &content.len().to_string()),
            ],
            b"",
        );
        assert_eq!(r.status(), 201, "create file {target}");
        if !content.is_empty() {
            let end = content.len() - 1;
            let r = self.key_req(
                ACCOUNT,
                &KEY_ONE,
                Method::PUT,
                &format!("{target}?comp=range"),
                &[
                    ("x-ms-write", "update"),
                    ("x-ms-range", &format!("bytes=0-{end}")),
                ],
                content,
            );
            assert_eq!(r.status(), 201, "write range {target}");
        }
    }

    fn read_file(&self, share: &str, path: &str) -> Vec<u8> {
        let r = self.key_req(
            ACCOUNT,
            &KEY_ONE,
            Method::GET,
            &format!("/{ACCOUNT}/{share}/{path}"),
            &[],
            b"",
        );
        assert_eq!(r.status(), 200, "read {share}/{path}");
        r.bytes().unwrap().to_vec()
    }
}

impl Drop for Emulator {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        let _ = self.child.wait();
    }
}

fn sign(key: &[u8], text: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
    mac.update(text.as_bytes());
    STANDARD.encode(mac.finalize().into_bytes())
}

fn iso(offset_secs: i64) -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        + offset_secs;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if mo <= 2 { y + 1 } else { y };
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}

fn encode_query(params: &[(&str, &str)]) -> String {
    let mut url = Url::parse("http://localhost/").unwrap();
    {
        let mut pairs = url.query_pairs_mut();
        for (k, v) in params {
            pairs.append_pair(k, v);
        }
    }
    url.query().unwrap().to_owned()
}

fn file_sas(
    account: &str,
    key: &[u8],
    share: &str,
    file: Option<&str>,
    sp: &str,
    se: &str,
) -> String {
    let (sr, canonical) = match file {
        Some(path) => ("f", format!("/file/{account}/{share}/{path}")),
        None => ("s", format!("/file/{account}/{share}")),
    };
    let to_sign = format!("{sp}\n\n{se}\n{canonical}\n\n\n\n{VERSION}\n\n\n\n\n");
    let sig = sign(key, &to_sign);
    encode_query(&[
        ("sv", VERSION),
        ("sr", sr),
        ("sp", sp),
        ("se", se),
        ("sig", &sig),
    ])
}

fn assert_error(resp: Response, status: u16, code: &str, label: &str) {
    assert_eq!(resp.status(), status, "{label}: status");
    assert_eq!(
        resp.headers()
            .get("x-ms-error-code")
            .and_then(|v| v.to_str().ok()),
        Some(code),
        "{label}: x-ms-error-code"
    );
}

#[test]
fn share_snapshot_copy_enforces_same_share_and_matching_signed_access() {
    let (server, _dir) = Emulator::start(None);
    server.create_share("alpha");
    server.create_share("beta");
    server.create_file("alpha", "src.txt", b"hello");

    let snap = server.key_req(
        ACCOUNT,
        &KEY_ONE,
        Method::PUT,
        &format!("/{ACCOUNT}/alpha?restype=share&comp=snapshot"),
        &[],
        b"",
    );
    assert_eq!(snap.status(), 201);
    let snap_id = snap.headers()["x-ms-snapshot"].to_str().unwrap().to_owned();
    // Mutate live source after snapshot so copied bytes prove we read the snapshot.
    server.create_file("alpha", "src.txt", b"newer");
    server.create_file("alpha", "range-dst.txt", b"00000");
    server.create_file("beta", "range-dst.txt", b"00000");

    let expiry = iso(3600);
    let read_sas = file_sas(ACCOUNT, &KEY_ONE, "alpha", None, "r", &expiry);
    let write_sas = file_sas(ACCOUNT, &KEY_ONE, "alpha", None, "cw", &expiry);

    let snap_plain = format!(
        "{}/{ACCOUNT}/alpha/src.txt?sharesnapshot={snap_id}",
        server.file
    );
    let snap_with_sas = format!("{snap_plain}&{read_sas}");

    // 1. Different share of the SAME account -> 400 SnapshotAcrossSharesNotSupported (Copy + Put Range From URL).
    assert_error(
        server.key_req(
            ACCOUNT,
            &KEY_ONE,
            Method::PUT,
            &format!("/{ACCOUNT}/beta/from-snap.txt"),
            &[("x-ms-copy-source", &snap_plain)],
            b"",
        ),
        400,
        "SnapshotAcrossSharesNotSupported",
        "Copy File snapshot across same-account shares",
    );
    assert_error(
        server.key_req(
            ACCOUNT,
            &KEY_ONE,
            Method::PUT,
            &format!("/{ACCOUNT}/beta/range-dst.txt?comp=range"),
            &[
                ("x-ms-copy-source", &snap_plain),
                ("x-ms-source-range", "bytes=0-4"),
                ("x-ms-range", "bytes=0-4"),
                ("x-ms-write", "update"),
            ],
            b"",
        ),
        400,
        "SnapshotAcrossSharesNotSupported",
        "Put Range From URL snapshot across same-account shares",
    );

    // 2. Same share, mismatched signed access -> 400 FileSnapshotSourceSignedAccessNotSupported.
    // 2a. Non-SAS destination + SAS snapshot source.
    assert_error(
        server.key_req(
            ACCOUNT,
            &KEY_ONE,
            Method::PUT,
            &format!("/{ACCOUNT}/alpha/mixed1.txt"),
            &[("x-ms-copy-source", &snap_with_sas)],
            b"",
        ),
        400,
        "FileSnapshotSourceSignedAccessNotSupported",
        "Copy File non-SAS dest + SAS snapshot source",
    );
    assert_error(
        server.key_req(
            ACCOUNT,
            &KEY_ONE,
            Method::PUT,
            &format!("/{ACCOUNT}/alpha/range-dst.txt?comp=range"),
            &[
                ("x-ms-copy-source", &snap_with_sas),
                ("x-ms-source-range", "bytes=0-4"),
                ("x-ms-range", "bytes=0-4"),
                ("x-ms-write", "update"),
            ],
            b"",
        ),
        400,
        "FileSnapshotSourceSignedAccessNotSupported",
        "Put Range From URL non-SAS dest + SAS snapshot source",
    );

    // 2b. SAS destination + non-SAS snapshot source.
    assert_error(
        server.sas_req(
            Method::PUT,
            &format!("/{ACCOUNT}/alpha/mixed2.txt"),
            &write_sas,
            &[("x-ms-copy-source", &snap_plain)],
            b"",
        ),
        400,
        "FileSnapshotSourceSignedAccessNotSupported",
        "Copy File SAS dest + non-SAS snapshot source",
    );
    assert_error(
        server.sas_req(
            Method::PUT,
            &format!("/{ACCOUNT}/alpha/range-dst.txt?comp=range"),
            &write_sas,
            &[
                ("x-ms-copy-source", &snap_plain),
                ("x-ms-source-range", "bytes=0-4"),
                ("x-ms-range", "bytes=0-4"),
                ("x-ms-write", "update"),
            ],
            b"",
        ),
        400,
        "FileSnapshotSourceSignedAccessNotSupported",
        "Put Range From URL SAS dest + non-SAS snapshot source",
    );

    // 3. Same share, matched authorization succeeds for BOTH non-SAS+non-SAS and SAS+SAS!
    let ok_key = server.key_req(
        ACCOUNT,
        &KEY_ONE,
        Method::PUT,
        &format!("/{ACCOUNT}/alpha/restored-key.txt"),
        &[("x-ms-copy-source", &snap_plain)],
        b"",
    );
    assert_eq!(ok_key.status(), 202);
    assert_eq!(server.read_file("alpha", "restored-key.txt"), b"hello");

    let ok_sas = server.sas_req(
        Method::PUT,
        &format!("/{ACCOUNT}/alpha/restored-sas.txt"),
        &write_sas,
        &[("x-ms-copy-source", &snap_with_sas)],
        b"",
    );
    assert_eq!(ok_sas.status(), 202);
    assert_eq!(server.read_file("alpha", "restored-sas.txt"), b"hello");

    let ok_range_sas = server.sas_req(
        Method::PUT,
        &format!("/{ACCOUNT}/alpha/range-dst.txt?comp=range"),
        &write_sas,
        &[
            ("x-ms-copy-source", &snap_with_sas),
            ("x-ms-source-range", "bytes=0-4"),
            ("x-ms-range", "bytes=0-4"),
            ("x-ms-write", "update"),
        ],
        b"",
    );
    assert_eq!(ok_range_sas.status(), 201);
    assert_eq!(server.read_file("alpha", "range-dst.txt"), b"hello");
}

#[test]
fn cross_account_copy_refuses_source_account_with_file_service_disabled() {
    let toml = format!(
        "[[accounts]]\nname = \"{ACCOUNT}\"\nkeys = [\"{}\"]\nservices = [\"file\"]\n\n[[accounts]]\nname = \"{OTHER}\"\nkeys = [\"{}\"]\nservices = [\"blob\"]\n",
        STANDARD.encode(KEY_ONE),
        STANDARD.encode(KEY_TWO),
    );
    let (server, _dir) = Emulator::start(Some(&toml));
    server.create_share("dst");
    server.create_file("dst", "target.txt", b"00000");

    let expiry = iso(3600);
    let foreign_sas = file_sas(OTHER, &KEY_TWO, "src", Some("a.txt"), "r", &expiry);
    let path_source = format!("{}/{OTHER}/src/a.txt?{foreign_sas}", server.file);
    let host_source = format!("http://{OTHER}.file.core.windows.net/src/a.txt?{foreign_sas}");

    assert_error(
        server.key_req(
            ACCOUNT,
            &KEY_ONE,
            Method::PUT,
            &format!("/{ACCOUNT}/dst/copied.txt"),
            &[("x-ms-copy-source", &path_source)],
            b"",
        ),
        403,
        "CannotVerifyCopySource",
        "Copy File path-style from file-disabled account",
    );
    assert_error(
        server.key_req(
            ACCOUNT,
            &KEY_ONE,
            Method::PUT,
            &format!("/{ACCOUNT}/dst/target.txt?comp=range"),
            &[
                ("x-ms-copy-source", &path_source),
                ("x-ms-source-range", "bytes=0-4"),
                ("x-ms-range", "bytes=0-4"),
                ("x-ms-write", "update"),
            ],
            b"",
        ),
        403,
        "CannotVerifyCopySource",
        "Put Range From URL path-style from file-disabled account",
    );
    assert_error(
        server.key_req(
            ACCOUNT,
            &KEY_ONE,
            Method::PUT,
            &format!("/{ACCOUNT}/dst/copied-host.txt"),
            &[("x-ms-copy-source", &host_source)],
            b"",
        ),
        501,
        "NotImplemented",
        "Copy File host-style from file-disabled account",
    );
    assert_eq!(server.read_file("dst", "target.txt"), b"00000");
}

#[test]
fn list_directories_and_files_percent_encodes_xml_illegal_names_and_paths() {
    let (server, _dir) = Emulator::start(None);
    server.create_share("xmlenc");

    // Percent-encoded U+FFFE (%EF%BF%BE) and U+FFFF (%EF%BF%BF), plus `%` (%25) and `+` (%2B).
    let special_dir_pct = "dir%EF%BF%BEsub";
    let special_file_pct = "f%EF%BF%BF%25%2B.txt";

    assert_eq!(
        server
            .key_req(
                ACCOUNT,
                &KEY_ONE,
                Method::PUT,
                &format!("/{ACCOUNT}/xmlenc/{special_dir_pct}?restype=directory"),
                &[],
                b"",
            )
            .status(),
        201
    );
    assert_eq!(
        server
            .key_req(
                ACCOUNT,
                &KEY_ONE,
                Method::PUT,
                &format!("/{ACCOUNT}/xmlenc/{special_dir_pct}/{special_file_pct}"),
                &[("x-ms-type", "file"), ("x-ms-content-length", "0")],
                b"",
            )
            .status(),
        201
    );
    server.create_file("xmlenc", &format!("{special_dir_pct}/plain.txt"), b"ok");

    // 1. List root: only the special directory gets Encoded="true"; plain files do not.
    server.create_file("xmlenc", "normal.txt", b"ok");
    let root_list = server.key_req(
        ACCOUNT,
        &KEY_ONE,
        Method::GET,
        &format!("/{ACCOUNT}/xmlenc?restype=directory&comp=list"),
        &[],
        b"",
    );
    assert_eq!(root_list.status(), 200);
    let root_xml = root_list.text().unwrap();
    assert!(
        !root_xml.contains('\u{FFFE}') && !root_xml.contains('\u{FFFF}'),
        "raw XML-illegal characters must not appear in response: {root_xml:?}"
    );
    assert!(
        root_xml.contains("<Name Encoded=\"true\">dir%EF%BF%BEsub</Name>"),
        "expected encoded directory Name in {root_xml}"
    );
    assert!(
        root_xml.contains("<Name>normal.txt</Name>"),
        "plain sibling must not carry Encoded attribute: {root_xml}"
    );
    assert!(
        !root_xml.contains("<EnumerationResults ServiceEndpoint")
            || !root_xml.contains("Encoded=\"true\" DirectoryPath"),
        "root DirectoryPath is plain"
    );

    // 2. List inside the U+FFFE directory with a U+FFFF prefix: EnumerationResults, Prefix,
    //    and the U+FFFF file Name all carry Encoded="true", and quick_xml parses it cleanly.
    let sub_list = server.key_req(
        ACCOUNT,
        &KEY_ONE,
        Method::GET,
        &format!(
            "/{ACCOUNT}/xmlenc/{special_dir_pct}?restype=directory&comp=list&prefix=f%EF%BF%BF"
        ),
        &[],
        b"",
    );
    assert_eq!(sub_list.status(), 200);
    let sub_xml = sub_list.text().unwrap();
    assert!(
        !sub_xml.contains('\u{FFFE}') && !sub_xml.contains('\u{FFFF}'),
        "raw XML-illegal characters must not appear: {sub_xml:?}"
    );

    let mut reader = Reader::from_str(&sub_xml);
    let mut root_encoded = false;
    let mut root_dir_path = String::new();
    let mut prefix_encoded = false;
    let mut prefix_text = String::new();
    let mut file_names: Vec<(bool, String)> = Vec::new();
    loop {
        match reader.read_event().expect("valid XML 1.0") {
            Event::Start(e) => {
                let tag = e.name().as_ref().to_owned();
                let mut enc = false;
                for attr in e.attributes().map(|a| a.unwrap()) {
                    let k = attr.key.as_ref();
                    let v = attr.value.as_ref().to_owned();
                    if k == "Encoded" && v == "true" {
                        enc = true;
                    }
                    if tag == "EnumerationResults" && k == "DirectoryPath" {
                        root_dir_path = v;
                    }
                }
                if tag == "EnumerationResults" {
                    root_encoded = enc;
                } else if tag == "Prefix" {
                    prefix_encoded = enc;
                    prefix_text = reader.read_text(e.name()).unwrap().to_string();
                } else if tag == "Name" {
                    let text = reader.read_text(e.name()).unwrap().to_string();
                    file_names.push((enc, text));
                }
            }
            Event::Eof => break,
            _ => {}
        }
    }
    assert!(
        root_encoded,
        "EnumerationResults must have Encoded=true: {sub_xml}"
    );
    assert_eq!(root_dir_path, "dir%EF%BF%BEsub");
    assert!(prefix_encoded, "Prefix must have Encoded=true: {sub_xml}");
    assert_eq!(prefix_text, "f%EF%BF%BF");
    assert_eq!(file_names, vec![(true, "f%EF%BF%BF%25%2B.txt".to_owned())]);

    // 3. List inside the U+FFFE directory without prefix: plain.txt stays unencoded while special file is encoded.
    let all_sub = server.key_req(
        ACCOUNT,
        &KEY_ONE,
        Method::GET,
        &format!("/{ACCOUNT}/xmlenc/{special_dir_pct}?restype=directory&comp=list"),
        &[],
        b"",
    );
    assert_eq!(all_sub.status(), 200);
    let all_xml = all_sub.text().unwrap();
    assert!(
        all_xml.contains("<Name Encoded=\"true\">f%EF%BF%BF%25%2B.txt</Name>"),
        "{all_xml}"
    );
    assert!(all_xml.contains("<Name>plain.txt</Name>"), "{all_xml}");
}
