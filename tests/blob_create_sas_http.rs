//! Regression tests for ADR-0044: Blob create-only SAS (`sp=c` without `w`) may create
//! new blobs (and snapshot existing blobs) but must reject overwriting existing live
//! blobs with `403 AuthorizationPermissionMismatch` atomically across Service SAS,
//! Stored Access Policy SAS, Account SAS, and User Delegation SAS.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use hmac::{Hmac, KeyInit as _, Mac as _};
use reqwest::{
    Method, Url,
    blocking::{Client, Response},
};
use sha2::Sha256;
use std::{
    collections::BTreeMap,
    fs,
    io::{BufRead as _, BufReader},
    path::Path,
    process::{Child, Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

const ACCOUNT: &str = "testaccount";
const VERSION: &str = "2023-11-03";
const KEY: [u8; 32] = [43; 32];
const CONTAINER: &str = "c-only";

struct Emulator {
    child: Child,
    blob: String,
    client: Client,
}

impl Emulator {
    fn start(location: Option<&Path>, extra: &[&str]) -> Self {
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
        command
            .env("AZUIFER_ACCOUNT_NAME", ACCOUNT)
            .env("AZUIFER_ACCOUNT_KEY", STANDARD.encode(KEY))
            .args([
                "serve",
                "--port",
                "0",
                "--admin-port",
                "0",
                "--services",
                "blob",
                "--shutdown-on-stdin-eof",
            ]);
        match location {
            Some(path) => {
                command.arg("--location").arg(path);
            }
            None => {
                command.arg("--in-memory");
            }
        }
        command.args(extra);
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("start azuifer");
        let mut lines = BufReader::new(child.stdout.take().expect("stdout")).lines();
        let mut blob = None;
        let mut cert = None;
        for line in lines.by_ref() {
            let line = line.expect("startup line");
            if let Some(url) = line.strip_prefix("blob_url=") {
                blob = Some(url.to_owned());
            } else if let Some(path) = line.strip_prefix("tls_cert=") {
                cert = Some(path.to_owned());
            } else if line.starts_with("admin_url=") {
                break;
            }
        }
        std::thread::spawn(move || lines.for_each(drop));
        let mut builder = Client::builder().no_proxy();
        if let Some(path) = cert {
            let pem = fs::read(path).expect("read generated cert");
            builder = builder.add_root_certificate(
                reqwest::Certificate::from_pem(&pem).expect("parse generated cert"),
            );
        }
        Self {
            child,
            blob: blob.expect("blob_url"),
            client: builder.build().expect("client"),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.blob)
    }

    fn key_req(&self, method: Method, path: &str, extra: &[(&str, &str)], body: &[u8]) -> Response {
        let url = Url::parse(&self.url(path)).unwrap();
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
        let content_type = headers
            .get("content-type")
            .map(String::as_str)
            .unwrap_or("");
        let to_sign = format!(
            "{}\n\n\n{length}\n\n{content_type}\n\n\n\n\n\n\n{canonical_headers}/{ACCOUNT}{}{canonical_query}",
            method.as_str(),
            url.path()
        );
        let sig = sign(&KEY, &to_sign);
        let mut request = self.client.request(method, url);
        for (name, value) in &headers {
            request = request.header(name, value);
        }
        request
            .header("authorization", format!("SharedKey {ACCOUNT}:{sig}"))
            .body(body.to_vec())
            .send()
            .unwrap()
    }

    fn put_sas(&self, path: &str, sas: &str, extra: &[(&str, &str)], body: &[u8]) -> Response {
        let separator = if path.contains('?') { '&' } else { '?' };
        let url = format!("{}{path}{separator}{sas}", self.blob);
        let mut request = self.client.put(url);
        for (name, value) in extra {
            request = request.header(*name, *value);
        }
        request.body(body.to_vec()).send().unwrap()
    }

    fn put_block(&self, path: &str, sas: &str, body: &[u8]) -> Response {
        self.put_sas(path, sas, &[("x-ms-blob-type", "BlockBlob")], body)
    }

    fn create_container(&self) {
        let resp = self.key_req(
            Method::PUT,
            &format!("/{ACCOUNT}/{CONTAINER}?restype=container"),
            &[],
            b"",
        );
        assert_eq!(resp.status(), 201);
    }

    fn read_blob(&self, name: &str) -> (String, Vec<u8>) {
        let resp = self.key_req(
            Method::GET,
            &format!("/{ACCOUNT}/{CONTAINER}/{name}"),
            &[],
            b"",
        );
        assert_eq!(resp.status(), 200, "read {name}");
        let etag = resp.headers()["etag"].to_str().unwrap().to_owned();
        (etag, resp.bytes().unwrap().to_vec())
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
    // Simple civil conversion via httpdate-free UTC formatting using chrono-free arithmetic.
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

fn service_sas(blob: Option<&str>, sp: &str, si: Option<&str>, expiry: &str) -> String {
    let sr = if blob.is_some() { "b" } else { "c" };
    let canonical = match blob {
        Some(name) => format!("/blob/{ACCOUNT}/{CONTAINER}/{name}"),
        None => format!("/blob/{ACCOUNT}/{CONTAINER}"),
    };
    let to_sign = format!(
        "{sp}\n\n{expiry}\n{canonical}\n{}\n\n\n{VERSION}\n{sr}\n\n\n\n\n\n\n",
        si.unwrap_or("")
    );
    let sig = sign(&KEY, &to_sign);
    let mut params = vec![("sv", VERSION), ("sr", sr), ("sig", &sig)];
    if !sp.is_empty() {
        params.push(("sp", sp));
    }
    if !expiry.is_empty() {
        params.push(("se", expiry));
    }
    if let Some(id) = si {
        params.push(("si", id));
    }
    encode_query(&params)
}

fn account_sas(sp: &str, srt: &str, expiry: &str) -> String {
    let to_sign = format!("{ACCOUNT}\n{sp}\nb\n{srt}\n\n{expiry}\n\n\n{VERSION}\n\n");
    let sig = sign(&KEY, &to_sign);
    encode_query(&[
        ("sv", VERSION),
        ("ss", "b"),
        ("srt", srt),
        ("sp", sp),
        ("se", expiry),
        ("sig", &sig),
    ])
}

/// Put Blob over an existing blob with a create-only SAS (live, B-51).
fn assert_unauthorized_overwrite(resp: Response, label: &str) {
    assert_eq!(resp.status(), 403, "{label}: expected 403");
    assert_eq!(
        resp.headers()
            .get("x-ms-error-code")
            .and_then(|v| v.to_str().ok()),
        Some("UnauthorizedBlobOverwrite"),
        "{label}: expected UnauthorizedBlobOverwrite"
    );
}

fn assert_permission_mismatch(resp: Response, label: &str) {
    assert_eq!(resp.status(), 403, "{label}: expected 403");
    assert_eq!(
        resp.headers()
            .get("x-ms-error-code")
            .and_then(|v| v.to_str().ok()),
        Some("AuthorizationPermissionMismatch"),
        "{label}: expected AuthorizationPermissionMismatch"
    );
}

fn fake_jwt() -> String {
    let header = STANDARD.encode(r#"{"alg":"none","typ":"JWT"}"#);
    let exp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3600;
    let payload = STANDARD.encode(format!(
        r#"{{"iss":"https://sts.windows.net/11111111-1111-1111-1111-111111111111/","aud":"https://storage.azure.com/","oid":"22222222-2222-2222-2222-222222222222","exp":{exp}}}"#
    ));
    let url_safe = |s: String| {
        s.replace('+', "-")
            .replace('/', "_")
            .trim_end_matches('=')
            .to_owned()
    };
    format!("{}.{}.sig", url_safe(header), url_safe(payload))
}

fn xml_tag<'a>(xml: &'a str, tag: &str) -> &'a str {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open).unwrap() + open.len();
    let end = xml[start..].find(&close).unwrap() + start;
    &xml[start..end]
}

#[test]
fn create_only_sas_creates_new_blobs_but_refuses_overwriting_existing_blobs_across_operations() {
    let dir = tempfile::tempdir().unwrap();
    for location in [None, Some(dir.path())] {
        let server = Emulator::start(location, &[]);
        server.create_container();
        let expiry = iso(3600);
        let c_sas = service_sas(None, "c", None, &expiry);
        let w_sas = service_sas(None, "w", None, &expiry);
        let cw_sas = service_sas(None, "cw", None, &expiry);
        let acct_c = account_sas("c", "o", &expiry);

        // 1. Put Blob (BlockBlob): create succeeds, overwrite fails with 403 leaving content+ETag intact.
        let p = format!("/{ACCOUNT}/{CONTAINER}/block.txt");
        assert_eq!(server.put_block(&p, &c_sas, b"first").status(), 201);
        let (etag1, bytes1) = server.read_blob("block.txt");
        assert_eq!(bytes1, b"first");
        assert_unauthorized_overwrite(
            server.put_block(&p, &c_sas, b"overwrite"),
            "service SAS sp=c Put Blob overwrite",
        );
        assert_unauthorized_overwrite(
            server.put_block(&p, &acct_c, b"overwrite"),
            "account SAS sp=c Put Blob overwrite",
        );
        assert_eq!(server.read_blob("block.txt"), (etag1, b"first".to_vec()));

        // Snapshot Blob with sp=c MUST still succeed on an existing blob.
        let snap = server.put_sas(&format!("{p}?comp=snapshot"), &c_sas, &[], b"");
        assert_eq!(snap.status(), 201, "sp=c Snapshot Blob should succeed");

        // sp=w and sp=cw overwrite normally.
        assert_eq!(server.put_block(&p, &w_sas, b"by-w").status(), 201);
        assert_eq!(server.put_block(&p, &cw_sas, b"by-cw").status(), 201);
        assert_eq!(server.read_blob("block.txt").1, b"by-cw");

        // 2. Put Blob (PageBlob & AppendBlob): create succeeds, overwrite fails with 403.
        let page_p = format!("/{ACCOUNT}/{CONTAINER}/page.vhd");
        let page_h = [
            ("x-ms-blob-type", "PageBlob"),
            ("x-ms-blob-content-length", "512"),
        ];
        assert_eq!(server.put_sas(&page_p, &c_sas, &page_h, b"").status(), 201);
        let (page_etag, _) = server.read_blob("page.vhd");
        assert_permission_mismatch(
            server.put_sas(&page_p, &c_sas, &page_h, b""),
            "sp=c PageBlob overwrite",
        );
        assert_eq!(server.read_blob("page.vhd").0, page_etag);

        let app_p = format!("/{ACCOUNT}/{CONTAINER}/app.log");
        let app_h = [("x-ms-blob-type", "AppendBlob")];
        assert_eq!(server.put_sas(&app_p, &c_sas, &app_h, b"").status(), 201);
        let (app_etag, _) = server.read_blob("app.log");
        assert_permission_mismatch(
            server.put_sas(&app_p, &c_sas, &app_h, b""),
            "sp=c AppendBlob overwrite",
        );
        assert_eq!(server.read_blob("app.log").0, app_etag);

        // 3. Put Block + Put Block List: stage multiple blocks for a new blob and commit,
        //    then refuse both staging a new block and committing onto the now-existing blob.
        let staged = format!("/{ACCOUNT}/{CONTAINER}/staged.bin");
        let (b1, b2, b3) = (
            STANDARD.encode("0001"),
            STANDARD.encode("0002"),
            STANDARD.encode("0003"),
        );
        assert_eq!(
            server
                .put_sas(
                    &format!("{staged}?comp=block&blockid={b1}"),
                    &c_sas,
                    &[],
                    b"hel"
                )
                .status(),
            201
        );
        assert_eq!(
            server
                .put_sas(
                    &format!("{staged}?comp=block&blockid={b2}"),
                    &c_sas,
                    &[],
                    b"lo"
                )
                .status(),
            201
        );
        let list_xml = format!(
            "<?xml version=\"1.0\"?><BlockList><Uncommitted>{b1}</Uncommitted><Uncommitted>{b2}</Uncommitted></BlockList>"
        );
        assert_eq!(
            server
                .put_sas(
                    &format!("{staged}?comp=blocklist"),
                    &c_sas,
                    &[],
                    list_xml.as_bytes()
                )
                .status(),
            201
        );
        let (staged_etag, staged_bytes) = server.read_blob("staged.bin");
        assert_eq!(staged_bytes, b"hello");

        assert_permission_mismatch(
            server.put_sas(
                &format!("{staged}?comp=block&blockid={b3}"),
                &c_sas,
                &[],
                b"bad",
            ),
            "sp=c Put Block on existing blob",
        );
        let commit_existing =
            format!("<?xml version=\"1.0\"?><BlockList><Committed>{b1}</Committed></BlockList>");
        assert_permission_mismatch(
            server.put_sas(
                &format!("{staged}?comp=blocklist"),
                &c_sas,
                &[],
                commit_existing.as_bytes(),
            ),
            "sp=c Put Block List overwrite",
        );
        assert_eq!(
            server.read_blob("staged.bin"),
            (staged_etag, b"hello".to_vec())
        );

        // 4. Put Blob From URL + Put Block From URL + Copy Blob (block and page):
        //    new destination succeeds with sp=c; existing destination fails with 403.
        let read_src_sas = service_sas(Some("block.txt"), "r", None, &expiry);
        let src_url = format!(
            "{}/{ACCOUNT}/{CONTAINER}/block.txt?{read_src_sas}",
            server.blob
        );
        let from_url_dst = format!("/{ACCOUNT}/{CONTAINER}/from-url.txt");
        let from_url_h = [
            ("x-ms-blob-type", "BlockBlob"),
            ("x-ms-copy-source", &src_url),
        ];
        assert_eq!(
            server
                .put_sas(&from_url_dst, &c_sas, &from_url_h, b"")
                .status(),
            201
        );
        let (fu_etag, fu_bytes) = server.read_blob("from-url.txt");
        assert_eq!(fu_bytes, b"by-cw");
        assert_permission_mismatch(
            server.put_sas(&from_url_dst, &c_sas, &from_url_h, b""),
            "sp=c Put Blob From URL overwrite",
        );
        assert_eq!(
            server.read_blob("from-url.txt"),
            (fu_etag, b"by-cw".to_vec())
        );

        assert_permission_mismatch(
            server.put_sas(
                &format!("{staged}?comp=block&blockid={b3}"),
                &c_sas,
                &[("x-ms-copy-source", &src_url)],
                b"",
            ),
            "sp=c Put Block From URL on existing blob",
        );

        let copy_dst = format!("/{ACCOUNT}/{CONTAINER}/copied.txt");
        let copy_h = [("x-ms-copy-source", src_url.as_str())];
        assert_eq!(
            server.put_sas(&copy_dst, &c_sas, &copy_h, b"").status(),
            202
        );
        let (cp_etag, cp_bytes) = server.read_blob("copied.txt");
        assert_eq!(cp_bytes, b"by-cw");
        assert_permission_mismatch(
            server.put_sas(&copy_dst, &c_sas, &copy_h, b""),
            "sp=c Copy Blob (block) overwrite",
        );
        assert_eq!(server.read_blob("copied.txt"), (cp_etag, b"by-cw".to_vec()));

        let read_page_sas = service_sas(Some("page.vhd"), "r", None, &expiry);
        let page_src_url = format!(
            "{}/{ACCOUNT}/{CONTAINER}/page.vhd?{read_page_sas}",
            server.blob
        );
        let copy_page = format!("/{ACCOUNT}/{CONTAINER}/copied-page.vhd");
        let page_copy_h = [("x-ms-copy-source", page_src_url.as_str())];
        assert_eq!(
            server
                .put_sas(&copy_page, &c_sas, &page_copy_h, b"")
                .status(),
            202
        );
        assert_permission_mismatch(
            server.put_sas(&copy_page, &c_sas, &page_copy_h, b""),
            "sp=c Copy Blob (page) overwrite",
        );

        // Incremental Copy Blob: first copy creates new destination with sp=c;
        // second copy onto the existing destination requires w (403 AuthorizationPermissionMismatch).
        let snap1 = server.key_req(Method::PUT, &format!("{page_p}?comp=snapshot"), &[], b"");
        assert_eq!(snap1.status(), 201);
        let snap1_time = snap1.headers()["x-ms-snapshot"]
            .to_str()
            .unwrap()
            .to_owned();
        let inc_src1 = format!(
            "{}/{ACCOUNT}/{CONTAINER}/page.vhd?snapshot={snap1_time}&{}",
            server.blob,
            service_sas(None, "r", None, &expiry)
        );
        let inc_dst = format!("/{ACCOUNT}/{CONTAINER}/inc.vhd");
        assert_eq!(
            server
                .put_sas(
                    &format!("{inc_dst}?comp=incrementalcopy"),
                    &c_sas,
                    &[("x-ms-copy-source", &inc_src1)],
                    b""
                )
                .status(),
            202
        );
        let snap2 = server.key_req(Method::PUT, &format!("{page_p}?comp=snapshot"), &[], b"");
        assert_eq!(snap2.status(), 201);
        let snap2_time = snap2.headers()["x-ms-snapshot"]
            .to_str()
            .unwrap()
            .to_owned();
        let inc_src2 = format!(
            "{}/{ACCOUNT}/{CONTAINER}/page.vhd?snapshot={snap2_time}&{}",
            server.blob,
            service_sas(None, "r", None, &expiry)
        );
        assert_permission_mismatch(
            server.put_sas(
                &format!("{inc_dst}?comp=incrementalcopy"),
                &c_sas,
                &[("x-ms-copy-source", &inc_src2)],
                b"",
            ),
            "sp=c Incremental Copy Blob overwrite",
        );

        // Create-only overwrite refusal takes precedence over an active lease on the target blob.
        let leased = server.key_req(
            Method::PUT,
            &format!("{p}?comp=lease"),
            &[
                ("x-ms-lease-action", "acquire"),
                ("x-ms-lease-duration", "60"),
            ],
            b"",
        );
        assert_eq!(leased.status(), 201);
        assert_unauthorized_overwrite(
            server.put_block(&p, &c_sas, b"leased"),
            "sp=c overwrite on leased blob must fail with 403, not 412",
        );

        // 5. Deleting a blob makes it creatable again with sp=c.
        assert_eq!(
            server.key_req(Method::DELETE, &copy_dst, &[], b"").status(),
            202
        );
        assert_eq!(server.put_block(&copy_dst, &c_sas, b"reborn").status(), 201);
        assert_eq!(server.read_blob("copied.txt").1, b"reborn");

        // 6. Stored Access Policy with Permission="c" (no sp in query string) enforces the same rule.
        let acl_xml = format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?><SignedIdentifiers><SignedIdentifier><Id>createonly</Id><AccessPolicy><Start>{}</Start><Expiry>{expiry}</Expiry><Permission>c</Permission></AccessPolicy></SignedIdentifier></SignedIdentifiers>",
            iso(-60)
        );
        assert_eq!(
            server
                .key_req(
                    Method::PUT,
                    &format!("/{ACCOUNT}/{CONTAINER}?restype=container&comp=acl"),
                    &[],
                    acl_xml.as_bytes(),
                )
                .status(),
            200
        );
        let policy_sas = service_sas(None, "", Some("createonly"), "");
        let policy_blob = format!("/{ACCOUNT}/{CONTAINER}/policy.txt");
        assert_eq!(
            server
                .put_block(&policy_blob, &policy_sas, b"via-policy")
                .status(),
            201
        );
        assert_unauthorized_overwrite(
            server.put_block(&policy_blob, &policy_sas, b"overwrite"),
            "stored access policy Permission=c overwrite",
        );
        assert_eq!(server.read_blob("policy.txt").1, b"via-policy");
    }
}

#[test]
fn user_delegation_create_only_sas_refuses_overwrite() {
    let server = Emulator::start(None, &["--tls-generate", "--oauth", "basic"]);
    server.create_container();

    let start = iso(-60);
    let expiry = iso(3600);
    let key_xml = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?><KeyInfo><Start>{start}</Start><Expiry>{expiry}</Expiry></KeyInfo>"
    );
    let resp = server
        .client
        .post(server.url(&format!(
            "/{ACCOUNT}?restype=service&comp=userdelegationkey"
        )))
        .header("authorization", format!("Bearer {}", fake_jwt()))
        .header("x-ms-version", VERSION)
        .header("x-ms-date", httpdate::fmt_http_date(SystemTime::now()))
        .body(key_xml)
        .send()
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body = resp.text().unwrap();
    let skoid = xml_tag(&body, "SignedOid");
    let sktid = xml_tag(&body, "SignedTid");
    let skt = xml_tag(&body, "SignedStart");
    let ske = xml_tag(&body, "SignedExpiry");
    let sks = xml_tag(&body, "SignedService");
    let skv = xml_tag(&body, "SignedVersion");
    let udk = STANDARD.decode(xml_tag(&body, "Value")).unwrap();

    let canonical = format!("/blob/{ACCOUNT}/{CONTAINER}");
    let to_sign = format!(
        "c\n{start}\n{expiry}\n{canonical}\n{skoid}\n{sktid}\n{skt}\n{ske}\n{sks}\n{skv}\n\n\n\n\n\n{VERSION}\nc\n\n\n\n\n\n\n"
    );
    let sig = sign(&udk, &to_sign);
    let udsas = encode_query(&[
        ("sv", VERSION),
        ("sr", "c"),
        ("sp", "c"),
        ("st", &start),
        ("se", &expiry),
        ("skoid", skoid),
        ("sktid", sktid),
        ("skt", skt),
        ("ske", ske),
        ("sks", sks),
        ("skv", skv),
        ("sig", &sig),
    ]);

    let path = format!("/{ACCOUNT}/{CONTAINER}/udsas.txt");
    assert_eq!(server.put_block(&path, &udsas, b"ud-first").status(), 201);
    assert_unauthorized_overwrite(
        server.put_block(&path, &udsas, b"ud-second"),
        "user delegation SAS sp=c overwrite",
    );
    assert_eq!(server.read_blob("udsas.txt").1, b"ud-first");
}
