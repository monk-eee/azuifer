//! Typed service clients over a real `azuifer` process (ADR-0077): real HTTP and real storage,
//! no mocks, one place for starting a server, signing a request and asserting a response.

pub mod files;
pub mod queue;
pub mod table;

use super::{
    http,
    sas::{self},
    server,
    signing::{KeyScheme, SharedKey},
};
use reqwest::{
    Method, Url,
    blocking::{Client, Response},
};
use std::{
    collections::BTreeMap,
    path::Path,
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, SystemTime},
};

pub const ACCOUNT: &str = "testaccount";
pub const VERSION: &str = "2023-11-03";
pub const KEY: [u8; 32] = [41; 32];

/// How a request proves who sent it.
pub enum Auth {
    Key,
    Lite,
    Anonymous,
    Bearer(String),
    Sas(String),
}

/// A running server with the account `testaccount`, and the clock the tests move.
pub struct Node {
    pub process: server::Process,
    pub blob: Option<String>,
    pub dfs: Option<String>,
    pub queue: Option<String>,
    pub file: Option<String>,
    pub table: Option<String>,
    /// The listeners the server announced, in order.
    pub listeners: Vec<String>,
    pub admin: String,
    pub client: Client,
    offset: AtomicU64,
}

impl Node {
    /// Starts `services` on loopback, waits until the server answers `/readyz`, and returns it.
    pub fn start(services: &str, location: Option<&Path>, extra: &[&str], timeout: u64) -> Self {
        let mut command = server::serve(server::account(ACCOUNT, &KEY), Some(services), location);
        command.args(extra);
        Self::from_command(command, timeout)
    }

    /// Starts the server `command` runs and waits until it answers `/readyz`.
    pub fn from_command(mut command: Command, timeout: u64) -> Self {
        let (process, listeners) = server::spawn(&mut command);
        let node = Self {
            process,
            blob: listeners.get("blob").map(str::to_owned),
            dfs: listeners.get("dfs").map(str::to_owned),
            queue: listeners.get("queue").map(str::to_owned),
            file: listeners.get("file").map(str::to_owned),
            table: listeners.get("table").map(str::to_owned),
            listeners: listeners
                .urls
                .iter()
                .map(|(name, _)| name.clone())
                .collect(),
            admin: listeners.url("admin").into(),
            client: server::client(timeout),
            offset: AtomicU64::new(0),
        };
        let ready = node.client.get(format!("{}/readyz", node.admin)).send();
        assert_eq!(ready.unwrap().text().unwrap(), "ready\n");
        node
    }

    pub fn crash(mut self) {
        self.process.crash();
    }

    /// The server's current time: the real clock plus how far the test advanced it.
    pub fn now(&self) -> SystemTime {
        SystemTime::now() + Duration::from_secs(self.offset.load(Ordering::Relaxed))
    }

    /// Moves a `--test-clock` server forward and keeps signed dates in step.
    pub fn advance(&self, seconds: u64) {
        let url = format!("{}/_azuifer/clock/advance?seconds={seconds}", self.admin);
        self.client.post(url).send().unwrap().expect(200);
        self.offset.fetch_add(seconds, Ordering::Relaxed);
    }

    /// A Shared Key request signed for `key`, with the payload sent for PUT only.
    pub fn signed(
        &self,
        endpoint: &str,
        method: Method,
        path: &str,
        extra: &[(&str, &str)],
        body: &[u8],
        key: &[u8],
    ) -> Response {
        let url = Url::parse(&format!("{endpoint}{path}")).unwrap();
        let body = (method == Method::PUT).then_some(body);
        SharedKey(ACCOUNT, key)
            .at(VERSION, self.now())
            .signed(&self.client, method, url, extra, body)
            .send()
            .expect("HTTP request completed")
    }

    /// A request under any credential, with the payload sent for PUT, PATCH and POST.
    pub fn send(
        &self,
        base: &str,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
        auth: &Auth,
    ) -> Response {
        let method = Method::from_bytes(method.as_bytes()).unwrap();
        let path = match auth {
            Auth::Sas(token) => sas::with_token(path, token),
            _ => path.to_owned(),
        };
        let url = Url::parse(&format!("{base}{path}")).unwrap();
        let has_body = matches!(method.as_str(), "PUT" | "PATCH" | "POST");
        let length = has_body.then_some(body.len());
        let signed = match auth {
            Auth::Key => self.shared_key(method.as_str(), &url, headers, length),
            Auth::Lite => self.shared_key_lite(method.as_str(), &url, headers),
            Auth::Anonymous | Auth::Sas(_) => with_version(headers),
            Auth::Bearer(token) => {
                let mut all = with_version(headers);
                all.insert("authorization".into(), format!("Bearer {token}"));
                all
            }
        };
        http::request(&self.client, method, url, signed, has_body.then_some(body))
            .send()
            .expect("HTTP request completed")
    }

    pub fn shared_key(
        &self,
        method: &str,
        url: &Url,
        extra: &[(&str, &str)],
        length: Option<usize>,
    ) -> BTreeMap<String, String> {
        let mut headers = with_version(extra);
        headers
            .entry("x-ms-date".into())
            .or_insert_with(|| httpdate::fmt_http_date(self.now()));
        if let Some(length) = length {
            headers.insert("content-length".into(), length.to_string());
        }
        let length = length
            .filter(|n| *n > 0)
            .map_or("", |_| headers["content-length"].as_str());
        let auth =
            SharedKey(ACCOUNT, &KEY).authorization(KeyScheme::Full, method, url, &headers, length);
        headers.insert("authorization".into(), auth);
        headers
    }

    pub fn shared_key_lite(
        &self,
        method: &str,
        url: &Url,
        extra: &[(&str, &str)],
    ) -> BTreeMap<String, String> {
        let mut headers = with_version(extra);
        headers.insert("x-ms-date".into(), httpdate::fmt_http_date(self.now()));
        let auth =
            SharedKey(ACCOUNT, &KEY).authorization(KeyScheme::Lite, method, url, &headers, "");
        headers.insert("authorization".into(), auth);
        headers
    }

    pub fn blob_client(&self) -> BlobClient<'_> {
        BlobClient(self)
    }

    pub fn dfs_client(&self) -> DfsClient<'_> {
        DfsClient(self)
    }

    pub fn files_client(&self) -> files::FilesClient<'_> {
        files::FilesClient(self)
    }

    pub fn table_client(&self) -> table::TableClient<'_> {
        table::TableClient(self)
    }

    pub fn queue_client(&self) -> queue::QueueClient<'_> {
        queue::QueueClient(self)
    }
}

fn with_version(extra: &[(&str, &str)]) -> BTreeMap<String, String> {
    let mut headers = BTreeMap::from([("x-ms-version".to_owned(), VERSION.to_owned())]);
    for (name, value) in extra {
        headers.insert((*name).to_owned(), (*value).to_owned());
    }
    headers
}

/// The Blob endpoint of a [`Node`]: Shared Key requests and the verbs tests repeat.
pub struct BlobClient<'a>(&'a Node);

impl BlobClient<'_> {
    fn endpoint(&self) -> &str {
        self.0.blob.as_deref().expect("Blob listener URL")
    }

    pub fn request(
        &self,
        method: Method,
        path: &str,
        extra: &[(&str, &str)],
        body: &[u8],
    ) -> Response {
        self.0
            .signed(self.endpoint(), method, path, extra, body, &KEY)
    }

    pub fn request_with_key(
        &self,
        method: Method,
        path: &str,
        extra: &[(&str, &str)],
        body: &[u8],
        key: &[u8],
    ) -> Response {
        self.0
            .signed(self.endpoint(), method, path, extra, body, key)
    }

    /// A request without Authorization, with extra headers such as `host` or `origin`.
    pub fn raw(
        &self,
        method: Method,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Response {
        super::blob::unsigned(&self.0.client, self.endpoint(), method, path, headers, body)
    }

    /// Put Blob of a block blob.
    pub fn put(&self, path: &str, extra: &[(&str, &str)], bytes: &[u8]) -> Response {
        let mut headers = vec![("x-ms-blob-type", "BlockBlob")];
        headers.extend_from_slice(extra);
        self.request(Method::PUT, path, &headers, bytes)
    }
}

/// The Data Lake endpoint of a [`Node`].
pub struct DfsClient<'a>(&'a Node);

impl DfsClient<'_> {
    fn endpoint(&self) -> &str {
        self.0.dfs.as_deref().expect("DFS listener URL")
    }

    pub fn request(
        &self,
        method: Method,
        path: &str,
        extra: &[(&str, &str)],
        body: &[u8],
    ) -> Response {
        self.0
            .signed(self.endpoint(), method, path, extra, body, &KEY)
    }

    pub fn send(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
        auth: &Auth,
    ) -> Response {
        self.0
            .send(self.endpoint(), method, path, headers, body, auth)
    }
}

/// Response assertions that name the expectation in the failure.
pub trait Expect: Sized {
    /// Asserts the status and returns the response for further checks.
    fn expect(self, status: u16) -> Response;

    /// Asserts a Blob-style error (the status, the `x-ms-error-code` header and the XML code)
    /// and returns the body.
    fn expect_error(self, status: u16, code: &str) -> String;
}

impl Expect for Response {
    #[track_caller]
    fn expect(self, status: u16) -> Response {
        assert_eq!(self.status().as_u16(), status);
        self
    }

    #[track_caller]
    fn expect_error(self, status: u16, code: &str) -> String {
        assert_eq!(self.status().as_u16(), status);
        assert_eq!(self.headers()["x-ms-error-code"], code);
        let body = self.text().unwrap();
        assert!(body.contains(&format!("<Code>{code}</Code>")), "{body}");
        body
    }
}
