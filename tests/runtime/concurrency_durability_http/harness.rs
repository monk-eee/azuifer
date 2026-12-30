//! A running server, signed requests and the helpers the tests share.

use crate::common::server::AdminRequest as _;
use crate::common::{server, signing::SharedKey};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use reqwest::{Method, Url, blocking::Client};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
    process::Stdio,
    sync::{
        Barrier,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::{Duration, SystemTime},
};

pub const ACCOUNT: &str = "testaccount";
pub const VERSION: &str = "2023-11-03";
pub const KEY: [u8; 32] = [41; 32];
pub const THREADS: usize = 16;
pub const C: &str = "/testaccount/race";

pub struct Reply {
    pub status: u16,
    pub code: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl Reply {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub fn header(&self, name: &str) -> &str {
        self.headers.get(name).map_or("", String::as_str)
    }
}

pub struct Server {
    child: server::Process,
    pub blob: String,
    pub dfs: String,
    pub admin: String,
    pub client: Client,
    pub offset: AtomicU64,
}

impl Server {
    pub fn start(location: Option<&Path>, extra: &[&str]) -> Self {
        Self::launch(location, true, extra)
    }

    /// A server whose account has no hierarchical namespace.
    pub fn flat(location: Option<&Path>, extra: &[&str]) -> Self {
        Self::launch(location, false, extra)
    }

    pub fn launch(location: Option<&Path>, hns: bool, extra: &[&str]) -> Self {
        let mut command = server::serve(server::account(ACCOUNT, &KEY), Some("blob,dfs"), location);
        if hns {
            command.args(["--hns-accounts", ACCOUNT]);
        }
        command.args(extra);
        command.stderr(Stdio::null());
        let (child, listeners) = server::spawn(&mut command);
        Self {
            child,
            blob: listeners.url("blob").into(),
            dfs: listeners.url("dfs").into(),
            admin: listeners.url("admin").into(),
            client: server::client(60),
            offset: AtomicU64::new(0),
        }
    }

    pub fn now(&self) -> SystemTime {
        SystemTime::now() + Duration::from_secs(self.offset.load(Ordering::SeqCst))
    }

    /// Moves a server started with --test-clock, and the dates requests are signed with.
    pub fn advance(&self, seconds: u64) {
        let response = self
            .client
            .post(format!(
                "{}/_azuifer/clock/advance?seconds={seconds}",
                self.admin
            ))
            .with_admin_token()
            .send()
            .unwrap();
        assert_eq!(response.status(), 200);
        self.offset.fetch_add(seconds, Ordering::SeqCst);
    }

    /// Kills the process without letting it shut down, as a crash or power loss would.
    pub fn crash(mut self) {
        self.child.crash();
    }

    pub fn alive(&mut self) -> bool {
        self.child.running()
    }

    pub fn send(
        &self,
        base: &str,
        method: &str,
        path: &str,
        extra: &[(&str, &str)],
        body: &[u8],
    ) -> Reply {
        let url = Url::parse(&format!("{base}{path}")).unwrap();
        let method = Method::from_bytes(method.as_bytes()).unwrap();
        let has_body = matches!(method.as_str(), "PUT" | "PATCH" | "POST");
        let headers = signed(
            method.as_str(),
            &url,
            extra,
            has_body.then_some(body.len()),
            self.now(),
        );
        let mut request = self.client.request(method, url);
        for (name, value) in headers {
            request = request.header(name, value);
        }
        if has_body {
            request = request.body(body.to_vec());
        }
        let response = request.send().expect("HTTP request completed");
        let status = response.status().as_u16();
        let headers: BTreeMap<String, String> = response
            .headers()
            .iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_owned(),
                    value.to_str().unwrap_or("").to_owned(),
                )
            })
            .collect();
        Reply {
            status,
            code: headers.get("x-ms-error-code").cloned().unwrap_or_default(),
            headers,
            body: response.bytes().expect("response body").to_vec(),
        }
    }

    pub fn blob(&self, method: &str, path: &str, extra: &[(&str, &str)], body: &[u8]) -> Reply {
        self.send(&self.blob, method, path, extra, body)
    }

    pub fn dfs(&self, method: &str, path: &str, extra: &[(&str, &str)], body: &[u8]) -> Reply {
        self.send(&self.dfs, method, path, extra, body)
    }

    pub fn container(&self, name: &str) {
        let made = self.blob(
            "PUT",
            &format!("/{ACCOUNT}/{name}?restype=container"),
            &[],
            b"",
        );
        assert_eq!(made.status, 201, "{}", made.text());
    }

    pub fn put(&self, name: &str, body: &[u8]) -> Reply {
        self.blob("PUT", name, &[("x-ms-blob-type", "BlockBlob")], body)
    }

    pub fn names(&self, container: &str, query: &str) -> Vec<String> {
        let listing = self.blob(
            "GET",
            &format!("/{ACCOUNT}/{container}?restype=container&comp=list{query}"),
            &[],
            b"",
        );
        assert_eq!(listing.status, 200, "{}", listing.text());
        let text = listing.text();
        text.split("<Name>")
            .skip(1)
            .map(|part| part.split("</Name>").next().unwrap().to_owned())
            .collect()
    }
}

/// The headers of a Shared Key request; `length` is the declared body length, if it has a body.
pub fn signed(
    method: &str,
    url: &Url,
    extra: &[(&str, &str)],
    length: Option<usize>,
    now: SystemTime,
) -> BTreeMap<String, String> {
    SharedKey(ACCOUNT, &KEY).headers(method, url, extra, length, Some(VERSION), now)
}
/// Runs `work(i)` for `i` in `0..count` on as many threads, released together.
pub fn race<T: Send>(count: usize, work: impl Fn(usize) -> T + Sync) -> Vec<T> {
    let barrier = Barrier::new(count);
    thread::scope(|scope| {
        let handles: Vec<_> = (0..count)
            .map(|index| {
                let (barrier, work) = (&barrier, &work);
                scope.spawn(move || {
                    barrier.wait();
                    work(index)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect()
    })
}

pub fn count(replies: &[Reply], status: u16) -> usize {
    replies
        .iter()
        .filter(|reply| reply.status == status)
        .count()
}

/// No reply is a server error, and every failure carries an Azure error code.
pub fn assert_clean(replies: &[Reply]) {
    for reply in replies {
        assert!(
            reply.status < 500,
            "{} {}: {}",
            reply.status,
            reply.code,
            reply.text()
        );
        if reply.status >= 400 {
            assert!(!reply.code.is_empty(), "{} has no error code", reply.status);
        }
    }
}

pub fn in_both_modes(check: impl Fn(&Server)) {
    check(&Server::start(None, &[]));
    let root = tempfile::tempdir().unwrap();
    check(&Server::start(Some(root.path()), &[]));
}

pub fn block_id(index: usize) -> String {
    STANDARD
        .encode(format!("block-{index:04}"))
        .replace('=', "%3D")
}

pub fn encode(value: &str) -> String {
    value
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

pub fn extents(location: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(location.join("content"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

pub fn borrowed<'a>(headers: &'a [(&'static str, String)]) -> Vec<(&'static str, &'a str)> {
    headers
        .iter()
        .map(|(name, value)| (*name, value.as_str()))
        .collect()
}

pub fn must(reply: Reply, status: u16) -> Reply {
    assert_eq!(reply.status, status, "{} {}", reply.code, reply.text());
    reply
}

pub fn tree(server: &Server, root: &str) -> Vec<(String, String)> {
    let mut files = Vec::new();
    for dir in 0..3 {
        for file in 0..8 {
            let name = format!("{C}/{root}/d{dir}/f{file}");
            let content = format!("{root}-{dir}-{file}");
            must(server.put(&name, content.as_bytes()), 201);
            files.push((name, content));
        }
    }
    files
}

pub fn set(names: Vec<String>) -> BTreeSet<String> {
    names.into_iter().collect()
}

pub fn rename(server: &Server, from: &str, to: &str) -> Reply {
    server.dfs(
        "PUT",
        &format!("{C}/{to}"),
        &[("x-ms-rename-source", &format!("/race/{from}"))],
        b"",
    )
}
