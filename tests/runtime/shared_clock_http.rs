//! One `--test-clock` shared by every service: the admin listener moves time for Queue, Blob
//! and Files together, so visibility, TTLs and lease expiry are observed without sleeping.

use crate::common::server::AdminRequest as _;
use crate::common::{
    http::{self, Reply},
    server,
    signing::{KeyScheme, SharedKey},
};

use reqwest::{Method, Url, blocking::Client};
use std::{
    collections::BTreeMap,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const ACCOUNT: &str = "testaccount";
const VERSION: &str = "2023-11-03";
const KEY: [u8; 32] = [41; 32];
const LEASE_ID: &str = "7a1f6d0e-3c1b-4d6f-9d0e-0a5e1c2b3d4f";

struct Emulator {
    _child: server::Process,
    urls: BTreeMap<String, String>,
    client: Client,
}

impl Emulator {
    fn start(extra: &[&str]) -> Self {
        let (child, listeners) =
            server::spawn(server::serve(server::account(ACCOUNT, &KEY), None, None).args(extra));
        Self {
            _child: child,
            urls: listeners.urls.into_iter().collect(),
            client: server::client(10),
        }
    }

    fn clocked() -> Self {
        Self::start(&["--test-clock"])
    }

    /// The clock on `listener`, which both the admin and Blob listeners serve.
    fn clock_at(&self, listener: &str) -> i64 {
        let reply = self
            .client
            .get(format!("{}/_azuifer/clock", self.urls[listener]))
            .with_admin_token()
            .send()
            .unwrap();
        assert_eq!(reply.status(), 200);
        let body = reply.text().unwrap();
        body.strip_prefix("{\"unix_ms\":")
            .and_then(|rest| rest.strip_suffix('}'))
            .unwrap_or_else(|| panic!("clock body {body}"))
            .parse()
            .unwrap()
    }

    fn advance_at(&self, listener: &str, query: &str) {
        let reply = self
            .client
            .post(format!(
                "{}/_azuifer/clock/advance?{query}",
                self.urls[listener]
            ))
            .with_admin_token()
            .send()
            .unwrap();
        assert_eq!(reply.status(), 200);
    }

    fn set_clock(&self, at: SystemTime) {
        let at = azuifer_core::sas::format_time(at);
        let url = format!("{}/clock/set?at={at}", self.urls["admin"]);
        assert_eq!(
            self.client
                .post(url)
                .with_admin_token()
                .send()
                .unwrap()
                .status(),
            200
        );
    }

    fn advance(&self, seconds: u64) {
        self.advance_at("admin", &format!("seconds={seconds}"));
    }

    fn send(
        &self,
        service: &str,
        method: &str,
        target: &str,
        extra: &[(&str, &str)],
        body: &str,
    ) -> Reply {
        // Signed dates follow the server's clock so advancing it never trips the skew check.
        let now = UNIX_EPOCH + Duration::from_millis(self.clock_at("admin").unsigned_abs());
        self.send_at(now, service, method, target, extra, body)
    }

    /// A request signed at `now`.
    fn send_at(
        &self,
        now: SystemTime,
        service: &str,
        method: &str,
        target: &str,
        extra: &[(&str, &str)],
        body: &str,
    ) -> Reply {
        let method = Method::from_bytes(method.as_bytes()).unwrap();
        let url = Url::parse(&format!("{}/{ACCOUNT}{target}", self.urls[service])).unwrap();
        let mut headers = crate::common::signing::request_headers(
            now,
            Some(VERSION),
            (!body.is_empty()).then_some(body.len()),
            extra,
        );
        let authorization =
            SharedKey(ACCOUNT, &KEY).sign_declared(KeyScheme::Full, &method, &url, &headers);
        headers.insert("authorization".into(), authorization);
        let body = matches!(method, Method::PUT | Method::POST).then_some(body.as_bytes());
        http::request(&self.client, method, url, headers, body)
            .send()
            .expect("HTTP request completed")
            .into()
    }
}

const MESSAGE: &str = "<QueueMessage><MessageText>hello</MessageText></QueueMessage>";
const LEASE_15: [(&str, &str); 3] = [
    ("x-ms-lease-action", "acquire"),
    ("x-ms-lease-duration", "15"),
    ("x-ms-proposed-lease-id", LEASE_ID),
];

#[test]
fn the_clock_endpoints_live_on_the_admin_listener_and_share_one_clock() {
    let server = Emulator::clocked();
    let before = server.clock_at("admin");
    server.advance_at("admin", "seconds=100");
    let on_blob = server.clock_at("blob");
    assert!(on_blob >= before + 100_000, "{on_blob} vs {before}");
    server.advance_at("blob", "ms=500");
    let after = server.clock_at("admin");
    assert!(after >= on_blob + 500, "{after} vs {on_blob}");
    assert!(
        after
            < SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis() as i64
                + 150_000
    );

    let bad = server
        .client
        .post(format!(
            "{}/_azuifer/clock/advance?seconds=soon",
            server.urls["admin"]
        ))
        .with_admin_token()
        .send()
        .unwrap();
    assert_eq!(bad.status(), 400);
    let wrong_method = server
        .client
        .get(format!(
            "{}/_azuifer/clock/advance?seconds=1",
            server.urls["admin"]
        ))
        .with_admin_token()
        .send()
        .unwrap();
    assert_eq!(wrong_method.status(), 501);
    assert_eq!(
        server
            .client
            .get(format!("{}/readyz", server.urls["admin"]))
            .send()
            .unwrap()
            .status(),
        200
    );
}

/// The routes that `azuniverse serve --test-clock` calls on every product.
#[test]
fn the_shared_clock_routes_move_the_same_clock() {
    const YEAR_2031: i64 = 1_924_992_000_000;
    let server = Emulator::clocked();
    let call = |method: Method, path: &str, status: u16| -> serde_json::Value {
        let url = format!("{}{path}", server.urls["admin"]);
        let reply = server
            .client
            .request(method, url)
            .with_admin_token()
            .send()
            .unwrap();
        assert_eq!(reply.status(), status, "{path}");
        serde_json::from_str(&reply.text().unwrap()).unwrap()
    };
    assert_eq!(call(Method::GET, "/clock", 200)["frozen"], false);
    let frozen = call(Method::POST, "/clock/freeze", 200);
    assert_eq!(frozen["frozen"], true);
    let at = frozen["unix_ms"].as_i64().unwrap();
    call(Method::POST, "/clock/advance?by=PT1H", 200);
    for listener in ["admin", "blob"] {
        assert_eq!(server.clock_at(listener), at + 3_600_000);
    }
    server.advance(1);
    let shown = call(Method::GET, "/clock", 200);
    assert_eq!(shown["unix_ms"], at + 3_601_000);

    call(Method::POST, "/clock/set?at=2031-01-01T00:00:00Z", 200);
    assert_eq!(server.clock_at("admin"), YEAR_2031);
    server.send("queue", "PUT", "/shared", &[], "").expect(201);
    let messages = "/shared/messages?messagettl=60";
    server
        .send("queue", "POST", messages, &[], MESSAGE)
        .expect(201);
    let peek = || {
        let peek = "/shared/messages?peekonly=true";
        let reply = server.send("queue", "GET", peek, &[], "").expect(200);
        reply.text().contains("<QueueMessage>")
    };
    call(Method::POST, "/clock/advance?by=PT59S", 200);
    assert!(peek());
    call(Method::POST, "/clock/advance?by=PT1S", 200);
    assert!(!peek());

    call(Method::POST, "/clock/set?at=soon", 400);
    call(Method::POST, "/clock/advance?by=-PT1H", 400);
    call(Method::GET, "/clock/freeze", 405);
    let shown = call(Method::GET, "/clock", 200);
    assert_eq!(shown["unix_ms"], YEAR_2031 + 60_000);
    assert_eq!(call(Method::POST, "/clock/resume", 200)["frozen"], false);
}

#[test]
fn signed_requests_need_the_real_time_or_the_test_clocks() {
    const DAY: Duration = Duration::from_secs(86_400);
    const LISTS: [(&str, &str); 4] = [
        ("blob", "/?comp=list"),
        ("queue", "/?comp=list"),
        ("file", "/?comp=list"),
        ("dfs", "/none?resource=filesystem&recursive=false"),
    ];
    const ACCEPTED: [u16; 4] = [200, 200, 200, 404];
    let statuses = |server: &Emulator, date: SystemTime| {
        LISTS.map(|(service, target)| server.send_at(date, service, "GET", target, &[], "").status)
    };
    let server = Emulator::start(&["--test-clock", "--hns-accounts", ACCOUNT]);
    for days in [365, -365_i64] {
        let real = SystemTime::now();
        let shift = |days: i64| {
            let by = DAY * u32::try_from(days.unsigned_abs()).unwrap();
            if days < 0 { real - by } else { real + by }
        };
        let at = shift(days);
        server.set_clock(at);
        assert_eq!(statuses(&server, real), ACCEPTED, "real date, {days} days");
        assert_eq!(statuses(&server, at), ACCEPTED, "clock's date, {days} days");
        for wrong in [shift(days / 2), shift(-days), shift(2 * days)] {
            assert_eq!(
                statuses(&server, wrong),
                [403; 4],
                "wrong date, {days} days"
            );
        }
    }

    let server = Emulator::start(&["--hns-accounts", ACCOUNT]);
    let real = SystemTime::now();
    assert_eq!(statuses(&server, real), ACCEPTED);
    for wrong in [real + DAY, real - DAY] {
        assert_eq!(statuses(&server, wrong), [403; 4]);
    }
}

#[test]
fn the_admin_listener_has_no_clock_endpoints_without_test_clock() {
    let server = Emulator::start(&[]);
    for (method, path) in [
        (Method::GET, "/_azuifer/clock"),
        (Method::POST, "/_azuifer/clock/advance?seconds=1"),
        (Method::GET, "/clock"),
        (Method::POST, "/clock/set?at=2031-01-01T00:00:00Z"),
        (Method::POST, "/clock/advance?by=PT1H"),
        (Method::POST, "/clock/freeze"),
        (Method::POST, "/clock/resume"),
    ] {
        let reply = server
            .client
            .request(method, format!("{}{path}", server.urls["admin"]))
            .with_admin_token()
            .send()
            .unwrap();
        assert_eq!(reply.status(), 404, "{path}");
    }
}

#[test]
fn one_admin_advance_moves_queue_blob_and_file_time_without_sleeping() {
    let server = Emulator::clocked();

    // Queue: a message hidden for 30 seconds that expires after 100.
    server.send("queue", "PUT", "/clocked", &[], "").expect(201);
    server
        .send(
            "queue",
            "POST",
            "/clocked/messages?messagettl=100",
            &[],
            MESSAGE,
        )
        .expect(201);
    let got = server
        .send(
            "queue",
            "GET",
            "/clocked/messages?visibilitytimeout=30",
            &[],
            "",
        )
        .expect(200);
    assert!(got.text().contains("<MessageText>hello</MessageText>"));
    let hidden = server.send("queue", "GET", "/clocked/messages?peekonly=true", &[], "");
    assert!(!hidden.expect(200).text().contains("<QueueMessage>"));

    // Blob: a 15 second lease guards writes until it expires.
    server
        .send("blob", "PUT", "/clocked?restype=container", &[], "")
        .expect(201);
    server
        .send(
            "blob",
            "PUT",
            "/clocked/b",
            &[("x-ms-blob-type", "BlockBlob")],
            "one",
        )
        .expect(201);
    server
        .send("blob", "PUT", "/clocked/b?comp=lease", &LEASE_15, "")
        .expect(201);
    server
        .send(
            "blob",
            "PUT",
            "/clocked/b",
            &[("x-ms-blob-type", "BlockBlob")],
            "two",
        )
        .assert_error(412, "LeaseIdMissing");
    assert_eq!(
        server
            .send("blob", "HEAD", "/clocked/b", &[], "")
            .expect(200)
            .header("x-ms-lease-state"),
        "leased"
    );

    // Files: a 15 second share lease guards the share until it expires.
    server
        .send("file", "PUT", "/clocked?restype=share", &[], "")
        .expect(201);
    server
        .send(
            "file",
            "PUT",
            "/clocked?restype=share&comp=lease",
            &LEASE_15,
            "",
        )
        .expect(201);
    server
        .send("file", "DELETE", "/clocked?restype=share", &[], "")
        .assert_error(412, "LeaseIdMissing");

    server.advance(31);

    let visible = server
        .send("queue", "GET", "/clocked/messages?peekonly=true", &[], "")
        .expect(200);
    assert!(visible.text().contains("<DequeueCount>1</DequeueCount>"));
    let blob = server
        .send("blob", "HEAD", "/clocked/b", &[], "")
        .expect(200);
    assert_eq!(blob.header("x-ms-lease-state"), "expired");
    server
        .send(
            "blob",
            "PUT",
            "/clocked/b",
            &[("x-ms-blob-type", "BlockBlob")],
            "two",
        )
        .expect(201);
    let share = server
        .send("file", "HEAD", "/clocked?restype=share", &[], "")
        .expect(200);
    assert_eq!(share.header("x-ms-lease-state"), "expired");
    server
        .send("file", "DELETE", "/clocked?restype=share", &[], "")
        .expect(202);

    server.advance(100);

    let expired = server
        .send("queue", "GET", "/clocked/messages?peekonly=true", &[], "")
        .expect(200);
    assert!(!expired.text().contains("<QueueMessage>"));
    let metadata = server
        .send("queue", "HEAD", "/clocked?comp=metadata", &[], "")
        .expect(200);
    assert_eq!(metadata.header("x-ms-approximate-messages-count"), "0");
}

#[test]
fn a_file_lease_never_expires_but_a_share_lease_does() {
    let server = Emulator::clocked();
    server
        .send("file", "PUT", "/clocked?restype=share", &[], "")
        .expect(201);
    server
        .send(
            "file",
            "PUT",
            "/clocked/f.txt",
            &[("x-ms-type", "file"), ("x-ms-content-length", "3")],
            "",
        )
        .expect(201);
    server
        .send(
            "file",
            "PUT",
            "/clocked/f.txt?comp=lease",
            &[
                ("x-ms-lease-action", "acquire"),
                ("x-ms-lease-duration", "-1"),
                ("x-ms-proposed-lease-id", LEASE_ID),
            ],
            "",
        )
        .expect(201);
    server.advance(3600);
    let head = server
        .send("file", "HEAD", "/clocked/f.txt", &[], "")
        .expect(200);
    assert_eq!(head.header("x-ms-lease-state"), "leased");
    assert_eq!(head.header("x-ms-lease-duration"), "infinite");
    server
        .send("file", "DELETE", "/clocked/f.txt", &[], "")
        .assert_error(412, "LeaseIdMissing");
}
