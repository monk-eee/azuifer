mod common;

use crate::common::{
    clients::{
        ACCOUNT, Expect as _, KEY, Node, VERSION,
        queue::{Scheme, message_xml},
    },
    sas, server,
    signing::{SharedKey, sign as hmac},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use reqwest::{Method, Url, blocking::Response};
use std::{
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant, SystemTime},
};

const FAR_FUTURE: &str = "2100-01-01T00:00:00Z";

struct Emulator(Node);

impl std::ops::Deref for Emulator {
    type Target = Node;

    fn deref(&self) -> &Node {
        &self.0
    }
}

fn emulator_command() -> Command {
    server::account(ACCOUNT, &KEY)
}

impl Emulator {
    fn start(location: Option<&Path>, extra: &[&str]) -> Self {
        let mut command = server::serve(emulator_command(), Some("queue"), location);
        command.args(extra);
        Self::spawn(command)
    }

    fn spawn(command: Command) -> Self {
        let node = Node::from_command(command, 10);
        assert_eq!(node.listeners.len(), 2, "queue and admin listeners");
        Self(node)
    }

    fn clock_now(&self) -> SystemTime {
        let text = self
            .client
            .get(format!("{}/_azuifer/clock", self.admin))
            .send()
            .unwrap()
            .text()
            .unwrap();
        let body: serde_json::Value = serde_json::from_str(&text).unwrap();
        std::time::UNIX_EPOCH + Duration::from_millis(body["unix_ms"].as_u64().unwrap())
    }

    fn restart(self, location: &Path) -> Self {
        drop(self);
        Self::start(Some(location), &[])
    }

    fn queue_url(&self) -> &str {
        self.queue_client().endpoint()
    }

    fn url(&self, target: &str) -> Url {
        self.queue_client().url(target)
    }

    fn call(&self, method: Method, target: &str, extra: &[(&str, &str)], body: &str) -> Response {
        self.queue_client().call(method, target, extra, body)
    }

    fn send(
        &self,
        method: Method,
        target: &str,
        extra: &[(&str, &str)],
        body: &str,
        scheme: Scheme,
    ) -> Response {
        self.queue_client()
            .send(method, target, extra, body, scheme)
    }

    fn send_at(
        &self,
        method: Method,
        url: (Url, bool),
        extra: &[(&str, &str)],
        body: &str,
        scheme: Scheme,
        now: SystemTime,
    ) -> Response {
        self.queue_client()
            .send_at(method, url, extra, body, scheme, now)
    }

    fn sas(
        &self,
        method: Method,
        target: &str,
        token: &[(String, String)],
        body: &str,
    ) -> Response {
        self.queue_client().sas(method, target, token, body)
    }

    fn create_queue(&self, name: &str) {
        self.queue_client().create_queue(name);
    }

    fn put(&self, queue: &str, query: &str, text: &str) -> Response {
        self.queue_client().put(queue, query, text)
    }

    fn messages(&self, queue: &str, query: &str) -> String {
        self.queue_client().messages(queue, query)
    }
}
/// The text of the first `<tag>` element, so tests read Azure's XML without a parser.
fn tag<'a>(body: &'a str, name: &str) -> &'a str {
    let open = format!("<{name}>");
    let start = body
        .find(&open)
        .unwrap_or_else(|| panic!("<{name}> in {body}"))
        + open.len();
    let end = body[start..].find(&format!("</{name}>")).unwrap() + start;
    &body[start..end]
}

fn account_sas(
    services: &str,
    types: &str,
    permissions: &str,
    start: Option<&str>,
    expiry: &str,
    protocol: &str,
) -> Vec<(String, String)> {
    let mut fields = vec![
        ("sv", VERSION),
        ("ss", services),
        ("srt", types),
        ("sp", permissions),
        ("se", expiry),
    ];
    if let Some(start) = start {
        fields.push(("st", start));
    }
    if !protocol.is_empty() {
        fields.push(("spr", protocol));
    }
    sas::account_sas(ACCOUNT, &KEY, &fields)
}

fn assert_http_date(value: &str) {
    httpdate::parse_http_date(value).unwrap_or_else(|_| panic!("RFC 1123 date: {value}"));
}

#[test]
fn queue_lifecycle_metadata_and_listing() {
    let server = Emulator::start(None, &[]);
    let created = server
        .call(Method::PUT, "/lifecycle", &[("x-ms-meta-team", "red")], "")
        .expect(201);
    assert_eq!(created.headers()["x-ms-version"], VERSION);
    assert_eq!(created.headers()["x-ms-request-id"].len(), 32);
    assert_http_date(created.headers()["date"].to_str().unwrap());
    assert_eq!(
        server
            .call(Method::PUT, "/lifecycle", &[("x-ms-meta-team", "red")], "")
            .status(),
        204,
        "same metadata is idempotent"
    );
    server
        .call(Method::PUT, "/lifecycle", &[("x-ms-meta-team", "blue")], "")
        .expect_error(409, "QueueAlreadyExists");
    server
        .call(Method::PUT, "/lifecycle", &[], "")
        .expect_error(409, "QueueAlreadyExists");

    let properties = server
        .call(Method::GET, "/lifecycle?comp=metadata", &[], "")
        .expect(200);
    assert_eq!(properties.headers()["x-ms-meta-team"], "red");
    assert_eq!(properties.headers()["x-ms-approximate-messages-count"], "0");
    let head = server
        .call(Method::HEAD, "/lifecycle?comp=metadata", &[], "")
        .expect(200);
    assert_eq!(head.headers()["x-ms-meta-team"], "red");

    server
        .call(
            Method::PUT,
            "/lifecycle?comp=metadata",
            &[("x-ms-meta-a", "1"), ("x-ms-meta-b", "2")],
            "",
        )
        .expect(204);
    server.put("lifecycle", "", "one");
    server.put("lifecycle", "", "two");
    let after = server.call(Method::GET, "/lifecycle?comp=metadata", &[], "");
    assert_eq!(after.headers()["x-ms-meta-a"], "1");
    assert!(!after.headers().contains_key("x-ms-meta-team"));
    assert_eq!(after.headers()["x-ms-approximate-messages-count"], "2");
    server
        .call(Method::PUT, "/lifecycle?comp=metadata", &[], "")
        .expect(204);
    let none = server.call(Method::GET, "/lifecycle?comp=metadata", &[], "");
    assert!(!none.headers().contains_key("x-ms-meta-a"));

    for name in ["alpha1", "alpha2", "alpha3", "beta1"] {
        server.create_queue(name);
    }
    server.call(
        Method::PUT,
        "/alpha2?comp=metadata",
        &[("x-ms-meta-k", "v & w")],
        "",
    );
    let first = server
        .call(
            Method::GET,
            "?comp=list&prefix=alpha&maxresults=2&include=metadata",
            &[],
            "",
        )
        .text()
        .unwrap();
    assert!(first.contains(&format!(
        "ServiceEndpoint=\"{}/{ACCOUNT}/\"",
        server.queue_url()
    )));
    assert_eq!(tag(&first, "Prefix"), "alpha");
    assert_eq!(tag(&first, "MaxResults"), "2");
    assert!(first.contains("<Name>alpha1</Name>") && first.contains("<Name>alpha2</Name>"));
    assert!(first.contains("<Metadata><k>v &amp; w</k></Metadata>"));
    let marker = tag(&first, "NextMarker").to_owned();
    assert!(!marker.is_empty());
    let second = server
        .call(
            Method::GET,
            &format!("?comp=list&prefix=alpha&maxresults=2&marker={marker}"),
            &[],
            "",
        )
        .text()
        .unwrap();
    assert!(second.contains("<Name>alpha3</Name>") && !second.contains("alpha2"));
    assert!(second.contains("<NextMarker></NextMarker>"));
    assert!(!second.contains("<Metadata>"), "metadata only on request");
    let all = server
        .call(Method::GET, "?comp=list", &[], "")
        .text()
        .unwrap();
    assert_eq!(all.matches("<Queue>").count(), 5);
    server
        .call(Method::GET, "?comp=list&maxresults=5001", &[], "")
        .expect_error(400, "OutOfRangeQueryParameterValue");
    server
        .call(Method::GET, "?comp=list&include=bogus", &[], "")
        .expect_error(400, "InvalidQueryParameterValue");

    server
        .call(Method::DELETE, "/lifecycle", &[], "")
        .expect(204);
    server
        .call(Method::GET, "/lifecycle?comp=metadata", &[], "")
        .expect_error(404, "QueueNotFound");
    server
        .call(Method::DELETE, "/lifecycle", &[], "")
        .expect_error(404, "QueueNotFound");
    let head_missing = server
        .call(Method::HEAD, "/lifecycle?comp=metadata", &[], "")
        .expect(404);
    assert_eq!(head_missing.headers()["x-ms-error-code"], "QueueNotFound");
    assert_eq!(head_missing.text().unwrap(), "");
    server
        .call(Method::PUT, "/ab", &[], "")
        .expect_error(400, "OutOfRangeInput");
    server
        .call(Method::PUT, "/Upper", &[], "")
        .expect_error(400, "InvalidResourceName");
    server
        .call(Method::PUT, "/dou--ble", &[], "")
        .expect_error(400, "InvalidResourceName");
    server
        .call(Method::PUT, "/badmeta", &[("x-ms-meta-1bad", "v")], "")
        .expect_error(400, "InvalidMetadata");
    server
        .call(Method::POST, "/alpha1", &[], "")
        .expect_error(405, "UnsupportedHttpVerb");
}

#[test]
fn message_operations_receipts_and_errors() {
    let server = Emulator::start(None, &[]);
    server.create_queue("messages");
    let put = server.put("messages", "", "hello <&> world").expect(201);
    let body = put.text().unwrap();
    assert!(body.starts_with(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?><QueueMessagesList><QueueMessage>"
    ));
    let id = tag(&body, "MessageId").to_owned();
    assert_eq!(id.len(), 36);
    for name in ["InsertionTime", "ExpirationTime", "TimeNextVisible"] {
        assert_http_date(tag(&body, name));
    }
    assert!(!tag(&body, "PopReceipt").is_empty());
    assert!(!body.contains("MessageText"));
    let inserted = httpdate::parse_http_date(tag(&body, "InsertionTime")).unwrap();
    let expires = httpdate::parse_http_date(tag(&body, "ExpirationTime")).unwrap();
    let seven_days = expires.duration_since(inserted).unwrap();
    assert!(
        seven_days >= Duration::from_secs(7 * 86_400 - 1)
            && seven_days <= Duration::from_secs(7 * 86_400 + 1)
    );

    let peek = server.messages("messages", "?peekonly=true");
    assert_eq!(tag(&peek, "MessageId"), id);
    assert_eq!(tag(&peek, "MessageText"), "hello &lt;&amp;&gt; world");
    assert_eq!(tag(&peek, "DequeueCount"), "0");
    assert!(!peek.contains("PopReceipt"));

    let got = server.messages("messages", "?visibilitytimeout=60");
    assert_eq!(tag(&got, "DequeueCount"), "1");
    let receipt = tag(&got, "PopReceipt").to_owned();
    assert_http_date(tag(&got, "TimeNextVisible"));
    assert!(!server.messages("messages", "").contains("<QueueMessage>"));
    assert!(
        !server
            .messages("messages", "?peekonly=true")
            .contains("<QueueMessage>"),
        "invisible messages are not peeked"
    );

    let encoded = |value: &str| {
        Url::parse_with_params("http://x/", [("popreceipt", value)])
            .unwrap()
            .query()
            .unwrap()
            .to_owned()
    };
    let target =
        |receipt: &str, extra: &str| format!("/messages/messages/{id}?{}{extra}", encoded(receipt));
    server
        .call(Method::DELETE, &target("bogus", ""), &[], "")
        .expect_error(400, "InvalidQueryParameterValue");
    server
        .call(
            Method::PUT,
            &target("bogus", "&visibilitytimeout=5"),
            &[],
            &message_xml("x"),
        )
        .expect_error(400, "InvalidQueryParameterValue");
    server
        .call(Method::DELETE, &format!("/messages/messages/{id}"), &[], "")
        .expect_error(400, "MissingRequiredQueryParameter");
    server
        .call(Method::PUT, &target(&receipt, ""), &[], "")
        .expect_error(400, "MissingRequiredQueryParameter");

    let update = server
        .call(
            Method::PUT,
            &target(&receipt, "&visibilitytimeout=0"),
            &[],
            &message_xml("updated & new"),
        )
        .expect(204);
    let new_receipt = update.headers()["x-ms-popreceipt"]
        .to_str()
        .unwrap()
        .to_owned();
    assert_ne!(new_receipt, receipt);
    assert_http_date(update.headers()["x-ms-time-next-visible"].to_str().unwrap());
    server
        .call(Method::DELETE, &target(&receipt, ""), &[], "")
        .expect_error(404, "MessageNotFound");
    server
        .call(
            Method::PUT,
            &target(&receipt, "&visibilitytimeout=0"),
            &[],
            "",
        )
        .expect_error(404, "MessageNotFound");

    let again = server.messages("messages", "?visibilitytimeout=60");
    assert_eq!(tag(&again, "MessageText"), "updated &amp; new");
    assert_eq!(tag(&again, "DequeueCount"), "2");
    let latest = tag(&again, "PopReceipt").to_owned();
    let keep_text = server.call(
        Method::PUT,
        &target(&latest, "&visibilitytimeout=0"),
        &[],
        "",
    );
    assert_eq!(
        keep_text.status(),
        204,
        "an empty update body keeps the text"
    );
    let peek = server.messages("messages", "?peekonly=true");
    assert_eq!(tag(&peek, "MessageText"), "updated &amp; new");
    let after_update = keep_text.headers()["x-ms-popreceipt"]
        .to_str()
        .unwrap()
        .to_owned();
    server
        .call(Method::DELETE, &target(&after_update, ""), &[], "")
        .expect(204);
    server
        .call(Method::DELETE, &target(&after_update, ""), &[], "")
        .expect_error(404, "MessageNotFound");
    server
        .call(
            Method::DELETE,
            &format!("/messages/messages/no-such-id?{}", encoded(&after_update)),
            &[],
            "",
        )
        .expect_error(404, "MessageNotFound");

    for n in 0..5 {
        server.put("messages", "", &format!("m{n}"));
    }
    let batch = server.messages("messages", "?numofmessages=3&visibilitytimeout=60");
    assert_eq!(batch.matches("<QueueMessage>").count(), 3);
    let texts: Vec<_> = batch
        .split("<MessageText>")
        .skip(1)
        .map(|s| s.split('<').next().unwrap())
        .collect();
    assert_eq!(texts, ["m0", "m1", "m2"], "insertion order");
    let peek_all = server.messages("messages", "?peekonly=true&numofmessages=32");
    assert_eq!(peek_all.matches("<QueueMessage>").count(), 2);
    let count = server.call(Method::HEAD, "/messages?comp=metadata", &[], "");
    assert_eq!(count.headers()["x-ms-approximate-messages-count"], "5");
    server
        .call(Method::DELETE, "/messages/messages", &[], "")
        .expect(204);
    assert!(
        !server
            .messages("messages", "?peekonly=true")
            .contains("<QueueMessage>")
    );
    let empty = server
        .call(Method::GET, "/messages/messages", &[], "")
        .expect(200);
    assert!(empty.text().unwrap().contains("<QueueMessagesList>"));

    server
        .call(Method::GET, "/messages/messages?numofmessages=33", &[], "")
        .expect_error(400, "OutOfRangeQueryParameterValue");
    server
        .call(
            Method::GET,
            "/messages/messages?visibilitytimeout=0",
            &[],
            "",
        )
        .expect_error(400, "OutOfRangeQueryParameterValue");
    server
        .call(
            Method::GET,
            "/messages/messages?visibilitytimeout=x",
            &[],
            "",
        )
        .expect_error(400, "InvalidQueryParameterValue");
    server
        .call(Method::GET, "/messages/messages?peekonly=false", &[], "")
        .expect_error(400, "InvalidQueryParameterValue");
    server
        .put("messages", "?messagettl=0", "x")
        .expect_error(400, "InvalidQueryParameterValue");
    server
        .put("messages", "?messagettl=10&visibilitytimeout=10", "x")
        .expect_error(400, "InvalidQueryParameterValue");
    server
        .put("messages", "?visibilitytimeout=604801", "x")
        .expect_error(400, "OutOfRangeQueryParameterValue");
    server
        .call(Method::POST, "/messages/messages", &[], "<not-a-message/>")
        .expect_error(400, "InvalidXmlDocument");
    server
        .call(
            Method::POST,
            "/messages/messages",
            &[],
            "<QueueMessage><MessageText>x</QueueMessage>",
        )
        .expect_error(400, "InvalidXmlDocument");
    server
        .call(Method::POST, "/messages/messages", &[], "<QueueMessage/>")
        .expect_error(400, "InvalidXmlDocument");
    server
        .put("nosuchq", "", "x")
        .expect_error(404, "QueueNotFound");
    server
        .call(Method::GET, "/nosuchq/messages", &[], "")
        .expect_error(404, "QueueNotFound");
}

#[test]
fn message_size_limit_and_special_text() {
    let server = Emulator::start(None, &[]);
    server.create_queue("sizes");
    let limit = "x".repeat(64 * 1024);
    server.put("sizes", "", &limit).expect(201);
    server
        .put("sizes", "", &format!("{limit}x"))
        .expect_error(413, "RequestBodyTooLarge");
    let multibyte = "é".repeat(32 * 1024 + 1);
    server
        .put("sizes", "", &multibyte)
        .expect_error(413, "RequestBodyTooLarge");
    let fifty_ampersands = "&".repeat(1000);
    server.put("sizes", "", &fifty_ampersands).expect(201);
    assert_eq!(
        server.put("sizes", "", "").status(),
        201,
        "empty text is a valid message"
    );
    let unicode = "日本語 \u{1F600} <b64>YQ==</b64>";
    server.put("sizes", "?messagettl=-1", unicode).expect(201);
    let batch = server.messages("sizes", "?numofmessages=32&visibilitytimeout=60");
    assert!(batch.contains(&format!("<MessageText>{limit}</MessageText>")));
    assert!(batch.contains("<MessageText></MessageText>"));
    assert!(batch.contains("日本語 \u{1F600} &lt;b64&gt;YQ==&lt;/b64&gt;"));
    assert!(batch.contains("<ExpirationTime>Fri, 31 Dec 9999 23:59:59 GMT</ExpirationTime>"));
    let still_visible = server
        .messages("sizes", "?peekonly=true")
        .contains("<QueueMessage>");
    assert!(!still_visible, "everything is invisible after the batch");
}

#[test]
fn visibility_timeout_and_ttl_elapse_in_real_time() {
    let server = Emulator::start(None, &[]);
    server.create_queue("timing");
    let delayed = server
        .put("timing", "?visibilitytimeout=1&messagettl=30", "delayed")
        .expect(201);
    let delayed = delayed.text().unwrap();
    assert!(
        !server
            .messages("timing", "?peekonly=true")
            .contains("<QueueMessage>"),
        "a delayed message is invisible"
    );
    thread::sleep(Duration::from_millis(1300));
    let visible = server.messages("timing", "?visibilitytimeout=1");
    assert_eq!(tag(&visible, "MessageId"), tag(&delayed, "MessageId"));
    assert_eq!(tag(&visible, "DequeueCount"), "1");
    let first_receipt = tag(&visible, "PopReceipt").to_owned();
    assert!(!server.messages("timing", "").contains("<QueueMessage>"));
    thread::sleep(Duration::from_millis(1300));
    let again = server.messages("timing", "?visibilitytimeout=30");
    assert_eq!(tag(&again, "DequeueCount"), "2");
    assert_ne!(tag(&again, "PopReceipt"), first_receipt);

    server.put("timing", "?messagettl=1", "short-lived");
    thread::sleep(Duration::from_millis(2100));
    let peek = server.messages("timing", "?peekonly=true&numofmessages=10");
    assert!(
        !peek.contains("short-lived"),
        "an expired message is gone: {peek}"
    );
    let count = server.call(Method::HEAD, "/timing?comp=metadata", &[], "");
    assert_eq!(count.headers()["x-ms-approximate-messages-count"], "1");
}

#[test]
fn queue_state_and_receipts_survive_restart_and_a_crash() {
    let dir = tempfile::tempdir().unwrap();
    let mut server = Emulator::start(Some(dir.path()), &[]);
    server.call(Method::PUT, "/durable", &[("x-ms-meta-keep", "yes")], "");
    server.put("durable", "?messagettl=-1", "first");
    server.put("durable", "", "second");
    let got = server.messages("durable", "?visibilitytimeout=600");
    let id = tag(&got, "MessageId").to_owned();
    let receipt = tag(&got, "PopReceipt").to_owned();
    let url_receipt = Url::parse_with_params("http://x/", [("popreceipt", &receipt)])
        .unwrap()
        .query()
        .unwrap()
        .to_owned();
    let second = Emulator::spawn_conflict(dir.path());
    assert!(
        second.is_some_and(|status| !status),
        "a second process is refused"
    );

    server.0.crash();
    server = Emulator::start(Some(dir.path()), &[]);
    let metadata = server.call(Method::GET, "/durable?comp=metadata", &[], "");
    assert_eq!(metadata.headers()["x-ms-meta-keep"], "yes");
    assert_eq!(metadata.headers()["x-ms-approximate-messages-count"], "2");
    let next = server.messages("durable", "?visibilitytimeout=600");
    assert_eq!(
        tag(&next, "MessageText"),
        "second",
        "the first message is still invisible"
    );
    assert!(!server.messages("durable", "").contains("<QueueMessage>"));

    let update = server.call(
        Method::PUT,
        &format!("/durable/messages/{id}?{url_receipt}&visibilitytimeout=0"),
        &[],
        "",
    );
    assert_eq!(
        update.status(),
        204,
        "the pre-restart pop receipt is still valid"
    );
    let new_receipt = update.headers()["x-ms-popreceipt"]
        .to_str()
        .unwrap()
        .to_owned();
    let server = server.restart(dir.path());
    let visible = server.messages("durable", "?visibilitytimeout=600");
    assert_eq!(tag(&visible, "MessageId"), id);
    assert_eq!(tag(&visible, "DequeueCount"), "2");
    assert_ne!(tag(&visible, "PopReceipt"), new_receipt);
    assert_eq!(
        tag(&visible, "ExpirationTime"),
        "Fri, 31 Dec 9999 23:59:59 GMT"
    );
}

#[test]
fn shared_key_lite_and_credential_failures() {
    let server = Emulator::start(None, &[]);
    server.create_queue("secured");

    let lite = server.send(
        Method::GET,
        "/secured?comp=metadata&timeout=20",
        &[],
        "",
        Scheme::SharedKeyLite(&KEY),
    );
    assert_eq!(lite.status(), 200, "{}", lite.text().unwrap());
    server
        .send(
            Method::POST,
            "/secured/messages",
            &[],
            &message_xml("via lite"),
            Scheme::SharedKeyLite(&KEY),
        )
        .expect(201);
    let wrong_lite = server.send(
        Method::GET,
        "/secured?comp=metadata",
        &[],
        "",
        Scheme::SharedKeyLite(&[1; 32]),
    );
    wrong_lite.expect_error(403, "AuthenticationFailed");

    server
        .send(
            Method::GET,
            "/secured?comp=metadata",
            &[],
            "",
            Scheme::SharedKey(&[7; 32]),
        )
        .expect_error(403, "AuthenticationFailed");
    let anonymous = server
        .client
        .get(server.url("/secured?comp=metadata"))
        .header("x-ms-version", VERSION)
        .send()
        .unwrap();
    anonymous.expect_error(403, "AuthenticationFailed");
    let stale = server
        .client
        .get(server.url("/secured?comp=metadata"))
        .header("x-ms-version", VERSION)
        .header("x-ms-date", "Fri, 26 Jun 2015 23:39:12 GMT")
        .header(
            "authorization",
            format!("SharedKey {ACCOUNT}:{}", STANDARD.encode([0u8; 32])),
        )
        .send()
        .unwrap();
    stale.expect_error(403, "AuthenticationFailed");
    let other_account = server
        .client
        .get(format!(
            "{}/otheraccount/secured?comp=metadata",
            server.queue_url()
        ))
        .header("x-ms-version", VERSION)
        .header("x-ms-date", httpdate::fmt_http_date(SystemTime::now()))
        .header(
            "authorization",
            format!("SharedKey otheraccount:{}", STANDARD.encode([0u8; 32])),
        )
        .send()
        .unwrap();
    other_account.expect_error(403, "AuthenticationFailed");
    let bearer = server
        .client
        .get(server.url("/secured?comp=metadata"))
        .header("x-ms-version", VERSION)
        .header("authorization", "Bearer abc")
        .send()
        .unwrap();
    bearer.expect_error(401, "InvalidAuthenticationInfo");
    let both = server
        .client
        .get(server.url("/secured?comp=metadata&sig=abc&se=2100-01-01"))
        .header("x-ms-version", VERSION)
        .header("authorization", "SharedKey x:y")
        .send()
        .unwrap();
    both.expect_error(400, "InvalidAuthenticationInfo");

    let no_version = server
        .client
        .get(server.url("/secured?comp=metadata"))
        .header("x-ms-date", httpdate::fmt_http_date(SystemTime::now()))
        .header("authorization", format!("SharedKey {ACCOUNT}:abc"))
        .send()
        .unwrap();
    no_version.expect_error(400, "MissingRequiredHeader");
    let client_id = server.call(
        Method::GET,
        "/secured?comp=metadata",
        &[("x-ms-client-request-id", "client-123")],
        "",
    );
    assert_eq!(client_id.headers()["x-ms-client-request-id"], "client-123");
}

#[test]
fn account_sas_enforces_service_resource_type_permission_and_window() {
    let server = Emulator::start(None, &[]);
    server.create_queue("accountsas");
    let token = |services: &str, types: &str, permissions: &str| {
        account_sas(services, types, permissions, None, FAR_FUTURE, "")
    };

    let list = token("q", "s", "l");
    server.sas(Method::GET, "?comp=list", &list, "").expect(200);
    server
        .sas(Method::GET, "?comp=list", &token("b", "s", "l"), "")
        .expect_error(403, "AuthorizationServiceMismatch");
    server
        .sas(Method::GET, "?comp=list", &token("q", "co", "l"), "")
        .expect_error(403, "AuthorizationResourceTypeMismatch");
    server
        .sas(Method::GET, "?comp=list", &token("q", "s", "r"), "")
        .expect_error(403, "AuthorizationPermissionMismatch");
    server
        .sas(
            Method::GET,
            "?restype=service&comp=properties",
            &token("q", "s", "r"),
            "",
        )
        .expect(200);

    let create = token("q", "c", "c");
    server
        .sas(Method::PUT, "/madebysas", &create, "")
        .expect(201);
    let write = token("q", "c", "w");
    server
        .sas(Method::PUT, "/madebysas?comp=metadata", &write, "")
        .expect(204);
    server
        .sas(Method::DELETE, "/madebysas", &create, "")
        .expect_error(403, "AuthorizationPermissionMismatch");
    server
        .sas(Method::DELETE, "/madebysas", &token("q", "c", "d"), "")
        .expect(204);

    let add = token("q", "o", "a");
    server
        .sas(
            Method::POST,
            "/accountsas/messages",
            &add,
            &message_xml("sas message"),
        )
        .expect(201);
    server
        .sas(Method::GET, "/accountsas/messages?peekonly=true", &add, "")
        .expect_error(403, "AuthorizationPermissionMismatch");
    let peek = server.sas(
        Method::GET,
        "/accountsas/messages?peekonly=true",
        &token("q", "o", "r"),
        "",
    );
    assert!(peek.text().unwrap().contains("sas message"));
    let got = server.sas(
        Method::GET,
        "/accountsas/messages?visibilitytimeout=30",
        &token("q", "o", "p"),
        "",
    );
    let body = got.text().unwrap();
    let encoded = Url::parse_with_params("http://x/", [("popreceipt", tag(&body, "PopReceipt"))])
        .unwrap()
        .query()
        .unwrap()
        .to_owned();
    let id = tag(&body, "MessageId");
    server
        .sas(
            Method::PUT,
            &format!("/accountsas/messages/{id}?{encoded}&visibilitytimeout=0"),
            &token("q", "o", "u"),
            "",
        )
        .expect(204);
    assert_eq!(
        server
            .sas(
                Method::DELETE,
                "/accountsas/messages",
                &token("q", "o", "p"),
                ""
            )
            .status(),
        403,
        "clear needs delete, not process"
    );
    server
        .sas(
            Method::DELETE,
            "/accountsas/messages",
            &token("q", "o", "d"),
            "",
        )
        .expect(204);

    let expired = account_sas("q", "sco", "rwdlacup", None, "2001-01-01T00:00:00Z", "");
    server
        .sas(Method::GET, "?comp=list", &expired, "")
        .expect_error(403, "AuthenticationFailed");
    let early = account_sas(
        "q",
        "sco",
        "rwdlacup",
        Some("2099-01-01T00:00:00Z"),
        FAR_FUTURE,
        "",
    );
    server
        .sas(Method::GET, "?comp=list", &early, "")
        .expect_error(403, "AuthenticationFailed");
    let https_only = account_sas("q", "sco", "rwdlacup", None, FAR_FUTURE, "https");
    server
        .sas(Method::GET, "?comp=list", &https_only, "")
        .expect_error(403, "AuthorizationProtocolMismatch");
    let either = account_sas("q", "sco", "rwdlacup", None, FAR_FUTURE, "https,http");
    server
        .sas(Method::GET, "?comp=list", &either, "")
        .expect(200);

    let mut tampered = list.clone();
    for (name, value) in &mut tampered {
        if name == "sp" {
            *value = "rwdlacup".into();
        }
    }
    server
        .sas(Method::GET, "?comp=list", &tampered, "")
        .expect_error(403, "AuthenticationFailed");
    let mut wrong_key = list;
    for (name, value) in &mut wrong_key {
        if name == "sig" {
            *value = hmac(&[3; 32], "anything");
        }
    }
    server
        .sas(Method::GET, "?comp=list", &wrong_key, "")
        .expect_error(403, "AuthenticationFailed");
}

#[test]
fn service_sas_uses_queue_resource_permissions_and_stored_policies() {
    let server = Emulator::start(None, &[]);
    server.create_queue("servicesas");
    server.create_queue("othersas");

    let token = |fields: &[(&str, &str)]| {
        sas::queue_sas(SharedKey(ACCOUNT, &KEY), VERSION, "servicesas", fields)
    };
    let all = token(&[("sp", "raup"), ("se", FAR_FUTURE)]);
    server
        .sas(
            Method::POST,
            "/servicesas/messages",
            &all,
            &message_xml("svc"),
        )
        .expect(201);
    let metadata = server
        .sas(Method::GET, "/servicesas?comp=metadata", &all, "")
        .expect(200);
    assert_eq!(metadata.headers()["x-ms-approximate-messages-count"], "1");
    server
        .sas(Method::POST, "/othersas/messages", &all, &message_xml("x"))
        .expect_error(403, "AuthenticationFailed");
    let read_only = token(&[("sp", "r"), ("se", FAR_FUTURE)]);
    server
        .sas(
            Method::GET,
            "/servicesas/messages?peekonly=true",
            &read_only,
            "",
        )
        .expect(200);
    server
        .sas(
            Method::POST,
            "/servicesas/messages",
            &read_only,
            &message_xml("x"),
        )
        .expect_error(403, "AuthorizationPermissionMismatch");
    server
        .sas(Method::GET, "/servicesas/messages", &read_only, "")
        .expect_error(403, "AuthorizationPermissionMismatch");
    for (method, target) in [
        (Method::DELETE, "/servicesas/messages"),
        (Method::PUT, "/servicesas?comp=metadata"),
        (Method::GET, "/servicesas?comp=acl"),
        (Method::DELETE, "/servicesas"),
        (Method::GET, "?comp=list"),
    ] {
        server
            .sas(method, target, &all, "")
            .expect_error(403, "AuthorizationPermissionMismatch");
    }
    let expired = token(&[("sp", "raup"), ("se", "2001-01-01T00:00:00Z")]);
    server
        .sas(Method::GET, "/servicesas?comp=metadata", &expired, "")
        .expect_error(403, "AuthenticationFailed");

    let policies = format!(
        "<SignedIdentifiers><SignedIdentifier><Id>reader</Id><AccessPolicy><Start>2020-01-01T00:00:00Z</Start><Expiry>{FAR_FUTURE}</Expiry><Permission>r</Permission></AccessPolicy></SignedIdentifier><SignedIdentifier><Id>old</Id><AccessPolicy><Expiry>2001-01-01T00:00:00Z</Expiry><Permission>raup</Permission></AccessPolicy></SignedIdentifier></SignedIdentifiers>"
    );
    server
        .call(Method::PUT, "/servicesas?comp=acl", &[], &policies)
        .expect(204);
    let stored = token(&[("si", "reader")]);
    let ok = server.sas(Method::GET, "/servicesas?comp=metadata", &stored, "");
    assert_eq!(
        ok.status(),
        200,
        "the policy supplies permissions and expiry"
    );
    server
        .sas(
            Method::POST,
            "/servicesas/messages",
            &stored,
            &message_xml("x"),
        )
        .expect_error(403, "AuthorizationPermissionMismatch");
    let old = token(&[("si", "old")]);
    server
        .sas(Method::GET, "/servicesas?comp=metadata", &old, "")
        .expect_error(403, "AuthenticationFailed");
    let unknown = token(&[("si", "revoked")]);
    server
        .sas(Method::GET, "/servicesas?comp=metadata", &unknown, "")
        .expect_error(403, "AuthenticationFailed");
    assert_eq!(
        server
            .call(Method::PUT, "/servicesas?comp=acl", &[], "")
            .status(),
        204,
        "clearing the ACL revokes tokens that rely on policies"
    );
    server
        .sas(Method::GET, "/servicesas?comp=metadata", &stored, "")
        .expect_error(403, "AuthenticationFailed");
}

#[test]
fn acl_round_trips_and_validates() {
    let server = Emulator::start(None, &[]);
    server.create_queue("aclq");
    let empty = server
        .call(Method::GET, "/aclq?comp=acl", &[], "")
        .expect(200);
    assert!(empty.text().unwrap().contains("<SignedIdentifiers>"));
    let body = "<SignedIdentifiers><SignedIdentifier><Id>one</Id><AccessPolicy><Start>2024-01-01T00:00:00Z</Start><Expiry>2030-06-01T12:30:00.1230000Z</Expiry><Permission>raup</Permission></AccessPolicy></SignedIdentifier><SignedIdentifier><Id>two</Id><AccessPolicy><Permission>r</Permission></AccessPolicy></SignedIdentifier></SignedIdentifiers>";
    server
        .call(Method::PUT, "/aclq?comp=acl", &[], body)
        .expect(204);
    let stored = server
        .call(Method::GET, "/aclq?comp=acl", &[], "")
        .text()
        .unwrap();
    assert!(stored.contains("<Id>one</Id>"));
    assert!(stored.contains("<Start>2024-01-01T00:00:00.0000000Z</Start>"));
    assert!(stored.contains("<Expiry>2030-06-01T12:30:00.1230000Z</Expiry>"));
    assert!(stored.contains("<Permission>raup</Permission>"));
    assert!(stored.contains("<Id>two</Id>"));
    let six = format!(
        "<SignedIdentifiers>{}</SignedIdentifiers>",
        (0..6)
            .map(|n| format!("<SignedIdentifier><Id>id{n}</Id></SignedIdentifier>"))
            .collect::<String>()
    );
    server
        .call(Method::PUT, "/aclq?comp=acl", &[], &six)
        .expect_error(400, "InvalidXmlDocument");
    let bad_permission = "<SignedIdentifiers><SignedIdentifier><Id>a</Id><AccessPolicy><Permission>xyz</Permission></AccessPolicy></SignedIdentifier></SignedIdentifiers>";
    server
        .call(Method::PUT, "/aclq?comp=acl", &[], bad_permission)
        .expect_error(400, "InvalidXmlDocument");
    assert_eq!(
        server
            .call(Method::GET, "/aclq?comp=acl", &[], "")
            .text()
            .unwrap(),
        stored,
        "a rejected update leaves the ACL unchanged"
    );
    server
        .call(Method::GET, "/missingq?comp=acl", &[], "")
        .expect_error(404, "QueueNotFound");
}

#[test]
fn service_properties_stats_and_cors() {
    let server = Emulator::start(None, &[]);
    let defaults = server
        .call(Method::GET, "?restype=service&comp=properties", &[], "")
        .text()
        .unwrap();
    assert!(defaults.contains("<Logging><Version>1.0</Version><Read>false</Read>"));
    assert!(defaults.contains(
        "<HourMetrics><Version>1.0</Version><Enabled>true</Enabled><IncludeAPIs>true</IncludeAPIs>"
    ));
    assert!(defaults.contains("<Cors></Cors>"));

    let body = "<StorageServiceProperties><Logging><Version>1.0</Version><Read>true</Read><Write>true</Write><Delete>false</Delete><RetentionPolicy><Enabled>true</Enabled><Days>3</Days></RetentionPolicy></Logging><MinuteMetrics><Version>1.0</Version><Enabled>true</Enabled><IncludeAPIs>false</IncludeAPIs><RetentionPolicy><Enabled>false</Enabled></RetentionPolicy></MinuteMetrics><Cors><CorsRule><AllowedOrigins>http://app.example</AllowedOrigins><AllowedMethods>GET,PUT,OPTIONS</AllowedMethods><MaxAgeInSeconds>120</MaxAgeInSeconds><ExposedHeaders>x-ms-meta-*</ExposedHeaders><AllowedHeaders>x-ms-meta-*,content-type</AllowedHeaders></CorsRule></Cors></StorageServiceProperties>";
    server
        .call(Method::PUT, "?restype=service&comp=properties", &[], body)
        .expect(202);
    let stored = server
        .call(Method::GET, "?restype=service&comp=properties", &[], "")
        .text()
        .unwrap();
    assert!(stored.contains("<Logging><Version>1.0</Version><Read>true</Read><Write>true</Write><Delete>false</Delete><RetentionPolicy><Enabled>true</Enabled><Days>3</Days></RetentionPolicy></Logging>"));
    assert!(stored.contains("<HourMetrics><Version>1.0</Version><Enabled>true</Enabled><IncludeAPIs>true</IncludeAPIs>"), "unsent sections are unchanged");
    assert!(stored.contains("<MinuteMetrics><Version>1.0</Version><Enabled>true</Enabled><IncludeAPIs>false</IncludeAPIs>"));
    assert!(stored.contains(
        "<AllowedMethods>GET,PUT,OPTIONS</AllowedMethods><MaxAgeInSeconds>120</MaxAgeInSeconds>"
    ));
    server.call(
            Method::PUT,
            "?restype=service&comp=properties",
            &[],
            "<StorageServiceProperties><Cors><CorsRule><AllowedOrigins>*</AllowedOrigins><AllowedMethods>FETCH</AllowedMethods><MaxAgeInSeconds>1</MaxAgeInSeconds><ExposedHeaders/><AllowedHeaders/></CorsRule></Cors></StorageServiceProperties>",
        ).expect_error(400, "InvalidXmlDocument");

    // Get Queue Service Stats is only available on the -secondary endpoint.
    server
        .call(Method::GET, "?restype=service&comp=stats", &[], "")
        .expect_error(400, "InvalidQueryParameterValue");
    let secondary_stats = server
        .send_at(
            Method::GET,
            (
                Url::parse(&format!(
                    "{}/{ACCOUNT}-secondary?restype=service&comp=stats",
                    server.queue_url()
                ))
                .unwrap(),
                false,
            ),
            &[],
            "",
            Scheme::SharedKey(&KEY),
            SystemTime::now(),
        )
        .text()
        .unwrap();
    assert_eq!(tag(&secondary_stats, "Status"), "live");
    assert_http_date(tag(&secondary_stats, "LastSyncTime"));

    server.create_queue("corsq");
    server
        .call(
            Method::PUT,
            "/corsq?comp=metadata",
            &[("x-ms-meta-owner", "ops")],
            "",
        )
        .expect(204);
    let preflight = |origin: &str, method: &str, headers: &str| {
        let mut request = server
            .client
            .request(Method::OPTIONS, server.url("/corsq/messages"))
            .header("origin", origin)
            .header("access-control-request-method", method);
        if !headers.is_empty() {
            request = request.header("access-control-request-headers", headers);
        }
        request.send().unwrap()
    };
    let ok = preflight("http://app.example", "PUT", "x-ms-meta-name,Content-Type").expect(200);
    assert_eq!(
        ok.headers()["access-control-allow-origin"],
        "http://app.example"
    );
    assert_eq!(ok.headers()["access-control-allow-methods"], "PUT");
    assert_eq!(ok.headers()["access-control-max-age"], "120");
    assert_eq!(ok.headers()["access-control-allow-credentials"], "true");
    assert_eq!(ok.headers()["x-ms-version"], VERSION);
    preflight("http://evil.example", "PUT", "").expect_error(403, "CorsPreflightFailure");
    preflight("http://app.example", "DELETE", "").expect_error(403, "CorsPreflightFailure");
    preflight("http://app.example", "GET", "authorization")
        .expect_error(403, "CorsPreflightFailure");
    server
        .client
        .request(Method::OPTIONS, server.url("/corsq/messages"))
        .send()
        .unwrap()
        .expect(400);

    let actual = server
        .call(
            Method::GET,
            "/corsq?comp=metadata",
            &[("origin", "http://app.example")],
            "",
        )
        .expect(200);
    assert_eq!(
        actual.headers()["access-control-allow-origin"],
        "http://app.example"
    );
    // The pattern is expanded to the response headers it matches.
    assert_eq!(
        actual.headers()["access-control-expose-headers"],
        "x-ms-meta-owner"
    );
    let other = server.call(
        Method::GET,
        "/corsq?comp=metadata",
        &[("origin", "http://evil.example")],
        "",
    );
    assert!(!other.headers().contains_key("access-control-allow-origin"));

    let clear = "<StorageServiceProperties><Cors /></StorageServiceProperties>";
    server
        .call(Method::PUT, "?restype=service&comp=properties", &[], clear)
        .expect(202);
    preflight("http://app.example", "PUT", "").expect_error(403, "CorsPreflightFailure");
}

#[test]
fn api_version_policy_matches_the_blob_service() {
    let strict = Emulator::start(None, &[]);
    strict.create_queue("versions");
    let newer = strict.call(
        Method::GET,
        "/versions?comp=metadata",
        &[("x-ms-version", "2099-01-01")],
        "",
    );
    let body = newer.expect_error(400, "InvalidHeaderValue");
    assert!(body.contains("<HeaderName>x-ms-version</HeaderName>"));
    assert!(body.contains("<HeaderValue>2099-01-01</HeaderValue>"));
    let older = strict.call(
        Method::GET,
        "/versions?comp=metadata",
        &[("x-ms-version", "2015-04-05")],
        "",
    );
    assert_eq!(older.status(), 200, "older versions get baseline behavior");
    strict
        .call(
            Method::GET,
            "/versions?comp=metadata",
            &[("x-ms-version", "2009-09-18")],
            "",
        )
        .expect_error(400, "InvalidHeaderValue");
    strict
        .call(
            Method::GET,
            "/versions?comp=metadata",
            &[("x-ms-version", "not-a-date")],
            "",
        )
        .expect_error(400, "InvalidHeaderValue");

    let lenient = Emulator::start(None, &["--skip-api-version-check"]);
    lenient.create_queue("versions");
    let newer = lenient
        .call(
            Method::GET,
            "/versions?comp=metadata",
            &[("x-ms-version", "2099-01-01")],
            "",
        )
        .expect(200);
    assert_eq!(
        newer.headers()["x-ms-version"],
        VERSION,
        "the effective version is reported"
    );
    lenient
        .call(
            Method::GET,
            "/versions?comp=metadata",
            &[("x-ms-version", "2015-04-05")],
            "",
        )
        .expect(200);
}

#[test]
fn sas_enforces_signed_ip_range_for_account_and_service_tokens() {
    let server = Emulator::start(None, &[]);
    server.create_queue("ipq");

    let acct_sip = |sip: &str| {
        sas::account_sas(
            ACCOUNT,
            &KEY,
            &[
                ("sv", VERSION),
                ("ss", "q"),
                ("srt", "s"),
                ("sp", "l"),
                ("se", FAR_FUTURE),
                ("sip", sip),
            ],
        )
    };
    let svc_sip = |sip: &str| {
        sas::queue_sas(
            SharedKey(ACCOUNT, &KEY),
            VERSION,
            "ipq",
            &[("sp", "r"), ("se", FAR_FUTURE), ("sip", sip)],
        )
    };

    for sip in ["127.0.0.1", "127.0.0.0-127.0.0.255"] {
        assert_eq!(
            server
                .sas(Method::GET, "?comp=list", &acct_sip(sip), "")
                .status(),
            200,
            "account SAS sip={sip}"
        );
        assert_eq!(
            server
                .sas(
                    Method::GET,
                    "/ipq/messages?peekonly=true",
                    &svc_sip(sip),
                    ""
                )
                .status(),
            200,
            "service SAS sip={sip}"
        );
    }
    for sip in ["203.0.113.10", "10.0.0.1-10.0.0.5"] {
        server
            .sas(Method::GET, "?comp=list", &acct_sip(sip), "")
            .expect_error(403, "AuthorizationSourceIPMismatch");
        server
            .sas(
                Method::GET,
                "/ipq/messages?peekonly=true",
                &svc_sip(sip),
                "",
            )
            .expect_error(403, "AuthorizationSourceIPMismatch");
    }
    for sip in ["not-an-ip", "127.0.0.10-127.0.0.1"] {
        server
            .sas(Method::GET, "?comp=list", &acct_sip(sip), "")
            .expect_error(403, "AuthenticationFailed");
        server
            .sas(
                Method::GET,
                "/ipq/messages?peekonly=true",
                &svc_sip(sip),
                "",
            )
            .expect_error(403, "AuthenticationFailed");
    }
}

#[test]
fn secondary_endpoint_is_read_only_for_host_and_path_style_and_stats_require_secondary() {
    let server = Emulator::start(None, &[]);
    server.create_queue("secq");
    let put = server.put("secq", "", "hello-secondary").text().unwrap();
    let msg_id = tag(&put, "MessageId").to_owned();
    let receipt = tag(&put, "PopReceipt").to_owned();
    let encoded_receipt =
        percent_encoding::utf8_percent_encode(&receipt, percent_encoding::NON_ALPHANUMERIC)
            .to_string();
    let port = server.queue_url().rsplit(':').next().unwrap().to_owned();
    let secondary_host = format!("{ACCOUNT}-secondary.queue.localhost:{port}");

    // Primary refuses Get Queue Service Stats.
    server
        .call(Method::GET, "?restype=service&comp=stats", &[], "")
        .expect_error(400, "InvalidQueryParameterValue");

    let host_call = |method: Method, path: &str, body: &str, scheme: Scheme| {
        let url = Url::parse(&format!("{}{path}", server.queue_url())).unwrap();
        server.send_at(
            method,
            (url, false),
            &[("host", secondary_host.as_str())],
            body,
            scheme,
            SystemTime::now(),
        )
    };
    let path_call = |method: Method, path: &str, body: &str, scheme: Scheme, sign_primary: bool| {
        let url = Url::parse(&format!("{}/{ACCOUNT}-secondary{path}", server.queue_url())).unwrap();
        server.send_at(
            method,
            (url, sign_primary),
            &[],
            body,
            scheme,
            SystemTime::now(),
        )
    };

    // Host-style and path-style (both raw-path and primary-path SharedKey + SharedKeyLite) reads succeed.
    for stats in [
        host_call(
            Method::GET,
            "/?restype=service&comp=stats",
            "",
            Scheme::SharedKey(&KEY),
        ),
        path_call(
            Method::GET,
            "/?restype=service&comp=stats",
            "",
            Scheme::SharedKey(&KEY),
            false,
        ),
        path_call(
            Method::GET,
            "/?restype=service&comp=stats",
            "",
            Scheme::SharedKey(&KEY),
            true,
        ),
        path_call(
            Method::GET,
            "/?restype=service&comp=stats",
            "",
            Scheme::SharedKeyLite(&KEY),
            true,
        ),
    ] {
        assert_eq!(stats.status(), 200);
        let body = stats.text().unwrap();
        assert_eq!(tag(&body, "Status"), "live");
        assert_http_date(tag(&body, "LastSyncTime"));
    }

    // All read-only Queue operations succeed on host-style and path-style -secondary.
    for (method, path) in [
        (Method::GET, "/?restype=service&comp=properties"),
        (Method::GET, "/?comp=list"),
        (Method::GET, "/secq?comp=metadata"),
        (Method::HEAD, "/secq?comp=metadata"),
        (Method::GET, "/secq?comp=acl"),
        (Method::GET, "/secq/messages?peekonly=true"),
    ] {
        assert_eq!(
            host_call(method.clone(), path, "", Scheme::SharedKey(&KEY)).status(),
            200,
            "host secondary {method} {path}"
        );
        assert_eq!(
            path_call(method.clone(), path, "", Scheme::SharedKey(&KEY), false).status(),
            200,
            "path secondary {method} {path}"
        );
    }

    // Account SAS works on -secondary for stats and peek, and refuses writes.
    let mut sas_url = Url::parse(&format!(
        "{}/{ACCOUNT}-secondary?restype=service&comp=stats",
        server.queue_url()
    ))
    .unwrap();
    sas_url
        .query_pairs_mut()
        .extend_pairs(account_sas("q", "sco", "rlwpau", None, FAR_FUTURE, ""));
    server.client.get(sas_url).send().unwrap().expect(200);

    // Every mutating operation — including Get Messages (which mutates dequeue count and visibility) — is refused.
    let update_path =
        format!("/secq/messages/{msg_id}?popreceipt={encoded_receipt}&visibilitytimeout=5");
    let delete_path = format!("/secq/messages/{msg_id}?popreceipt={encoded_receipt}");
    let mutations = [
        (Method::GET, "/secq/messages".to_owned(), ""),
        (Method::PUT, "/otherq".to_owned(), ""),
        (Method::DELETE, "/secq".to_owned(), ""),
        (Method::PUT, "/secq?comp=metadata".to_owned(), ""),
        (
            Method::PUT,
            "/secq?comp=acl".to_owned(),
            "<SignedIdentifiers/>",
        ),
        (
            Method::POST,
            "/secq/messages".to_owned(),
            "<QueueMessage><MessageText>no</MessageText></QueueMessage>",
        ),
        (Method::PUT, update_path, ""),
        (Method::DELETE, delete_path, ""),
        (Method::DELETE, "/secq/messages".to_owned(), ""),
        (
            Method::PUT,
            "/?restype=service&comp=properties".to_owned(),
            "<StorageServiceProperties/>",
        ),
    ];
    for (method, path, body) in &mutations {
        host_call(method.clone(), path, body, Scheme::SharedKey(&KEY))
            .expect_error(403, "InsufficientAccountPermissions");
        path_call(method.clone(), path, body, Scheme::SharedKey(&KEY), false)
            .expect_error(403, "InsufficientAccountPermissions");
    }

    // Confirm the refused Get Messages did NOT hide or mutate the seeded message.
    let peek = server.messages("secq", "?peekonly=true");
    assert_eq!(tag(&peek, "MessageText"), "hello-secondary");
    assert_eq!(tag(&peek, "DequeueCount"), "0");
}

#[test]
fn update_message_caps_visibility_timeout_at_finite_expiry() {
    let server = Emulator::start(None, &["--test-clock"]);
    server.create_queue("expq");

    // 1. Finite-TTL message (30s): updating with visibilitytimeout=120 caps TimeNextVisible at ExpirationTime.
    let put = server
        .put("expq", "?messagettl=30", "finite")
        .text()
        .unwrap();
    let id = tag(&put, "MessageId").to_owned();
    let expires = httpdate::parse_http_date(tag(&put, "ExpirationTime")).unwrap();
    let got = server.messages("expq", "?visibilitytimeout=10");
    let receipt = tag(&got, "PopReceipt").to_owned();
    let enc = |value: &str| {
        percent_encoding::utf8_percent_encode(value, percent_encoding::NON_ALPHANUMERIC).to_string()
    };

    let updated = server
        .call(
            Method::PUT,
            &format!(
                "/expq/messages/{id}?popreceipt={}&visibilitytimeout=120",
                enc(&receipt)
            ),
            &[],
            &message_xml("finite-updated"),
        )
        .expect(204);
    let next_visible = httpdate::parse_http_date(
        updated.headers()["x-ms-time-next-visible"]
            .to_str()
            .unwrap(),
    )
    .unwrap();
    assert!(
        next_visible > expires,
        "Update Message sets x-ms-time-next-visible = now + visibilitytimeout without capping at ExpirationTime (live Azure Q-11)"
    );
    let rotated = updated.headers()["x-ms-popreceipt"]
        .to_str()
        .unwrap()
        .to_owned();

    // Still invisible and updatable with the rotated receipt before expiry.
    server.advance(15);
    let now = server.clock_now();
    let peek_mid = server.send_at(
        Method::GET,
        (server.url("/expq/messages?peekonly=true"), false),
        &[],
        "",
        Scheme::SharedKey(&KEY),
        now,
    );
    assert!(!peek_mid.text().unwrap().contains("<QueueMessage>"));

    let updated_again = server
        .send_at(
            Method::PUT,
            (
                server.url(&format!(
                    "/expq/messages/{id}?popreceipt={}&visibilitytimeout=120",
                    enc(&rotated)
                )),
                false,
            ),
            &[],
            "",
            Scheme::SharedKey(&KEY),
            now,
        )
        .expect(204);
    assert!(
        httpdate::parse_http_date(
            updated_again.headers()["x-ms-time-next-visible"]
                .to_str()
                .unwrap()
        )
        .unwrap()
            > expires
    );
    let rotated2 = updated_again.headers()["x-ms-popreceipt"]
        .to_str()
        .unwrap()
        .to_owned();

    // Past expiry the message disappears and can no longer be deleted.
    server.advance(20);
    let now = server.clock_now();
    let deleted_late = server.send_at(
        Method::DELETE,
        (
            server.url(&format!(
                "/expq/messages/{id}?popreceipt={}",
                enc(&rotated2)
            )),
            false,
        ),
        &[],
        "",
        Scheme::SharedKey(&KEY),
        now,
    );
    deleted_late.expect_error(404, "MessageNotFound");

    // 2. Infinite-TTL message (messagettl=-1): visibilitytimeout=300 is NOT capped.
    let put_inf = server
        .send_at(
            Method::POST,
            (server.url("/expq/messages?messagettl=-1"), false),
            &[],
            &message_xml("forever"),
            Scheme::SharedKey(&KEY),
            now,
        )
        .text()
        .unwrap();
    let inf_id = tag(&put_inf, "MessageId").to_owned();
    let inf_receipt = tag(&put_inf, "PopReceipt").to_owned();
    let upd_inf = server
        .send_at(
            Method::PUT,
            (
                server.url(&format!(
                    "/expq/messages/{inf_id}?popreceipt={}&visibilitytimeout=300",
                    enc(&inf_receipt)
                )),
                false,
            ),
            &[],
            "",
            Scheme::SharedKey(&KEY),
            now,
        )
        .expect(204);
    let inf_visible = httpdate::parse_http_date(
        upd_inf.headers()["x-ms-time-next-visible"]
            .to_str()
            .unwrap(),
    )
    .unwrap();
    let delta = inf_visible.duration_since(now).unwrap_or_default();
    assert!(
        (298..=302).contains(&delta.as_secs()),
        "infinite-TTL update should stay uncapped (~300s), got {delta:?}"
    );
}

impl Emulator {
    /// Starts a second process on a directory that is already in use and reports
    /// whether it started successfully (`Some(false)` means it was refused).
    fn spawn_conflict(location: &Path) -> Option<bool> {
        let mut command = emulator_command();
        command
            .args([
                "serve",
                "--port",
                "0",
                "--admin-port",
                "0",
                "--services",
                "queue",
            ])
            .arg("--location")
            .arg(location)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut child = command.spawn().ok()?;
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(status) = child.try_wait().ok()? {
                return Some(status.success());
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Some(true);
            }
            thread::sleep(Duration::from_millis(20));
        }
    }
}
