//! HTTP-level error paths of `$batch` and Query Blob Contents that the happy-path suites do
//! not reach: a sub-request addressed to another account, an unparsable sub-request target,
//! a non-delete item, and query bodies with no expression or broken XML.

mod common;

use crate::common::{server, signing::SharedKey};
use reqwest::{
    Method, Url,
    blocking::{Client, Response},
};
use std::time::SystemTime;

const ACCOUNT: &str = "testaccount";
const OTHER: &str = "otheraccount";
const VERSION: &str = "2023-11-03";
const KEY: [u8; 32] = [41; 32];
const OTHER_KEY: [u8; 32] = [42; 32];

struct Emulator {
    _process: server::Process,
    blob: String,
    client: Client,
}

impl Emulator {
    fn start() -> Self {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        let mut command = server::account(ACCOUNT, &KEY);
        command.env(
            "AZURITE_ACCOUNTS",
            format!(
                "{ACCOUNT}:{};{OTHER}:{}",
                STANDARD.encode(KEY),
                STANDARD.encode(OTHER_KEY)
            ),
        );
        let (process, listeners) = server::spawn(&mut server::serve(command, Some("blob"), None));
        let blob = listeners.url("blob").to_owned();
        Self {
            _process: process,
            blob,
            client: server::client(10),
        }
    }

    fn send(&self, method: Method, path: &str, extra: &[(&str, &str)], body: &[u8]) -> Response {
        let url = Url::parse(&format!("{}{path}", self.blob)).unwrap();
        let length = (method == Method::PUT || method == Method::POST).then_some(body.len());
        let headers = SharedKey(ACCOUNT, &KEY).headers(
            method.as_str(),
            &url,
            extra,
            length,
            Some(VERSION),
            SystemTime::now(),
        );
        let mut request = self.client.request(method.clone(), url);
        for (name, value) in headers {
            request = request.header(name, value);
        }
        if length.is_some() {
            request = request.body(body.to_vec());
        }
        request.send().unwrap()
    }

    fn create_container(&self) {
        let created = self.send(
            Method::PUT,
            &format!("/{ACCOUNT}/box?restype=container"),
            &[],
            b"",
        );
        assert_eq!(created.status(), 201);
    }

    fn put(&self, name: &str, bytes: &[u8]) {
        let put = self.send(
            Method::PUT,
            &format!("/{ACCOUNT}/box/{name}"),
            &[("x-ms-blob-type", "BlockBlob")],
            bytes,
        );
        assert_eq!(put.status(), 201);
    }

    fn query(&self, body: &str) -> Response {
        self.send(
            Method::POST,
            &format!("/{ACCOUNT}/box/data.csv?comp=query"),
            &[],
            body.as_bytes(),
        )
    }
}

fn error_code(response: &Response) -> String {
    response
        .headers()
        .get("x-ms-error-code")
        .map(|value| value.to_str().unwrap().to_owned())
        .unwrap_or_default()
}

/// One item of a batch, signed for `account` with `key` unless `sign` is false.
fn item(
    index: usize,
    method: Method,
    account: &str,
    key: &[u8],
    target: &str,
    sign: bool,
) -> String {
    let mut text = format!(
        "--batch_cov\r\nContent-Type: application/http\r\nContent-Transfer-Encoding: binary\r\nContent-ID: {index}\r\n\r\n{method} {target} HTTP/1.1\r\n"
    );
    if sign {
        let url = Url::parse(&format!("http://127.0.0.1{target}")).unwrap();
        for (name, value) in SharedKey(account, key).headers(
            method.as_str(),
            &url,
            &[],
            Some(0),
            Some(VERSION),
            SystemTime::now(),
        ) {
            text.push_str(&format!("{name}: {value}\r\n"));
        }
    } else {
        text.push_str("content-length: 0\r\n");
    }
    text.push_str("\r\n\r\n");
    text
}

fn submit(server: &Emulator, items: &[String]) -> Response {
    let mut body = items.concat();
    body.push_str("--batch_cov--\r\n");
    server.send(
        Method::POST,
        &format!("/{ACCOUNT}?comp=batch"),
        &[("content-type", "multipart/mixed; boundary=batch_cov")],
        body.as_bytes(),
    )
}

/// `(Content-ID, status, error code)` per part of a batch response.
fn results(text: &str) -> Vec<(String, u16, String)> {
    text.split("--batchresponse_")
        .skip(1)
        .filter(|part| part.contains("Content-ID: "))
        .map(|part| {
            let after = |marker: &str| {
                part.split_once(marker)
                    .map(|(_, rest)| rest.split("\r\n").next().unwrap().to_owned())
            };
            let id = after("Content-ID: ").unwrap();
            let status = after("HTTP/1.1 ")
                .unwrap()
                .split(' ')
                .next()
                .unwrap()
                .parse()
                .unwrap();
            (id, status, after("x-ms-error-code: ").unwrap_or_default())
        })
        .collect()
}

#[test]
fn a_batch_item_for_another_account_or_with_an_unparsable_target_fails_alone() {
    let server = Emulator::start();
    server.create_container();
    server.put("keep.txt", b"x");
    server.put("gone.txt", b"x");
    let response = submit(
        &server,
        &[
            item(
                0,
                Method::DELETE,
                ACCOUNT,
                &KEY,
                &format!("/{ACCOUNT}/box/gone.txt"),
                true,
            ),
            item(
                1,
                Method::DELETE,
                OTHER,
                &OTHER_KEY,
                &format!("/{OTHER}/box/keep.txt"),
                true,
            ),
            item(
                2,
                Method::DELETE,
                ACCOUNT,
                &KEY,
                &format!("/{ACCOUNT}/box/a<b"),
                true,
            ),
        ],
    );
    assert_eq!(response.status(), 202);
    let text = response.text().unwrap();
    let parts = results(&text);
    assert_eq!(parts[0], ("0".into(), 202, String::new()), "{text}");
    assert_eq!(parts[1].0, "1");
    assert_eq!(parts[1].1, 403, "{text}");
    assert_eq!(parts[1].2, "AuthenticationFailed");
    assert_eq!(parts[2].0, "2");
    assert!(parts[2].1 == 400 || parts[2].1 == 403, "{text}");
    let kept = server.send(Method::GET, &format!("/{ACCOUNT}/box/keep.txt"), &[], b"");
    assert_eq!(
        kept.status(),
        200,
        "the other account's item deleted nothing"
    );
}

#[test]
fn a_batch_with_a_get_item_is_refused_whole_and_deletes_nothing() {
    let server = Emulator::start();
    server.create_container();
    server.put("keep.txt", b"x");
    let response = submit(
        &server,
        &[
            item(
                0,
                Method::DELETE,
                ACCOUNT,
                &KEY,
                &format!("/{ACCOUNT}/box/keep.txt"),
                true,
            ),
            item(
                1,
                Method::GET,
                ACCOUNT,
                &KEY,
                &format!("/{ACCOUNT}/box/keep.txt"),
                true,
            ),
        ],
    );
    assert_eq!(response.status(), 400);
    assert_eq!(error_code(&response), "InvalidInput");
    let kept = server.send(Method::GET, &format!("/{ACCOUNT}/box/keep.txt"), &[], b"");
    assert_eq!(kept.status(), 200);
}

#[test]
fn query_bodies_with_broken_xml_or_no_expression_are_bad_requests() {
    let server = Emulator::start();
    server.create_container();
    server.put("data.csv", b"1,a\n2,b\n");
    let ok = server.query(
        "<QueryRequest><QueryType>SQL</QueryType><Expression>SELECT * FROM BlobStorage</Expression></QueryRequest>",
    );
    assert_eq!(ok.status(), 200);
    let broken = server.query("<QueryRequest><Expression>SELECT");
    assert_eq!(broken.status(), 400);
    assert_eq!(error_code(&broken), "InvalidXmlDocument");
    let missing = server.query("<QueryRequest><QueryType>SQL</QueryType></QueryRequest>");
    assert_eq!(missing.status(), 400);
    assert!(!error_code(&missing).is_empty());
    let syntax = server.query(
        "<QueryRequest><QueryType>SQL</QueryType><Expression>SELECT FROM</Expression></QueryRequest>",
    );
    assert_eq!(syntax.status(), 400);
    assert_eq!(error_code(&syntax), "ErrorProcessingQueryExpression");
}

#[test]
fn a_query_of_a_missing_blob_or_with_columnar_serialization_is_refused() {
    let server = Emulator::start();
    server.create_container();
    let missing = server.query(
        "<QueryRequest><QueryType>SQL</QueryType><Expression>SELECT * FROM BlobStorage</Expression></QueryRequest>",
    );
    assert_eq!(missing.status(), 404);
    assert_eq!(error_code(&missing), "BlobNotFound");
    server.put("data.csv", b"1\n");
    let parquet = server.query(
        "<QueryRequest><QueryType>SQL</QueryType><Expression>SELECT * FROM BlobStorage</Expression><InputSerialization><Format><Type>parquet</Type></Format></InputSerialization></QueryRequest>",
    );
    assert_eq!(parquet.status(), 501);
    assert_eq!(error_code(&parquet), "NotImplemented");
}
