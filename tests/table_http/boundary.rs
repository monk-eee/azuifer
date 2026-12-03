//! Table request-boundary rejections that need a signed request to reach.

use super::{ACCOUNT, Call, JSON, KEY, Server, sign};
use std::{io::Write as _, net::TcpStream, time::Duration};

/// Sends only the headers of a signed `POST /Tables` that declares `length` body bytes and
/// reads the answer. The server refuses an oversized body before it reads the body, so a
/// real 5 MiB write races the closing socket: some platforms reset the connection under
/// the writer (`BrokenPipe` on Linux, `ConnectionAborted` on Windows).
fn oversize_create_table(server: &Server, length: usize) -> String {
    let authority = server.url().trim_start_matches("http://");
    let date = httpdate::fmt_http_date(std::time::SystemTime::now());
    let resource = format!("/{ACCOUNT}/{ACCOUNT}/Tables");
    let sts = format!("POST\n\n{JSON}\n{date}\n{resource}");
    let head = format!(
        "POST /{ACCOUNT}/Tables HTTP/1.1\r\nhost: {authority}\r\nx-ms-date: {date}\r\n\
         x-ms-version: 2023-11-03\r\nauthorization: SharedKey {ACCOUNT}:{}\r\n\
         content-type: {JSON}\r\ncontent-length: {length}\r\nconnection: close\r\n\r\n",
        sign(&KEY, &sts)
    );
    let mut stream = TcpStream::connect(authority).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream.write_all(head.as_bytes()).unwrap();
    let mut answer = String::new();
    let _ = std::io::Read::read_to_string(&mut stream, &mut answer);
    answer
}

#[test]
fn a_body_declared_over_the_5_mib_limit_is_refused_as_413() {
    let server = Server::start(None);
    let refusal = oversize_create_table(&server, 5 * 1024 * 1024 + 1);
    assert!(refusal.starts_with("HTTP/1.1 413"), "{refusal}");
    assert!(refusal.contains("RequestBodyTooLarge"), "{refusal}");
    // The refusal is per request: the server still answers normally afterwards.
    assert_eq!(server.get("/Tables").status, 200);
}

#[test]
fn a_batch_is_only_a_post() {
    let server = Server::start(None);
    for method in ["GET", "PUT", "DELETE"] {
        let reply = server.send(Call::new(method, "/$batch"));
        assert_eq!(
            (reply.status, reply.error_code().as_str()),
            (405, "MethodNotAllowed"),
            "{method}: {}",
            reply.text
        );
    }
}
