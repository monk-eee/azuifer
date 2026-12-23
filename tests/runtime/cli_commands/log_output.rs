//! A script that starts Azuifer and never reads its log must not freeze it.

use super::{azuifer, server};
use std::{
    io::{Read as _, Write as _},
    net::TcpListener,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

#[test]
fn a_log_that_nobody_reads_does_not_hold_up_requests_or_the_shutdown() {
    for format in ["json", "text"] {
        let (mut log, output) = std::io::pipe().unwrap();
        let (mut process, listeners) = server::spawn(
            azuifer()
                .args(["serve", "--in-memory", "--services", "blob"])
                .args(["--port", "0", "--admin-port", "0", "--log-format", format])
                .stderr(output),
        );
        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let url = format!("{}/devstoreaccount1/missing", listeners.url("blob"));
        // Each request logs several hundred bytes, so this is more than the pipe and the queue hold.
        for request in 0..2000 {
            let answer = client.get(&url).send();
            assert!(answer.is_ok(), "{format}, request {request}: {answer:?}");
        }
        let status = process.shutdown().unwrap().expect("stops in time");
        assert!(status.success(), "{format}: {status}");

        let mut text = String::new();
        log.read_to_string(&mut text).unwrap();
        // How many lines a pipe holds depends on the system: 4 KiB on Windows, 64 KiB on Linux.
        assert!(text.contains("listening"), "{format}: {text}");
    }
}

/// Blob starts and logs that it listens, then the queue port turns out to be taken.
fn failing_start(taken: &TcpListener) -> Command {
    let port = taken.local_addr().unwrap().port().to_string();
    let mut command = azuifer();
    command
        .args(["serve", "--in-memory", "--services", "blob,queue"])
        .args(["--port", "0", "--admin-port", "0", "--queue-port", &port])
        .stdout(Stdio::null());
    command
}

#[test]
fn a_failed_start_writes_its_log_and_its_error() {
    let taken = TcpListener::bind("127.0.0.1:0").unwrap();
    let output = failing_start(&taken).output().unwrap();
    assert!(!output.status.success());
    let text = String::from_utf8(output.stderr).unwrap();
    let logged = text.find("listening").expect("the log");
    let error = text.find("Error: ").expect("the error");
    assert!(logged < error, "{text}");
    assert!(text.contains("could not bind the queue listener"), "{text}");
}

#[test]
fn a_failed_start_does_not_wait_for_a_reader() {
    let (_unread, output) = std::io::pipe().unwrap();
    let mut filler = output.try_clone().unwrap();
    std::thread::spawn(move || while filler.write_all(&[b'x'; 512]).is_ok() {});
    // Until the pipe is full; there is nothing that would tell.
    std::thread::sleep(Duration::from_millis(500));
    let taken = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut process = failing_start(&taken).stderr(output).spawn().unwrap();
    let started = Instant::now();
    let status = loop {
        if let Some(status) = process.try_wait().unwrap() {
            break status;
        }
        if started.elapsed() > Duration::from_secs(20) {
            process.kill().unwrap();
            panic!("still waiting for somebody to read the log");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(status.code(), Some(1));
}
