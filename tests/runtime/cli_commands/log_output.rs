//! A script that starts Azuifer and never reads its log must not freeze it.

use super::{azuifer, server};
use std::{io::Read as _, time::Duration};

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
