//! `azuifer::TestServer` (ADR-0077): the real services in the test process, over real HTTP.

use crate::common::clients::{ACCOUNT, Expect as _, KEY, Node};
use azuifer::TestServer;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use reqwest::Method;

#[test]
fn in_memory_nodes_run_in_the_test_process_and_stop_cleanly() {
    let mut node = Node::start("blob,queue", None, &[], 10);
    assert!(matches!(
        node.process,
        crate::common::clients::Host::InProcess(_)
    ));
    node.blob_client()
        .request(Method::PUT, "/testaccount/box?restype=container", &[], b"")
        .expect(201);
    node.queue_client().create_queue("jobs");
    assert!(node.process.shutdown(), "graceful stop reports success");
    assert!(node.client.get(&node.admin).send().is_err());
}

#[test]
fn servers_started_side_by_side_get_their_own_ports_and_stop_independently() {
    let (first_key, second_key) = (STANDARD.encode(KEY), STANDARD.encode([7; 32]));
    let start = |account: &str, key: &str| {
        TestServer::start(
            &["--services", "queue", "--in-memory"],
            &[
                ("AZUIFER_ACCOUNT_NAME", account),
                ("AZUIFER_ACCOUNT_KEY", key),
            ],
        )
        .unwrap()
    };
    let first = start(ACCOUNT, &first_key);
    let second = start("otheraccount", &second_key);
    let client = reqwest::blocking::Client::new();
    for server in [&first, &second] {
        let admin = server.url("admin").unwrap();
        let status = client.get(format!("{admin}/status")).send().unwrap();
        assert_eq!(status.status(), 200);
    }
    assert_ne!(first.url("queue"), second.url("queue"));
    first.stop().unwrap();
    second.stop().unwrap();
}

#[test]
fn a_server_that_cannot_start_reports_why() {
    let refused = TestServer::start(&["--services", "nonsense"], &[]).err();
    assert!(refused.is_some_and(|error| error.to_string().contains("nonsense")));
    let half = TestServer::start(&[], &[("AZUIFER_ACCOUNT_NAME", "solo")]).err();
    assert!(half.is_some_and(|error| error.to_string().contains("AZUIFER_ACCOUNT_KEY")));
}
