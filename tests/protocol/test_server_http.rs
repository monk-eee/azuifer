//! `azuifer::TestServer` (ADR-0077): the real services in the test process, over real HTTP.

use crate::common::clients::{ACCOUNT, Expect as _, KEY, Node};
use azuifer::TestServer;
use azuniverse_runtime::AdminToken;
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
    let start = |account: &str, key: &str, token: &AdminToken| {
        TestServer::start(
            &["--services", "queue", "--in-memory"],
            &[
                ("AZUIFER_ACCOUNT_NAME", account),
                ("AZUIFER_ACCOUNT_KEY", key),
                ("AZUIFER_ADMIN_TOKEN", token.expose()),
            ],
        )
        .unwrap()
    };
    let first_token = AdminToken::generate().unwrap();
    let second_token = AdminToken::generate().unwrap();
    let first = start(ACCOUNT, &first_key, &first_token);
    let second = start("otheraccount", &second_key, &second_token);
    let client = reqwest::blocking::Client::new();
    for (server, token) in [(&first, &first_token), (&second, &second_token)] {
        let admin = server.url("admin").unwrap();
        let status = client
            .get(format!("{admin}/status"))
            .bearer_auth(token.expose())
            .send()
            .unwrap();
        assert_eq!(status.status(), 200);
    }
    assert_ne!(first.url("queue"), second.url("queue"));
    first.stop().unwrap();
    second.stop().unwrap();
}

#[test]
fn protected_admin_calls_need_the_token_but_probes_and_storage_do_not() {
    let node = Node::start("blob", None, &["--test-clock"], 10);
    for path in ["/healthz", "/readyz"] {
        assert_eq!(
            node.client
                .get(format!("{}{path}", node.admin))
                .send()
                .unwrap()
                .status(),
            200
        );
    }

    let wrong = AdminToken::generate().unwrap();
    for (base, path) in [
        (&node.admin, "/status"),
        (node.blob.as_ref().unwrap(), "/_azuifer/clock"),
    ] {
        let url = format!("{base}{path}");
        let absent = node.client.get(&url).send().unwrap();
        assert_eq!(absent.status(), 401);
        assert!(
            absent.headers()["www-authenticate"]
                .to_str()
                .unwrap()
                .starts_with("Bearer ")
        );
        let refused = node
            .client
            .get(&url)
            .bearer_auth(wrong.expose())
            .send()
            .unwrap();
        assert_eq!(refused.status(), 401);
        assert!(
            refused.headers()["www-authenticate"]
                .to_str()
                .unwrap()
                .contains("invalid_token")
        );
        let allowed = crate::common::server::admin(node.client.get(&url))
            .send()
            .unwrap();
        assert_eq!(allowed.status(), 200);
    }
    node.blob_client()
        .request(Method::PUT, "/testaccount/box?restype=container", &[], b"")
        .expect(201);
}

#[test]
fn a_server_that_cannot_start_reports_why() {
    let refused = TestServer::start(&["--services", "nonsense"], &[]).err();
    assert!(refused.is_some_and(|error| error.to_string().contains("nonsense")));
    let half = TestServer::start(&[], &[("AZUIFER_ACCOUNT_NAME", "solo")]).err();
    assert!(half.is_some_and(|error| error.to_string().contains("AZUIFER_ACCOUNT_KEY")));
}
