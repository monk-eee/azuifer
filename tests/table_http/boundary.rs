//! Table request-boundary rejections that need a signed request to reach.

use super::{Call, Server};

#[test]
fn a_body_declared_over_the_5_mib_limit_is_refused_as_413() {
    let server = Server::start(None);
    let mut call = Call::new("POST", "/Tables").header("content-type", "application/json");
    call.body = vec![b' '; 5 * 1024 * 1024 + 1];
    let reply = server.send(call);
    assert_eq!(
        (reply.status, reply.error_code().as_str()),
        (413, "RequestBodyTooLarge"),
        "{}",
        reply.text
    );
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
