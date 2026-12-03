use super::*;
use axum::http::Request as HttpRequest;

fn parse_request(method: &str, uri: &str, headers: &[(&str, &str)]) -> Result<Request> {
    let mut builder = HttpRequest::builder().method(method).uri(uri);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    parse(&builder.body(()).unwrap().into_parts().0, true)
}

fn operation(method: &str, uri: &str) -> Result<Operation> {
    parse_request(method, uri, &[]).map(|request| request.operation)
}

#[test]
fn routes_every_queue_operation() {
    let base = "/devstoreaccount1";
    let cases = [
        (
            "GET",
            "/?restype=service&comp=properties",
            "GetServiceProperties",
        ),
        (
            "PUT",
            "/?restype=service&comp=properties",
            "SetServiceProperties",
        ),
        ("GET", "?restype=service&comp=stats", "GetServiceStats"),
        ("GET", "/?comp=list&maxresults=3", "ListQueues"),
        ("PUT", "/myq", "CreateQueue"),
        ("DELETE", "/myq", "DeleteQueue"),
        ("HEAD", "/myq?comp=metadata", "GetQueueMetadata"),
        ("PUT", "/myq?comp=metadata", "SetQueueMetadata"),
        ("GET", "/myq?comp=acl", "GetQueueAcl"),
        ("PUT", "/myq?comp=acl", "SetQueueAcl"),
        ("POST", "/myq/messages", "PutMessage"),
        ("GET", "/myq/messages?numofmessages=2", "GetMessages"),
        ("GET", "/myq/messages?peekonly=true", "PeekMessages"),
        ("DELETE", "/myq/messages", "ClearMessages"),
        (
            "PUT",
            "/myq/messages/id1?popreceipt=AAAA&visibilitytimeout=5",
            "UpdateMessage",
        ),
        (
            "DELETE",
            "/myq/messages/id1?popreceipt=AAAA",
            "DeleteMessage",
        ),
    ];
    for (method, rest, expected) in cases {
        let uri = format!("{base}{rest}");
        let op = operation(method, &uri).unwrap_or_else(|e| panic!("{method} {uri}: {e:?}"));
        let name = match op {
            Operation::GetServiceProperties => "GetServiceProperties",
            Operation::SetServiceProperties => "SetServiceProperties",
            Operation::GetServiceStats => "GetServiceStats",
            Operation::GetUserDelegationKey => "GetUserDelegationKey",
            Operation::ListQueues(_) => "ListQueues",
            Operation::CreateQueue(..) => "CreateQueue",
            Operation::DeleteQueue(_) => "DeleteQueue",
            Operation::GetQueueMetadata(_) => "GetQueueMetadata",
            Operation::SetQueueMetadata(..) => "SetQueueMetadata",
            Operation::GetQueueAcl(_) => "GetQueueAcl",
            Operation::SetQueueAcl(_) => "SetQueueAcl",
            Operation::PutMessage(..) => "PutMessage",
            Operation::GetMessages(..) => "GetMessages",
            Operation::PeekMessages(..) => "PeekMessages",
            Operation::UpdateMessage(..) => "UpdateMessage",
            Operation::DeleteMessage(..) => "DeleteMessage",
            Operation::ClearMessages(_) => "ClearMessages",
            Operation::Preflight(_) => "Preflight",
        };
        assert_eq!(name, expected, "{method} {uri}");
    }
}

fn shape(path: &str) -> String {
    match parse_path(path) {
        Ok((account, Target::Service)) => format!("service {}", account.as_str()),
        Ok((_, Target::Queue(queue))) => format!("queue {}", queue.as_str()),
        Ok((_, Target::Messages(queue))) => format!("messages {}", queue.as_str()),
        Ok((_, Target::Message(queue, id))) => {
            format!("message {} {}", queue.as_str(), id.as_str())
        }
        Err(error) => format!("{error:?}"),
    }
}

#[test]
fn raw_paths_keep_their_wire_classification() {
    let cases = [
        ("/acct", "service acct"),
        ("/acct/", "service acct"),
        ("/acct/myq", "queue myq"),
        ("/acct/myq/", "queue myq"),
        ("/acct/myq/messages", "messages myq"),
        ("/acct/myq/messages/", "messages myq"),
        ("/acct/myq/messages/m1", "message myq m1"),
        ("/acct/myq/messages/a:b", "message myq a:b"),
        ("/acct/myq/messages/a%2Fb", "message myq a/b"),
        ("/acct/myq/messages/m1/", "InvalidUri"),
        ("/acct/myq/messages/m1/x", "InvalidUri"),
        ("/acct/myq//messages", "InvalidUri"),
        ("/acct//myq", "InvalidUri"),
        ("//acct/myq", "InvalidUri"),
        ("/acct/myq/other", "InvalidUri"),
        ("acct/myq", "InvalidUri"),
        ("", "InvalidUri"),
    ];
    for (path, expected) in cases {
        assert_eq!(shape(path), expected, "{path}");
    }
    for path in ["/acct/myq%2Fx", "/acct/myq.", "/acct/myq%00"] {
        assert!(!shape(path).starts_with("queue"), "{path}: {}", shape(path));
    }
}

#[test]
fn rejects_bad_paths_verbs_and_names() {
    let err = |m, u: &str| operation(m, u).err().unwrap();
    assert_eq!(err("GET", "/acct"), QueueError::InvalidUri);
    assert_eq!(
        err("GET", "/devstoreaccount1/q/other/x"),
        QueueError::InvalidUri
    );
    assert_eq!(
        err("GET", "/devstoreaccount1/Q/messages"),
        QueueError::OutOfRangeName
    );
    assert_eq!(
        err("GET", "/devstoreaccount1/up_per1"),
        QueueError::InvalidResourceName
    );
    assert_eq!(
        err("POST", "/devstoreaccount1/myq"),
        QueueError::UnsupportedVerb
    );
    assert_eq!(
        err("PATCH", "/devstoreaccount1/myq/messages"),
        QueueError::UnsupportedVerb
    );
    assert!(matches!(
        err("GET", "/devstoreaccount1/myq?comp=bogus"),
        QueueError::InvalidQuery("comp", ..)
    ));
    assert_eq!(
        err("DELETE", "/devstoreaccount1/myq/messages/id"),
        QueueError::MissingQuery("popreceipt")
    );
    assert_eq!(
        err("PUT", "/devstoreaccount1/myq/messages/id?popreceipt=AAAA"),
        QueueError::MissingQuery("visibilitytimeout")
    );
}

#[test]
fn message_parameters_are_bounded() {
    let err = |u: &str| operation("GET", u).err().unwrap();
    let base = "/devstoreaccount1/myq/messages";
    assert!(matches!(
        err(&format!("{base}?numofmessages=33")),
        QueueError::OutOfRangeQuery("numofmessages", ..)
    ));
    assert!(matches!(
        err(&format!("{base}?numofmessages=0")),
        QueueError::OutOfRangeQuery(..)
    ));
    assert!(matches!(
        err(&format!("{base}?visibilitytimeout=0")),
        QueueError::OutOfRangeQuery("visibilitytimeout", ..)
    ));
    assert!(matches!(
        err(&format!("{base}?visibilitytimeout=abc")),
        QueueError::InvalidQuery("visibilitytimeout", ..)
    ));
    assert!(
        operation(
            "GET",
            &format!("{base}?numofmessages=32&visibilitytimeout=604800")
        )
        .is_ok()
    );
    let put = |q: &str| operation("POST", &format!("{base}{q}")).err();
    assert_eq!(put(""), None);
    assert_eq!(put("?messagettl=-1&visibilitytimeout=100"), None);
    assert!(matches!(
        put("?messagettl=0"),
        Some(QueueError::InvalidQuery("messagettl", ..))
    ));
    assert!(matches!(
        put("?messagettl=5&visibilitytimeout=5"),
        Some(QueueError::InvalidQuery("visibilitytimeout", ..))
    ));
    assert!(matches!(
        put("?visibilitytimeout=604801"),
        Some(QueueError::OutOfRangeQuery("visibilitytimeout", ..))
    ));
}

#[test]
fn metadata_headers_are_validated() {
    let create = |headers: &[(&str, &str)]| {
        parse_request("PUT", "/devstoreaccount1/myq", headers).map(|r| r.operation)
    };
    let Ok(Operation::CreateQueue(_, metadata)) = create(&[("x-ms-meta-Foo_1", "bar")]) else {
        panic!("valid metadata");
    };
    assert_eq!(metadata["foo_1"], "bar");
    assert!(matches!(
        create(&[("x-ms-meta-1abc", "v")]),
        Err(QueueError::InvalidMetadata)
    ));
    assert!(matches!(
        create(&[("x-ms-meta-a-b", "v")]),
        Err(QueueError::InvalidMetadata)
    ));
    let big = "x".repeat(MAX_METADATA_BYTES);
    assert!(matches!(
        create(&[("x-ms-meta-big", &big)]),
        Err(QueueError::MetadataTooLarge)
    ));
}

#[test]
fn no_account_sas_permission_grants_the_access_policy_operations() {
    for (method, query) in [("GET", "comp=acl"), ("PUT", "comp=acl")] {
        let grant = operation(method, &format!("/devstoreaccount1/jobs?{query}"))
            .unwrap()
            .grant()
            .unwrap();
        assert!(grant.account.is_empty() && grant.service.is_none());
    }
    let metadata = operation("PUT", "/devstoreaccount1/jobs?comp=metadata").unwrap();
    assert_eq!(metadata.grant().unwrap().account, "w");
}

#[test]
fn a_listing_repeats_maxresults_only_when_the_request_sent_it() {
    let echo = |q: &str| match operation("GET", &format!("/devstoreaccount1/?comp=list{q}")) {
        Ok(Operation::ListQueues(options)) => options.echo_limit,
        _ => panic!("not a listing"),
    };
    assert!(!echo(""));
    assert!(echo("&maxresults=3"));
}

#[test]
fn listing_options_validate_limit_marker_and_include() {
    let list = |q: &str| operation("GET", &format!("/devstoreaccount1/?comp=list&{q}")).err();
    assert_eq!(list("include=metadata&maxresults=5000"), None);
    assert!(matches!(
        list("maxresults=5001"),
        Some(QueueError::OutOfRangeQuery(..))
    ));
    assert!(matches!(
        list("maxresults=0"),
        Some(QueueError::OutOfRangeQuery(..))
    ));
    assert!(matches!(
        list("include=snapshots"),
        Some(QueueError::InvalidQuery("include", ..))
    ));
    assert!(matches!(
        list("marker=***"),
        Some(QueueError::InvalidQuery("marker", ..))
    ));
}

#[test]
fn preflight_requires_origin_and_method() {
    let ok = parse_request(
        "OPTIONS",
        "/devstoreaccount1/myq/messages",
        &[
            ("origin", "http://a.example"),
            ("access-control-request-method", "PUT"),
            (
                "access-control-request-headers",
                "x-ms-version, content-type",
            ),
        ],
    );
    let Ok(Request {
        operation: Operation::Preflight(p),
        ..
    }) = ok
    else {
        panic!("preflight");
    };
    assert_eq!(p.headers.as_deref(), Some("x-ms-version, content-type"));
    assert!(matches!(
        parse_request("OPTIONS", "/devstoreaccount1/myq", &[]),
        Err(QueueError::MissingCorsHeader("Origin"))
    ));
}
