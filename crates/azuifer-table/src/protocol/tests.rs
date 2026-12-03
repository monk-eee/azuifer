use super::{negotiation::negotiate, *};

fn target(path: &str) -> Result<Target> {
    parse_path(path).map(|(_, _, target)| target)
}

#[test]
fn raw_paths_keep_their_wire_classification() {
    let ok = |path: &str| {
        let (account, secondary, target) = parse_path(path).unwrap();
        (account.as_str().to_owned(), secondary, target)
    };
    let service = |account: &str, secondary| (account.to_owned(), secondary, Target::Service);
    assert_eq!(ok("/acct"), service("acct", false));
    assert_eq!(ok("/acct/"), service("acct", false));
    assert_eq!(ok("/acct-secondary"), service("acct", true));
    assert_eq!(ok("/acct-secondary/acct"), service("acct", true));
    assert_eq!(ok("/acct-secondary/acct/Tables").2, Target::Tables);
    assert_eq!(ok("/acct/Tables/").2, Target::Tables);
    assert_eq!(
        ok("/acct/Tables%28%27a%27%29").2,
        Target::TableItem("a".into())
    );
    assert_eq!(
        ok("/acct/tab1(PartitionKey=%27a%20b%27,RowKey=%27c%27)").0,
        "acct"
    );
    // Slashes, double slashes, trailing dots and bad escapes keep the error they always had.
    let error = |path: &str| format!("{:?}", parse_path(path).err());
    for (path, expected) in [
        ("", "InvalidInput"),
        ("acct", "InvalidInput"),
        ("//acct", "InvalidResourceName"),
        ("/acct//Tables", "InvalidInput"),
        ("/acct/Tables//", "InvalidInput"),
        ("/acct/a/b", "InvalidInput"),
        ("/acct/Tables%2Fx", "InvalidResourceName"),
        ("/acct/Tables%zz", "InvalidInput"),
        ("/acct/tab1.", "InvalidResourceName"),
        ("/acct/tab1(PartitionKey=%27a%27)", "InvalidInput"),
        ("/acct-secondary/other/Tables", "InvalidInput"),
        ("/acct/acct/Tables", "InvalidInput"),
        ("/acct-secondary/acct/x/y", "InvalidInput"),
        ("/-secondary/x", "InvalidResourceName"),
        ("/ac/Tables", "InvalidResourceName"),
    ] {
        assert!(
            error(path).contains(&format!("kind: {expected},")),
            "{path}"
        );
    }
    assert_eq!(
        ok("/acct/tab1/").2,
        Target::Table(TableName::parse("tab1").unwrap())
    );
    assert_eq!(ok("/acct-secondary/acct/Tables/").2, Target::Tables);
}
#[test]
fn a_secondary_suffix_selects_the_primary_account_read_only() {
    let (account, secondary, target) = parse_path("/acct-secondary/").unwrap();
    assert_eq!(
        (account.as_str(), secondary, target),
        ("acct", true, Target::Service)
    );
    assert!(!parse_path("/acct/Tables").unwrap().1);
    let (_, secondary, target) = parse_path("/acct-secondary/acct/").unwrap();
    assert!(secondary && target == Target::Service);
}

#[test]
fn paths_route_to_service_tables_entities_and_batches() {
    assert_eq!(target("/acct").unwrap(), Target::Service);
    assert_eq!(target("/acct/").unwrap(), Target::Service);
    assert_eq!(target("/acct/Tables").unwrap(), Target::Tables);
    assert_eq!(target("/acct/$batch").unwrap(), Target::Batch);
    assert_eq!(target("/acct/%24batch").unwrap(), Target::Batch);
    assert_eq!(
        target("/acct/Tables('My')").unwrap(),
        Target::TableItem("My".into())
    );
    let table = TableName::parse("People").unwrap();
    assert_eq!(
        target("/acct/People").unwrap(),
        Target::Table(table.clone())
    );
    assert_eq!(
        target("/acct/People()").unwrap(),
        Target::Entities(table.clone())
    );
    let key = |p: &str, r: &str| EntityKey {
        partition: KeyValue::parse(p).unwrap(),
        row: KeyValue::parse(r).unwrap(),
    };
    assert_eq!(
        target("/acct/People(PartitionKey='a',RowKey='b')").unwrap(),
        Target::Entity(table.clone(), key("a", "b"))
    );
    assert_eq!(
        target("/acct/People(PartitionKey='o''k',RowKey='%C3%A9,)(')").unwrap(),
        Target::Entity(table.clone(), key("o'k", "é,)("))
    );
    assert_eq!(
        target("/acct/People(PartitionKey='a', RowKey='')").unwrap(),
        Target::Entity(table, key("a", ""))
    );
    for bad in [
        "/acct/a/b",
        "/acct/People(PartitionKey='a')",
        "/acct/People(RowKey='a',PartitionKey='b')",
        "/acct/People(PartitionKey='a',RowKey='b'",
        "/acct/People(PartitionKey='a/b',RowKey='c')",
        "/acct/ab",
        "/ac/Tables",
    ] {
        assert!(target(bad).is_err(), "{bad}");
    }
}

#[test]
fn query_strings_decode_and_reject_duplicates() {
    let query = parse_query(Some("%24filter=A%20eq%20%27x+y%27&$TOP=5&comp=acl&flag")).unwrap();
    assert_eq!(query["$filter"], "A eq 'x y'");
    assert_eq!(query["$top"], "5");
    assert_eq!(query["flag"], "");
    assert!(parse_query(Some("a=1&A=2")).is_err());
    assert!(parse_query(Some("a=%zz")).is_err());
    assert!(parse_query(None).unwrap().is_empty());
}

#[test]
fn accept_and_format_select_the_json_metadata_level() {
    for (accept, expected) in [
        (None, Metadata::Minimal),
        (Some("application/json"), Metadata::Minimal),
        (Some("application/json;odata=nometadata"), Metadata::None),
        (
            Some("application/json; odata=fullmetadata; streaming=true"),
            Metadata::Full,
        ),
        (Some("*/*"), Metadata::Minimal),
        (
            Some("application/atom+xml, application/json;odata=nometadata"),
            Metadata::None,
        ),
    ] {
        assert_eq!(negotiate(accept, None).unwrap(), expected, "{accept:?}");
    }
    assert_eq!(
        negotiate(
            Some("application/json"),
            Some("application/json;odata=fullmetadata")
        )
        .unwrap(),
        Metadata::Full
    );
    assert_eq!(
        negotiate(Some("application/atom+xml"), None)
            .unwrap_err()
            .kind(),
        Kind::AtomFormatNotSupported
    );
    assert_eq!(
        negotiate(Some("text/html"), None).unwrap_err().kind(),
        Kind::JsonFormatNotSupported
    );
}

#[test]
fn continuation_tokens_round_trip_and_reject_tampering() {
    let token = encode_token("pé/k");
    assert_eq!(decode_token(&token).unwrap(), "pé/k");
    assert!(decode_token("garbage").is_err());
    assert!(decode_token("1!3!AAAA").is_err());
    assert!(decode_token("2!4!AAAA").is_err());
}

#[test]
fn x_http_method_overrides_only_post() {
    let mut headers = HeaderMap::new();
    headers.insert("x-http-method", "merge".parse().unwrap());
    assert_eq!(
        effective_method(&Method::POST, &headers).unwrap().as_str(),
        "MERGE"
    );
    assert!(effective_method(&Method::GET, &headers).is_err());
    headers.insert("x-http-method", "bogus".parse().unwrap());
    assert!(effective_method(&Method::POST, &headers).is_err());
    assert_eq!(
        effective_method(&Method::PUT, &HeaderMap::new()).unwrap(),
        Method::PUT
    );
}

#[test]
fn writes_derive_conditions_and_reject_bad_requests() {
    let key = target("/acct/People(PartitionKey='a',RowKey='b')").unwrap();
    let headers = |if_match: Option<&str>| {
        let mut headers = HeaderMap::new();
        if let Some(tag) = if_match {
            headers.insert("if-match", tag.parse().unwrap());
        }
        headers
    };
    let q = Query::new();
    let policy = azuifer_core::compat::Policy::default();
    let relax = Relax::new(&policy, "table", "test");
    let delete = |tag| {
        build(
            &Method::DELETE,
            key.clone(),
            &q,
            &headers(tag),
            b"",
            true,
            &relax,
        )
        .map(|r| r.operation)
    };
    assert!(delete(None).is_err());
    assert!(
        matches!(delete(Some("*")), Ok(Operation::Write(_, op)) if op.condition == Precondition::Any)
    );
    let put = |tag, body: &[u8]| {
        build(
            &Method::PUT,
            key.clone(),
            &q,
            &headers(tag),
            body,
            true,
            &relax,
        )
        .map(|r| r.operation)
    };
    assert!(
        matches!(put(None, b"{}"), Ok(Operation::Write(_, op)) if op.condition == Precondition::None)
    );
    assert!(put(Some("*"), br#"{"PartitionKey":"other"}"#).is_err());
    let mut access = Vec::new();
    let op = put(None, b"{}").unwrap();
    op.check_access(&mut |a, _, _| {
        access.push(a);
        Ok(())
    })
    .unwrap();
    assert_eq!(access, [Access::EntityUpsert]);
}
