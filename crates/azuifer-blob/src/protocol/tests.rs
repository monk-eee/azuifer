//! Tests of request parsing: includes, queries, headers, and refused parameters.

use super::{
    headers::{content_headers, includes},
    *,
};
use azuifer_core::compat::Relax;
use azuifer_core::{domain::Include, lease::LeaseDuration};

#[test]
fn include_values_are_case_insensitive() {
    // The .NET SDK sends include=Snapshots.
    let parsed = includes(Some("Snapshots,METADATA")).unwrap();
    assert!(matches!(
        parsed[..],
        [Include::Snapshots, Include::Metadata]
    ));
    assert!(includes(Some("nonsense")).is_err());
}
use axum::http::HeaderValue;

fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for (name, value) in pairs {
        headers.insert(*name, HeaderValue::from_str(value).unwrap());
    }
    headers
}

#[test]
fn a_repeated_query_name_folds_as_shared_key_signs_it() {
    let query = parse_query(Some(
        "COMP=list&comp=list&Foo=b&foo=a&include=metadata&include=deleted",
    ))
    .unwrap();
    assert_eq!(query["comp"], "list,list");
    assert_eq!(query["foo"], "a,b");
    assert_eq!(query["include"], "deleted,metadata");
}

#[test]
fn query_rejects_malformed_pairs_and_literal_line_breaks() {
    for bad in ["comp", "=x", "a=%zz"] {
        assert_eq!(parse_query(Some(bad)), Err(Error::InvalidQuery), "{bad}");
    }
    assert_eq!(
        parse_query(Some("prefix=%0aNext:value")),
        Err(Error::InvalidQuery)
    );
    assert_eq!(parse_query(Some("prefix=%ff")), Err(Error::InvalidQuery));
    assert_eq!(parse_query(Some("prefix=%2")), Err(Error::InvalidQuery));
    assert_eq!(
        parse_query(Some("PreFix=a+%2B%2Fb"))
            .unwrap()
            .get("prefix")
            .map(String::as_str),
        Some("a +/b")
    );
    assert_eq!(decode("a+%2Fb", false).as_deref(), Some("a+/b"));
}

#[test]
fn blob_headers_prefer_the_blob_specific_form_and_report_whether_any_were_sent() {
    let sent = headers(&[
        ("x-ms-blob-content-type", "text/plain"),
        ("content-type", "ignored/for-properties"),
        ("content-encoding", "gzip"),
        ("x-ms-blob-cache-control", "no-store"),
    ]);
    let (props, supplied) = content_headers(&sent, true).unwrap();
    assert!(supplied);
    assert_eq!(props.content_type, "text/plain");
    assert_eq!(
        (props.encoding.as_str(), props.cache_control.as_str()),
        ("gzip", "no-store")
    );
    let (props, supplied) = content_headers(&sent, false).unwrap();
    assert_eq!((props.encoding.as_str(), supplied), ("", true));
    let (props, supplied) = content_headers(&headers(&[]), true).unwrap();
    assert_eq!(
        (props.content_type.as_str(), supplied),
        ("application/octet-stream", false)
    );
    assert!(content_headers(&headers(&[("x-ms-blob-content-type", "")]), true).is_err());
}

#[test]
fn lease_headers_map_to_actions_and_reject_invalid_values() {
    let id = "00000000-0000-0000-0000-000000000001";
    let other = "00000000-0000-0000-0000-000000000002";
    let acquire = headers(&[
        ("x-ms-lease-action", "acquire"),
        ("x-ms-lease-duration", "-1"),
    ]);
    assert!(matches!(
        lease_action(&acquire),
        Ok(LeaseAction::Acquire {
            duration: LeaseDuration::Infinite,
            proposed: None
        })
    ));
    let change = headers(&[
        ("x-ms-lease-action", "change"),
        ("x-ms-lease-id", id),
        ("x-ms-proposed-lease-id", other),
    ]);
    assert!(matches!(
        lease_action(&change),
        Ok(LeaseAction::Change { .. })
    ));
    let brk = headers(&[
        ("x-ms-lease-action", "break"),
        ("x-ms-lease-break-period", "61"),
    ]);
    assert_eq!(lease_action(&brk).err(), Some(Error::InvalidHeader));
    let renew = headers(&[("x-ms-lease-action", "renew")]);
    assert_eq!(lease_action(&renew).err(), Some(Error::MissingHeader));
    let short = headers(&[
        ("x-ms-lease-action", "acquire"),
        ("x-ms-lease-duration", "5"),
    ]);
    assert_eq!(lease_action(&short).err(), Some(Error::InvalidHeader));
}

#[test]
fn unimplemented_headers_and_parameters_are_refused() {
    let policy = azuifer_core::compat::Policy::default();
    let relax = Relax::new(&policy, "blob", "test");
    let query = Query::from([("snapshot".to_owned(), "x".to_owned())]);
    assert_eq!(
        check(&query, &headers(&[]), &[], &[], false, &relax),
        Err(Error::Unsupported)
    );
    let tags = headers(&[("x-ms-tags", "a=b")]);
    assert_eq!(
        check(&Query::new(), &tags, &[], &[], false, &relax),
        Err(Error::Unsupported)
    );
    let browser = headers(&[("x-ms-useragent", "azsdk-js")]);
    assert_eq!(
        check(&Query::new(), &browser, &[], &[], false, &relax),
        Ok(()),
        "the browser SDK's user-agent header is telemetry, accepted in strict mode"
    );
    let unknown = headers(&[("x-ms-useragent", "azsdk-js"), ("x-ms-unknown-custom", "1")]);
    assert_eq!(
        check(&Query::new(), &unknown, &[], &[], false, &relax),
        Err(Error::Unsupported)
    );
    let timeout = Query::from([("timeout".to_owned(), "30".to_owned())]);
    assert_eq!(
        check(
            &timeout,
            &headers(&[("origin", "https://a.test")]),
            &[],
            &[],
            false,
            &relax
        ),
        Ok(())
    );
}

#[test]
fn lenient_mode_ignores_only_the_names_it_lists() {
    let policy = azuifer_core::compat::Policy::resolve(
        Some(azuifer_core::compat::Mode::Lenient),
        Some("x-ms-trace-hint,cachebust"),
    )
    .unwrap();
    let relax = Relax::new(&policy, "blob", "test");
    let ignored = headers(&[("x-ms-useragent", "azsdk-js"), ("x-ms-trace-hint", "1")]);
    // `x-ms-useragent` is accepted without being listed, and only `x-ms-trace-hint` is ignored.
    let query = Query::from([("cachebust".to_owned(), "7".to_owned())]);
    assert_eq!(check(&query, &ignored, &[], &[], false, &relax), Ok(()));
    for refused in [
        headers(&[("x-ms-tags", "a=b")]),
        headers(&[("x-ms-encryption-scope", "scope")]),
        headers(&[("content-md5", "AAAAAAAAAAAAAAAAAAAAAA==")]),
        headers(&[("if-match", "*")]),
        headers(&[("x-ms-unlisted", "1")]),
    ] {
        assert_eq!(
            check(&Query::new(), &refused, &[], &[], false, &relax),
            Err(Error::Unsupported),
            "{refused:?}"
        );
    }
    let snapshot = Query::from([("snapshot".to_owned(), "x".to_owned())]);
    assert_eq!(
        check(&snapshot, &headers(&[]), &[], &[], false, &relax),
        Err(Error::Unsupported)
    );
}

#[test]
fn listing_includes_name_what_they_support() {
    assert_eq!(
        includes(Some("metadata,copy,uncommittedblobs"))
            .unwrap()
            .len(),
        3
    );
    assert_eq!(
        includes(Some("snapshots,versions,deleted,tags"))
            .unwrap()
            .len(),
        4
    );
    assert_eq!(
        includes(Some("immutabilitypolicy,legalhold"))
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        includes(Some("permissions")).err(),
        Some(Error::Unsupported)
    );
    assert!(includes(None).unwrap().is_empty());
}

#[test]
fn block_lists_may_have_space_before_a_closing_bracket_but_no_attributes() {
    // The first is what the Python SDK sends for an empty list.
    for (text, blocks) in [
        ("<?xml version='1.0' encoding='utf-8'?>\n<BlockList />", 0),
        ("<BlockList/>", 0),
        ("<BlockList ></BlockList >", 0),
        ("<BlockList >\n<Latest >QUFBQQ==</Latest >\n</BlockList>", 1),
    ] {
        assert_eq!(
            parse_block_list(text.as_bytes()).unwrap().len(),
            blocks,
            "{text}"
        );
    }
    for text in ["<BlockList a='b' />", "<BlockList a='b'></BlockList>"] {
        assert!(parse_block_list(text.as_bytes()).is_err(), "{text}");
    }
}

#[test]
fn hostile_block_lists_and_batch_boundaries_are_answered_without_panic() {
    let seed = "<?xml version=\"1.0\"?><BlockList><Committed>QUFBQQ==</Committed><Uncommitted>QkJCQg==</Uncommitted><Latest>Q0NDQw==</Latest></BlockList>";
    assert_eq!(parse_block_list(seed.as_bytes()).unwrap().len(), 3);
    azuifer_core::hostile_sweep::sweep(&[seed], ("<Latest>", "</Latest>"), |text| {
        let _ = parse_block_list(text.as_bytes());
    });
    let many = format!(
        "<BlockList>{}</BlockList>",
        "<Latest>QUFBQQ==</Latest>".repeat(100_000)
    );
    assert!(parse_block_list(many.as_bytes()).is_err());
}

/// What `parse_target` makes of `path`, as text, so a hostile path's answer is pinned exactly.
fn target_text(path: &str) -> String {
    match parse_target(path) {
        Ok(Target::Account(account)) => format!("account {}", account.as_str()),
        Ok(Target::Container(key)) => {
            format!("container {} {}", key.account.as_str(), key.name.as_str())
        }
        Ok(Target::Blob(key)) => format!(
            "blob {} {} {}",
            key.container.account.as_str(),
            key.container.name.as_str(),
            key.path.as_str()
        ),
        Err(error) => format!("{error:?}"),
    }
}

#[test]
fn hostile_blob_paths_keep_every_wire_significant_byte() {
    for (path, expected) in [
        ("/acct1", "account acct1"),
        ("/acct1/", "account acct1"),
        ("/acct1/cont1", "container acct1 cont1"),
        ("/acct1/cont1/", "InvalidName"),
        ("/acct1/cont1/b", "blob acct1 cont1 b"),
        ("/acct1/cont1/a/b/c", "blob acct1 cont1 a/b/c"),
        ("/acct1/cont1//b", "blob acct1 cont1 /b"),
        ("/acct1/cont1/a//b", "blob acct1 cont1 a//b"),
        ("/acct1/cont1/a/", "blob acct1 cont1 a/"),
        ("/acct1/cont1/dir/file.", "blob acct1 cont1 dir/file."),
        ("/acct1/cont1/a%2Fb", "blob acct1 cont1 a/b"),
        ("/acct1/cont1/a%20b", "blob acct1 cont1 a b"),
        ("/acct1/cont1/a%2", "InvalidName"),
        ("/acct1/%24web/b", "blob acct1 $web b"),
        ("/acct1/%24root/b", "blob acct1 $root b"),
        ("/acct1//b", "InvalidName"),
        ("/acct1//", "InvalidName"),
        ("//cont1/b", "InvalidName"),
        ("/", "InvalidName"),
        ("", "InvalidName"),
        ("acct1/cont1", "InvalidName"),
        ("/acct1/cont1/b?x=y", "blob acct1 cont1 b?x=y"),
        ("/ACCT1/cont1/b", "InvalidName"),
        ("/acct1/CONT1/b", "InvalidName"),
        ("/acct1/cont1/%E2%82%AC", "blob acct1 cont1 \u{20ac}"),
        ("/acct1/cont1/%FF", "InvalidName"),
    ] {
        assert_eq!(target_text(path), expected, "{path:?}");
    }
}

#[test]
fn a_single_segment_names_a_blob_in_the_root_container() {
    let query = |pairs: &[(&str, &str)]| -> Query {
        pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    };
    for (path, pairs, expected) in [
        ("/acct1/b", &[][..], "/acct1/$root/b"),
        ("/acct1/b", &[("restype", "container")][..], "/acct1/b"),
        ("/acct1/$web", &[][..], "/acct1/$web"),
        ("/acct1/", &[][..], "/acct1/"),
        ("/acct1", &[][..], "/acct1"),
        ("/acct1/b/c", &[][..], "/acct1/b/c"),
        ("/acct1/b/", &[][..], "/acct1/b/"),
    ] {
        assert_eq!(
            root_container_path(path.to_owned(), &query(pairs)),
            expected,
            "{path:?}"
        );
    }
}
