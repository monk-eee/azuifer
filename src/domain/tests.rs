use super::*;

#[test]
fn ranges_clamp_and_reject_unsatisfiable_reads() {
    assert_eq!(
        ByteRange::parse("bytes=2-90")
            .unwrap()
            .resolve(ContentLength(5)),
        Ok(2..5)
    );
    assert_eq!(
        ByteRange::parse("bytes=5-")
            .unwrap()
            .resolve(ContentLength(5)),
        Err(Error::InvalidRange(5))
    );
    assert!(ByteRange::parse("bytes=4-1").is_err());
    assert!(ByteRange::parse("bytes=1-3,5-8").is_err());
}

#[test]
fn continuation_starts_after_the_last_returned_item() {
    let page = Page::from_rows(vec![("a&b".to_owned(), ()), ("z".to_owned(), ())], 1);
    assert_eq!(page.items, vec![("a&b".to_owned(), ())]);
    assert_eq!(
        PageRequest::parse(None, Some(&page.next), Some("1"))
            .unwrap()
            .after,
        "a&b"
    );
    let last = Page::from_rows(vec![("z".to_owned(), ())], 1);
    assert_eq!(last.items, [("z".to_owned(), ())]);
    assert!(
        last.next.is_empty(),
        "a full final page has no continuation"
    );
    assert!(PageRequest::parse(None, Some("*invalid*"), None).is_err());
    assert!(PageRequest::parse(None, None, Some("0")).is_err());
}

#[test]
fn page_requests_reject_oversized_or_unreadable_inputs_and_clamp_the_limit() {
    let marker = |text: &str| URL_SAFE_NO_PAD.encode(text);
    assert!(PageRequest::parse(Some(&"p".repeat(1024)), None, None).is_ok());
    assert!(PageRequest::parse(Some(&"p".repeat(1025)), None, None).is_err());
    assert!(PageRequest::parse(Some("bad\u{1}"), None, None).is_err());
    assert!(PageRequest::parse(None, Some(&"A".repeat(5463)), None).is_err());
    assert!(PageRequest::parse(None, Some(&marker(&"m".repeat(1026))), None).is_ok());
    assert!(PageRequest::parse(None, Some(&marker(&"m".repeat(1027))), None).is_err());
    assert!(PageRequest::parse(None, Some(&marker("bad\u{1}")), None).is_err());
    // Valid base64 that is not UTF-8.
    assert!(PageRequest::parse(None, Some(&URL_SAFE_NO_PAD.encode([0xff, 0xfe])), None).is_err());
    for limit in ["-1", "many", "", "4294967296"] {
        assert!(
            PageRequest::parse(None, None, Some(limit)).is_err(),
            "{limit}"
        );
    }
    let request = PageRequest::parse(None, None, Some("999999")).unwrap();
    assert_eq!((request.limit, request.limit_given), (5000, true));
    assert_eq!(PageRequest::parse(None, None, None).unwrap().marker(), None);
}

#[test]
fn open_ended_ranges_round_trip_and_bounded_ranges_report_their_length() {
    let open = ByteRange::parse("bytes=7-").unwrap();
    assert_eq!(open.header_value(), "bytes=7-");
    assert_eq!(open.requested_len(), None);
    let bounded = ByteRange::parse("bytes=2-5").unwrap();
    assert_eq!(bounded.header_value(), "bytes=2-5");
    assert_eq!(bounded.requested_len(), Some(4));
    assert_eq!(
        bounded.resolve(ContentLength(0)),
        Err(Error::InvalidRange(0))
    );
    for bad in [
        "",
        "bytes=",
        "bytes=-5",
        "bytes=a-b",
        "items=0-1",
        "bytes=0-x",
    ] {
        assert!(ByteRange::parse(bad).is_err(), "{bad}");
    }
}

#[test]
fn block_ids_must_be_base64_of_one_to_sixty_four_bytes() {
    let id = |bytes: usize| STANDARD.encode(vec![b'x'; bytes]);
    assert_eq!(BlockId::parse(&id(1)).unwrap().width, 1);
    assert_eq!(BlockId::parse(&id(64)).unwrap().width, 64);
    assert!(BlockId::parse(&id(65)).is_err());
    assert!(BlockId::parse("").is_err());
    assert!(BlockId::parse("not base64!").is_err());
    assert!(BlockId::parse(&"A".repeat(92)).is_err());
}

#[test]
fn access_tiers_round_trip_and_only_page_blob_tiers_are_premium() {
    let tiers = [
        "Hot", "Cool", "Cold", "Archive", "P4", "P6", "P10", "P15", "P20", "P30", "P40", "P50",
        "P60", "P70", "P80",
    ];
    for name in tiers {
        let tier = AccessTier::parse(name).unwrap();
        assert_eq!(tier.name(), name);
        assert_eq!(tier.is_premium(), name.starts_with('P'), "{name}");
    }
    for bad in ["hot", "P5", "", "Premium"] {
        assert!(AccessTier::parse(bad).is_err(), "{bad}");
    }
}

#[test]
fn names_and_versions_enforce_their_length_and_character_boundaries() {
    assert!(AccountName::parse("abc").is_ok());
    assert!(AccountName::parse(&"a".repeat(24)).is_ok());
    for bad in ["ab", &"a".repeat(25), "Abc", "a-c"] {
        assert!(AccountName::parse(bad).is_err(), "{bad}");
    }
    assert!(ContainerName::parse("$web").is_ok());
    for bad in ["ab", "-ab", "ab-", "a--b", "Abc", "$other", &"a".repeat(64)] {
        assert!(ContainerName::parse(bad).is_err(), "{bad}");
    }
    assert!(BlobPath::parse("a".repeat(1024)).is_ok());
    for bad in [String::new(), "a".repeat(1025), "nul\u{0}".to_owned()] {
        assert!(BlobPath::parse(bad).is_err());
    }
    assert!(
        BlobPath::parse("a/b".to_owned())
            .unwrap()
            .check_hns()
            .is_ok()
    );
    for bad in ["a//b", "a/./b", "a/../b", "/a", "a/"] {
        assert!(
            BlobPath::parse(bad.to_owned())
                .unwrap()
                .check_hns()
                .is_err(),
            "{bad}"
        );
    }
    assert!(ApiVersion::parse("2024-02-29").is_ok());
    for bad in [
        "2023-02-29",
        "2023-13-01",
        "2023-00-10",
        "2023-04-31",
        "0000-01-01",
        "23-01-01",
        "2023-1-01",
    ] {
        assert!(ApiVersion::parse(bad).is_err(), "{bad}");
    }
}

#[test]
fn etags_must_be_quoted_printable_tokens_without_commas() {
    assert_eq!(ETag::parse("\"abc\"").unwrap().as_str(), "\"abc\"");
    for bad in ["abc", "\"\"", "\"a,b\"", "\"a\"b\"", "\"a b\"", "\"abc"] {
        assert!(ETag::parse(bad).is_err(), "{bad}");
    }
}
