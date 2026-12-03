use super::*;
use axum::body::to_bytes;
use azuifer_core::{
    copy_state::{CopyState, CopyStatus},
    domain::CopyInfo,
    lease::StoredLease,
    xml_tree,
};
use uuid::Uuid;

fn info() -> BlobInfo {
    BlobInfo {
        entity: Entity {
            id: Uuid::nil(),
            tag: Uuid::nil(),
            modified: 1,
            version: None,
        },
        created: 1,
        length: ContentLength(4),
        headers: ContentHeaders {
            content_type: "application/octet-stream".into(),
            ..Default::default()
        },
        md5: None,
        metadata: Metadata::new(),
        tier: None,
        lease: StoredLease::default().view(0),
        copy: None,
        uncommitted: false,
        kind: BlobKind::Block,
        tags: Default::default(),
        lifecycle: Default::default(),
        encryption: Default::default(),
    }
}

#[test]
fn corrupt_stored_dates_and_headers_are_errors_not_successful_responses() {
    assert_eq!(
        http_date(253_402_300_799).unwrap(),
        "Fri, 31 Dec 9999 23:59:59 GMT"
    );
    for timestamp in [253_402_300_800, u64::MAX] {
        assert_eq!(http_date(timestamp), Err(Error::Internal));
        let entity = Entity {
            modified: timestamp,
            ..info().entity
        };
        assert!(matches!(
            entity_response(StatusCode::OK, entity),
            Err(Error::Internal)
        ));
    }
    let mut headers = HeaderMap::new();
    headers.insert("content-type", HeaderValue::from_static("text/plain"));
    assert_eq!(
        set(
            &mut headers,
            "content-type",
            "text/plain\r\ninjected: value"
        ),
        Err(Error::Internal)
    );
    assert_eq!(headers["content-type"], "text/plain");
    for (name, value) in [("bad name", "value"), ("valid", "bad\nvalue")] {
        assert_eq!(
            metadata_headers(
                &mut headers,
                Metadata::from([(name.to_owned(), value.to_owned())])
            ),
            Err(Error::Internal)
        );
    }
}

#[tokio::test]
async fn disk_read_failure_stays_a_body_error_after_headers_are_sent() {
    let temp = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(temp.path(), b"data").unwrap();
    let write_only = std::fs::OpenOptions::new()
        .write(true)
        .open(temp.path())
        .unwrap();
    let response = download_response(
        Download {
            info: info(),
            range: None,
            payload: Some(Payload::Disk(write_only)),
            range_checksum: None,
        },
        None,
    )
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["content-length"], "4");
    assert!(to_bytes(response.into_body(), 4).await.is_err());
}

#[tokio::test]
async fn failed_copy_status_and_explicit_tier_agree_in_headers_and_listing_xml() {
    let mut info = info();
    info.kind = BlobKind::Page {
        sequence: 7,
        sealed: false,
    };
    info.length = ContentLength(512);
    info.tier = Some((AccessTier::P4, 1));
    let description = "upstream & retry <denied>";
    info.copy = Some(CopyInfo {
        id: "synthetic-copy".into(),
        source: "https://source.invalid/blob?x=1&y=2".into(),
        completed: 1,
        state: CopyState::pending(0, 512).ended(CopyStatus::Failed, description),
    });
    let mut headers = HeaderMap::new();
    blob_headers(&mut headers, &info, None).unwrap();
    assert_eq!(headers["x-ms-copy-status"], "failed");
    assert_eq!(headers["x-ms-copy-status-description"], description);
    assert_eq!(headers["x-ms-copy-progress"], "0/512");
    assert_eq!(headers["x-ms-copy-completion-time"], http_date(1).unwrap());
    assert_eq!(headers["x-ms-access-tier"], "P4");
    assert_eq!(
        headers["x-ms-access-tier-change-time"],
        http_date(1).unwrap()
    );
    assert_eq!(headers["x-ms-blob-sequence-number"], "7");
    assert!(!headers.contains_key("x-ms-blob-sealed"));
    let mut xml = Xml::root("Blob", &[]);
    blob_properties(&mut xml, &info, true, false, false, &[]).unwrap();
    let body = to_bytes(xml.finish("Blob", StatusCode::OK).into_body(), 8192)
        .await
        .unwrap();
    let root = xml_tree::parse(&body).unwrap();
    let properties = root.child("Properties").unwrap();
    assert_eq!(properties.text_of("BlobType"), Some("PageBlob"));
    assert_eq!(properties.text_of("AccessTier"), Some("P4"));
    assert_eq!(properties.text_of("x-ms-blob-sequence-number"), Some("7"));
    assert!(properties.child("Sealed").is_none());
    assert_eq!(properties.text_of("CopyStatus"), Some("failed"));
    assert_eq!(
        properties.text_of("CopyStatusDescription"),
        Some(description)
    );
    assert_eq!(
        properties.text_of("CopySource"),
        Some("https://source.invalid/blob?x=1&y=2")
    );
}

#[tokio::test]
async fn an_uncommitted_hns_blob_has_no_committed_creation_or_copy_properties() {
    let mut info = info();
    info.uncommitted = true;
    let mut xml = Xml::root("Blob", &[]);
    blob_properties(&mut xml, &info, true, false, true, &[]).unwrap();
    let body = to_bytes(xml.finish("Blob", StatusCode::OK).into_body(), 8192)
        .await
        .unwrap();
    let root = xml_tree::parse(&body).unwrap();
    let properties = root.child("Properties").unwrap();
    assert_eq!(properties.text_of("ResourceType"), Some("file"));
    assert_eq!(properties.text_of("Content-Length"), Some("0"));
    assert_eq!(properties.text_of("BlobType"), Some("BlockBlob"));
    for name in [
        "Creation-Time",
        "Last-Modified",
        "CopyStatus",
        "ServerEncrypted",
    ] {
        assert!(properties.child(name).is_none(), "{name}");
    }
}

#[tokio::test]
async fn acl_response_serializes_only_the_policy_fields_present() {
    let response = acl_response(
        info().entity,
        PublicAccess::Blob,
        &[SignedIdentifier {
            id: "policy<&".into(),
            start: Some("2025-01-01T00:00:00Z".into()),
            expiry: Some("2026-01-01T00:00:00Z".into()),
            permission: None,
        }],
    )
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["x-ms-blob-public-access"], "blob");
    let body = to_bytes(response.into_body(), 8192).await.unwrap();
    let root = xml_tree::parse(&body).unwrap();
    let identifier = root.child("SignedIdentifier").unwrap();
    assert_eq!(identifier.text_of("Id"), Some("policy<&"));
    let policy = identifier.child("AccessPolicy").unwrap();
    assert_eq!(policy.text_of("Start"), Some("2025-01-01T00:00:00Z"));
    assert_eq!(policy.text_of("Expiry"), Some("2026-01-01T00:00:00Z"));
    assert!(policy.child("Permission").is_none());
}
