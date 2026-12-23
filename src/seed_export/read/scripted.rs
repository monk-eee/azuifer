//! The readers against a scripted service, for answers a healthy instance never gives.

use super::*;
use axum::{Router, http::Uri};
use std::sync::Arc;

type Reply = (u16, Vec<(&'static str, String)>, Vec<u8>);

fn ok(body: impl Into<Vec<u8>>) -> Reply {
    (200, Vec::new(), body.into())
}

async fn scripted(script: impl Fn(&str, &str) -> Reply + Send + Sync + 'static) -> Client {
    let script = Arc::new(script);
    let app = Router::new().fallback(move |uri: Uri| {
        let script = script.clone();
        async move {
            let (status, headers, body) = script(uri.path(), uri.query().unwrap_or(""));
            let mut response = axum::response::Response::builder().status(status);
            for (name, value) in headers {
                response = response.header(name, value);
            }
            response
                .body(axum::body::Body::from(body))
                .unwrap_or_default()
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });
    Client::new(base.clone(), base.clone(), base.clone(), base).unwrap()
}

fn blob_entry(name: &str, kind: &str, length: &str, extra: &str, metadata: &str) -> String {
    format!(
        "<Blob><Name>{name}</Name><Properties><BlobType>{kind}</BlobType>\
         <Content-Length>{length}</Content-Length><Content-Type>text/plain</Content-Type>{extra}\
         </Properties><Metadata>{metadata}</Metadata>\
         <Tags><TagSet><Tag><Key>team</Key><Value>blue</Value></Tag></TagSet></Tags></Blob>"
    )
}

fn listing(group: &str, entries: &str, next: &str) -> String {
    format!(
        "<EnumerationResults><{group}>{entries}</{group}><NextMarker>{next}</NextMarker>\
         </EnumerationResults>"
    )
}

#[tokio::test]
async fn containers_page_and_skip_blobs_that_cannot_be_fixtures() {
    let client = scripted(|path, query| match path {
        "/acct" if query.contains("marker=more") => ok(listing(
            "Containers",
            "<Container><Name>second</Name></Container>",
            "",
        )),
        "/acct" => ok(listing(
            "Containers",
            "<Container><Name>first</Name><Properties><PublicAccess>blob</PublicAccess>\
             </Properties><Metadata><env>dev</env></Metadata></Container>",
            "more",
        )),
        "/acct/first" => ok(listing(
            "Blobs",
            &[
                blob_entry(
                    "folder",
                    "BlockBlob",
                    "0",
                    "",
                    "<hdi_isfolder>true</hdi_isfolder>",
                ),
                blob_entry("page", "PageBlob", "512", "", ""),
                blob_entry(
                    "secret",
                    "BlockBlob",
                    "3",
                    "<CustomerProvidedKeySha256>abc</CustomerProvidedKeySha256>",
                    "",
                ),
                blob_entry("huge", "BlockBlob", "5242880", "", ""),
                blob_entry("garbled", "BlockBlob", "many", "", ""),
                blob_entry("kept", "BlockBlob", "3", "", "<owner>me</owner>"),
            ]
            .concat(),
            "",
        )),
        "/acct/first/kept" => ok("abc"),
        "/acct/second" => ok(listing("Blobs", "", "")),
        other => panic!("unexpected request {other}"),
    })
    .await;
    let mut budget = Budget::new(4096);
    let found = containers(&client, "acct", &mut budget).await.unwrap();
    assert_eq!(found.len(), 2);
    assert_eq!(found[0].public_access.as_deref(), Some("blob"));
    assert_eq!(found[0].metadata["env"], "dev");
    assert!(found[1].public_access.is_none() && found[1].blobs.is_empty());
    let [kept] = found[0].blobs.as_slice() else {
        panic!("only the plain block blob is a fixture");
    };
    assert_eq!(kept.bytes, b"abc");
    assert_eq!(
        (kept.content_type.as_str(), kept.metadata["owner"].as_str()),
        ("text/plain", "me")
    );
    assert_eq!(kept.tags["team"], "blue");
    let skipped = budget.skipped.join("\n");
    for why in [
        "not a block blob",
        "customer-provided key",
        "does not fit in the memory",
    ] {
        assert!(skipped.contains(why), "{why}: {skipped}");
    }
    assert_eq!(
        budget.skipped.len(),
        4,
        "the folder marker is silent: {skipped}"
    );
}

#[tokio::test]
async fn a_failing_service_stops_the_export_and_names_the_error_code() {
    let client = scripted(|path, _| match path {
        "/acct" => ok(listing(
            "Containers",
            "<Container><Name>c</Name></Container>",
            "",
        )),
        _ => (
            503,
            vec![("x-ms-error-code", "ServerBusy".into())],
            Vec::new(),
        ),
    })
    .await;
    let error = containers(&client, "acct", &mut Budget::new(4096))
        .await
        .err()
        .unwrap();
    let text = format!("{error:#}");
    assert!(
        text.contains("503") && text.contains("ServerBusy"),
        "{text}"
    );

    let invalid = scripted(|_, _| ok("<not-closed")).await;
    let error = containers(&invalid, "acct", &mut Budget::new(4096))
        .await
        .err()
        .unwrap();
    assert!(error.to_string().contains("invalid XML"), "{error:#}");
}

#[tokio::test]
async fn queues_report_a_truncated_peek_and_refuse_an_unreadable_expiry() {
    let message = |expires: &str| {
        format!(
            "<QueueMessage><MessageText>hi</MessageText><ExpirationTime>{expires}</ExpirationTime>\
             </QueueMessage>"
        )
    };
    let forever = "Fri, 31 Dec 9999 23:59:59 GMT";
    let client = scripted(move |path, _| match path {
        "/acct" => ok(listing(
            "Queues",
            "<Queue><Name>full</Name><Metadata><a>b</a></Metadata></Queue>\
             <Queue><Name>short</Name></Queue>",
            "",
        )),
        "/acct/full/messages" => ok(format!(
            "<QueueMessagesList>{}</QueueMessagesList>",
            message(forever).repeat(32)
        )),
        "/acct/short/messages" => ok(format!(
            "<QueueMessagesList>{}</QueueMessagesList>",
            message(forever)
        )),
        other => panic!("unexpected request {other}"),
    })
    .await;
    let mut budget = Budget::new(4096);
    let found = queues(&client, "acct", &mut budget).await.unwrap();
    assert_eq!(found[0].messages.len(), 32);
    assert_eq!(found[0].messages[0].ttl_seconds, -1);
    assert_eq!(found[1].messages.len(), 1);
    assert_eq!(budget.skipped.len(), 1, "{:?}", budget.skipped);
    assert!(budget.skipped[0].contains("queue acct/full"));

    let bad = scripted(move |path, _| match path {
        "/acct" => ok(listing("Queues", "<Queue><Name>q</Name></Queue>", "")),
        _ => ok(format!(
            "<QueueMessagesList>{}</QueueMessagesList>",
            message("someday")
        )),
    })
    .await;
    let error = queues(&bad, "acct", &mut Budget::new(4096))
        .await
        .err()
        .unwrap();
    assert!(format!("{error:#}").contains("ExpirationTime"), "{error:#}");
}

#[tokio::test]
async fn tables_follow_both_continuation_tokens_and_drop_generated_properties() {
    let client = scripted(|path, query| match path {
        "/acct/Tables" if query.contains("NextTableName=b") => {
            ok(r#"{"value":[{"TableName":"b"},{"Other":1}]}"#)
        }
        "/acct/Tables" => (
            200,
            vec![("x-ms-continuation-NextTableName", "b".into())],
            br#"{"value":[{"TableName":"a"}]}"#.to_vec(),
        ),
        "/acct/a()" if query.contains("NextRowKey=r1") => ok(
            r#"{"value":[{"PartitionKey":"p","RowKey":"r2","Timestamp":"t","odata.etag":"e"}]}"#,
        ),
        "/acct/a()" => (
            200,
            vec![
                ("x-ms-continuation-NextPartitionKey", "p".into()),
                ("x-ms-continuation-NextRowKey", "r1".into()),
            ],
            br#"{"value":[{"PartitionKey":"p","RowKey":"r1","Count":1,"Count@odata.type":"Edm.Int64"}]}"#
                .to_vec(),
        ),
        "/acct/b()" => ok(r#"{"value":[]}"#),
        other => panic!("unexpected request {other}"),
    })
    .await;
    let found = tables(&client, "acct").await.unwrap();
    assert_eq!(
        found.iter().map(|t| t.name.as_str()).collect::<Vec<_>>(),
        ["a", "b"]
    );
    assert_eq!(found[0].entities.len(), 2);
    assert!(found[0].entities[0].contains("Count@odata.type"));
    assert!(!found[0].entities[1].contains("Timestamp") && !found[0].entities[1].contains("etag"));
    assert!(found[1].entities.is_empty());
}

#[tokio::test]
async fn a_malformed_table_answer_is_an_error_not_an_empty_table() {
    let broken_list = scripted(|_, _| ok("not json")).await;
    let error = tables(&broken_list, "acct").await.err().unwrap();
    assert!(
        format!("{error:#}").contains("invalid table list"),
        "{error:#}"
    );

    let broken_entities = scripted(|path, _| match path {
        "/acct/Tables" => ok(r#"{"value":[{"TableName":"t"}]}"#),
        _ => ok("<html>"),
    })
    .await;
    let error = tables(&broken_entities, "acct").await.err().unwrap();
    assert!(
        format!("{error:#}").contains("invalid entity page"),
        "{error:#}"
    );

    let not_object = scripted(|path, _| match path {
        "/acct/Tables" => ok(r#"{"value":[{"TableName":"t"}]}"#),
        _ => ok(r#"{"value":[7]}"#),
    })
    .await;
    let error = tables(&not_object, "acct").await.err().unwrap();
    assert!(error.to_string().contains("non-object entity"), "{error:#}");
}

#[tokio::test]
async fn shares_skip_nfs_walk_directories_and_read_headers_as_metadata() {
    let entry = |name: &str, length: &str| {
        format!(
            "<File><Name>{name}</Name><Properties><Content-Length>{length}</Content-Length>\
             </Properties></File>"
        )
    };
    let client = scripted(move |path, _| match path {
        "/acct" => ok(listing(
            "Shares",
            "<Share><Name>posix</Name><Properties><EnabledProtocols>NFS</EnabledProtocols>\
             </Properties></Share>\
             <Share><Name>docs</Name><Properties><Quota>0</Quota></Properties>\
             <Metadata><k>v</k></Metadata></Share>",
            "",
        )),
        "/acct/docs" => ok(format!(
            "<EnumerationResults><Entries><Directory><Name>sub</Name></Directory>{}{}</Entries>\
             </EnumerationResults>",
            entry("top.txt", "2"),
            entry("bad.txt", "unknown"),
        )),
        "/acct/docs/sub" => ok(format!(
            "<EnumerationResults><Entries>{}</Entries></EnumerationResults>",
            entry("deep.txt", "4")
        )),
        "/acct/docs/top.txt" => (200, vec![("x-ms-meta-owner", "me".into())], b"hi".to_vec()),
        "/acct/docs/sub/deep.txt" => (
            200,
            vec![("content-type", "text/csv".into())],
            b"deep".to_vec(),
        ),
        other => panic!("unexpected request {other}"),
    })
    .await;
    let mut budget = Budget::new(4096);
    let found = shares(&client, "acct", &mut budget).await.unwrap();
    let [posix, docs] = found.as_slice() else {
        panic!("two shares");
    };
    assert!(posix.nfs && posix.files.is_empty());
    assert!(
        !docs.nfs && docs.quota_gib.is_none(),
        "a zero quota is no quota"
    );
    assert_eq!(docs.metadata["k"], "v");
    let paths: Vec<_> = docs.files.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(paths, ["sub/deep.txt", "top.txt"]);
    assert_eq!(docs.files[0].content_type, "text/csv");
    assert_eq!(docs.files[1].content_type, "application/octet-stream");
    assert_eq!(docs.files[1].metadata["owner"], "me");
    let skipped = budget.skipped.join("\n");
    assert!(skipped.contains("NFS files are not exported"), "{skipped}");
    assert!(
        skipped.contains("file acct/docs/bad.txt"),
        "unknown length: {skipped}"
    );
}
