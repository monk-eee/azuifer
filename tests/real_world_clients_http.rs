//! Wire patterns of real third-party clients against a real server, for people moving from
//! Azurite: Azure Storage Explorer, browser apps that send `x-ms-useragent`, `adlfs` and Rclone.
//! Each test is one client session, so a regression reads as "this tool stopped working".

mod common;

use crate::common::{
    clients::{ACCOUNT, Auth, Expect as _, KEY, Node, VERSION},
    sas,
    signing::SharedKey,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use reqwest::{Method, blocking::Response};

const EXPLORER: &str = "Azure-Storage-Explorer/1.34.0 azsdk-js-storage-blob/12.17.0";
const EXPIRY: &str = "2099-01-01T00:00:00Z";

fn flat() -> Node {
    Node::binary("blob", None, &[], 20)
}

fn lake() -> Node {
    Node::binary("blob,dfs", None, &["--hns-accounts", ACCOUNT], 20)
}

fn blob(
    node: &Node,
    method: Method,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Response {
    node.blob_client().request(method, path, headers, body)
}

fn names(listing: &str, element: &str) -> Vec<String> {
    let open = format!("<{element}><Name>");
    listing
        .split(&open)
        .skip(1)
        .map(|rest| rest.split("</Name>").next().unwrap().to_owned())
        .collect()
}

#[test]
fn storage_explorer_connects_and_lists_containers_with_metadata_and_deleted() {
    let node = flat();
    let explorer = [("x-ms-useragent", EXPLORER)];
    for (container, owner) in [("photos", "ana"), ("reports", "bo")] {
        let metadata = [("x-ms-meta-owner", owner), ("x-ms-useragent", EXPLORER)];
        blob(
            &node,
            Method::PUT,
            &format!("/{ACCOUNT}/{container}?restype=container"),
            &metadata,
            b"",
        )
        .expect(201);
    }

    let account = blob(
        &node,
        Method::GET,
        "/testaccount?restype=account&comp=properties",
        &explorer,
        b"",
    )
    .expect(200);
    for header in ["x-ms-sku-name", "x-ms-account-kind", "x-ms-request-id"] {
        assert!(account.headers().contains_key(header), "{header}");
    }
    let service = blob(
        &node,
        Method::GET,
        "/testaccount?restype=service&comp=properties",
        &explorer,
        b"",
    )
    .expect(200);
    assert!(
        service
            .text()
            .unwrap()
            .contains("<StorageServiceProperties>")
    );

    // Explorer's refresh: one page of containers with their metadata and soft-deleted ones.
    let listing = blob(
        &node,
        Method::GET,
        "/testaccount?comp=list&include=metadata,deleted&maxresults=1",
        &explorer,
        b"",
    )
    .expect(200)
    .text()
    .unwrap();
    assert_eq!(names(&listing, "Container"), ["photos"]);
    assert!(listing.contains("<owner>ana</owner>"), "{listing}");
    let marker = listing
        .split_once("<NextMarker>")
        .and_then(|(_, rest)| rest.split_once("</NextMarker>"))
        .map(|(marker, _)| marker.to_owned())
        .filter(|marker| !marker.is_empty())
        .expect("a second page");
    let next = blob(
        &node,
        Method::GET,
        &format!("/testaccount?comp=list&include=metadata,deleted&maxresults=1&marker={marker}"),
        &explorer,
        b"",
    )
    .expect(200)
    .text()
    .unwrap();
    assert_eq!(names(&next, "Container"), ["reports"]);

    // Deleting a container hides it from the live listing; Explorer's "show deleted" asks again.
    blob(
        &node,
        Method::DELETE,
        "/testaccount/reports?restype=container",
        &explorer,
        b"",
    )
    .expect(202);
    let after = blob(
        &node,
        Method::GET,
        "/testaccount?comp=list&include=metadata,deleted",
        &explorer,
        b"",
    )
    .expect(200)
    .text()
    .unwrap();
    assert!(names(&after, "Container").contains(&"photos".to_owned()));
}

#[test]
fn a_browser_app_preflights_then_uploads_with_a_sas_and_the_sdk_user_agent() {
    let node = flat();
    let origin = "https://app.test";
    let rules = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?><StorageServiceProperties><Cors><CorsRule>\
         <AllowedOrigins>{origin}</AllowedOrigins><AllowedMethods>GET,PUT,OPTIONS</AllowedMethods>\
         <MaxAgeInSeconds>60</MaxAgeInSeconds><ExposedHeaders>etag,x-ms-request-id</ExposedHeaders>\
         <AllowedHeaders>x-ms-*,content-type</AllowedHeaders></CorsRule></Cors></StorageServiceProperties>"
    );
    blob(
        &node,
        Method::PUT,
        "/testaccount?restype=service&comp=properties",
        &[],
        rules.as_bytes(),
    )
    .expect(202);
    blob(
        &node,
        Method::PUT,
        "/testaccount/site?restype=container",
        &[],
        b"",
    )
    .expect(201);

    let sas = sas::account_query(
        SharedKey(ACCOUNT, &KEY),
        VERSION,
        "rwdlac",
        "b",
        "sco",
        EXPIRY,
    );
    let target = format!("/testaccount/site/app.js?{sas}");
    // The preflight names the telemetry header the browser SDK adds to every request.
    let preflight = node
        .blob_client()
        .raw(
            Method::OPTIONS,
            &target,
            &[
                ("origin", origin),
                ("access-control-request-method", "PUT"),
                (
                    "access-control-request-headers",
                    "x-ms-useragent,x-ms-blob-type,x-ms-version,content-type",
                ),
            ],
            b"",
        )
        .expect(200);
    assert_eq!(preflight.headers()["access-control-allow-origin"], origin);

    let upload = node
        .blob_client()
        .raw(
            Method::PUT,
            &target,
            &[
                ("origin", origin),
                ("x-ms-useragent", "azsdk-js-storage-blob/12.17.0 (browser)"),
                ("x-ms-blob-type", "BlockBlob"),
                ("x-ms-version", VERSION),
                ("content-type", "text/javascript"),
            ],
            b"console.log(1)",
        )
        .expect(201);
    assert_eq!(upload.headers()["access-control-allow-origin"], origin);

    let read = node
        .blob_client()
        .raw(
            Method::GET,
            &target,
            &[("origin", origin), ("x-ms-useragent", "azsdk-js (browser)")],
            b"",
        )
        .expect(200);
    assert_eq!(read.headers()["content-type"], "text/javascript");
    assert_eq!(read.text().unwrap(), "console.log(1)");

    // A header the server does not know is still refused, even beside the browser's own.
    node.blob_client()
        .raw(
            Method::GET,
            &target,
            &[("x-ms-useragent", "azsdk-js"), ("x-ms-unknown-custom", "1")],
            b"",
        )
        .expect_error(501, "NotImplemented");
}

#[test]
fn a_file_manager_browses_virtual_directories_with_a_delimiter() {
    let node = flat();
    blob(
        &node,
        Method::PUT,
        "/testaccount/drive?restype=container",
        &[],
        b"",
    )
    .expect(201);
    for name in [
        "photos/2024/a.jpg",
        "photos/2024/b.jpg",
        "photos/readme.txt",
        "root.txt",
    ] {
        node.blob_client()
            .put(&format!("/testaccount/drive/{name}"), &[], name.as_bytes())
            .expect(201);
    }
    let list = |query: &str| {
        blob(
            &node,
            Method::GET,
            &format!("/testaccount/drive?restype=container&comp=list&{query}"),
            &[],
            b"",
        )
        .expect(200)
        .text()
        .unwrap()
    };

    let root = list("delimiter=%2F");
    assert_eq!(names(&root, "BlobPrefix"), ["photos/"]);
    assert_eq!(names(&root, "Blob"), ["root.txt"]);

    let photos = list("delimiter=%2F&prefix=photos%2F");
    assert_eq!(names(&photos, "BlobPrefix"), ["photos/2024/"]);
    assert_eq!(names(&photos, "Blob"), ["photos/readme.txt"]);

    let year = list("delimiter=%2F&prefix=photos%2F2024%2F");
    assert!(names(&year, "BlobPrefix").is_empty());
    assert_eq!(
        names(&year, "Blob"),
        ["photos/2024/a.jpg", "photos/2024/b.jpg"]
    );
}

#[test]
fn shared_access_links_open_one_blob_or_browse_a_whole_container() {
    let node = flat();
    blob(
        &node,
        Method::PUT,
        "/testaccount/share?restype=container",
        &[],
        b"",
    )
    .expect(201);
    node.blob_client()
        .put("/testaccount/share/a.txt", &[], b"alpha")
        .expect(201);
    node.blob_client()
        .put("/testaccount/share/b.txt", &[], b"beta")
        .expect(201);

    let account = sas::account_query(SharedKey(ACCOUNT, &KEY), VERSION, "rl", "b", "sco", EXPIRY);
    let anonymous = |path: &str| node.blob_client().raw(Method::GET, path, &[], b"");
    let containers = anonymous(&format!("/testaccount?comp=list&{account}"))
        .expect(200)
        .text()
        .unwrap();
    assert_eq!(names(&containers, "Container"), ["share"]);
    assert_eq!(
        anonymous(&format!("/testaccount/share/a.txt?{account}"))
            .expect(200)
            .text()
            .unwrap(),
        "alpha"
    );
    // Read and list only: the same link cannot write.
    node.blob_client()
        .raw(
            Method::PUT,
            &format!("/testaccount/share/c.txt?{account}"),
            &[("x-ms-blob-type", "BlockBlob")],
            b"x",
        )
        .expect_error(403, "AuthorizationPermissionMismatch");

    // A container link lists the container and reads its blobs, and names nothing else.
    let (_, canonical) = sas::blob_resource(ACCOUNT, "share", None);
    let fields = [("sv", VERSION), ("sr", "c"), ("sp", "rl"), ("se", EXPIRY)];
    let service = sas::query(&sas::service_sas(
        sas::Service::Blob { selector: "" },
        &canonical,
        &KEY,
        &fields,
    ));
    let listing = anonymous(&format!(
        "/testaccount/share?restype=container&comp=list&{service}"
    ))
    .expect(200)
    .text()
    .unwrap();
    assert_eq!(names(&listing, "Blob"), ["a.txt", "b.txt"]);
    anonymous(&format!("/testaccount?comp=list&{service}")).expect(403);
}

#[test]
fn adlfs_and_rclone_create_append_flush_rename_and_list_a_data_lake_tree() {
    let node = lake();
    let dfs = |method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]| {
        node.dfs_client()
            .send(method, path, headers, body, &Auth::Key)
    };
    dfs("PUT", "/testaccount/lake?resource=filesystem", &[], b"").expect(201);
    dfs("PUT", "/testaccount/lake/raw?resource=directory", &[], b"").expect(201);

    // The Hadoop-style write: create, append at a position, then flush at the final length.
    dfs(
        "PUT",
        "/testaccount/lake/raw/events.csv?resource=file",
        &[],
        b"",
    )
    .expect(201);
    dfs(
        "PATCH",
        "/testaccount/lake/raw/events.csv?action=append&position=0",
        &[],
        b"id,name\n",
    )
    .expect(202);
    dfs(
        "PATCH",
        "/testaccount/lake/raw/events.csv?action=append&position=8",
        &[],
        b"1,ada\n",
    )
    .expect(202);
    dfs(
        "PATCH",
        "/testaccount/lake/raw/events.csv?action=flush&position=14",
        &[],
        b"",
    )
    .expect(200);

    let paths = |query: &str| {
        let body = dfs(
            "GET",
            &format!("/testaccount/lake?resource=filesystem&{query}"),
            &[],
            b"",
        )
        .expect(200)
        .text()
        .unwrap();
        let listing: serde_json::Value = serde_json::from_str(&body).unwrap();
        listing["paths"]
            .as_array()
            .unwrap()
            .iter()
            .map(|path| path["name"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(paths("recursive=false"), ["raw"]);
    assert_eq!(paths("recursive=true"), ["raw", "raw/events.csv"]);

    // An atomic rename moves the directory with its file; the old name is gone.
    dfs(
        "PUT",
        "/testaccount/lake/curated",
        &[("x-ms-rename-source", "/lake/raw")],
        b"",
    )
    .expect(201);
    assert_eq!(paths("recursive=true"), ["curated", "curated/events.csv"]);
    dfs("HEAD", "/testaccount/lake/raw/events.csv", &[], b"").expect(404);
    let read = dfs("GET", "/testaccount/lake/curated/events.csv", &[], b"").expect(200);
    assert_eq!(read.text().unwrap(), "id,name\n1,ada\n");

    // Rclone and AzCopy then see the same tree through the Blob endpoint, folder marker included.
    let blob_list = blob(
        &node,
        Method::GET,
        "/testaccount/lake?restype=container&comp=list&delimiter=%2F",
        &[],
        b"",
    )
    .expect(200)
    .text()
    .unwrap();
    assert_eq!(names(&blob_list, "BlobPrefix"), ["curated/"]);
}

#[test]
fn rclone_uploads_a_large_file_as_blocks_and_reads_back_ranges() {
    let node = flat();
    blob(
        &node,
        Method::PUT,
        "/testaccount/backup?restype=container",
        &[],
        b"",
    )
    .expect(201);
    let path = "/testaccount/backup/archive.bin";
    let chunks: [&[u8]; 3] = [b"AAAAAAAA", b"BBBBBBBB", b"CC"];
    let ids: Vec<String> = (0..chunks.len())
        .map(|index| STANDARD.encode(format!("block-{index:06}")))
        .collect();

    // Parts go up in any order; only the committed list decides the content.
    for index in [2, 0, 1] {
        let encoded = ids[index].replace('+', "%2B").replace('=', "%3D");
        blob(
            &node,
            Method::PUT,
            &format!("{path}?comp=block&blockid={encoded}"),
            &[],
            chunks[index],
        )
        .expect(201);
    }

    let list: String = ids
        .iter()
        .map(|id| format!("<Latest>{id}</Latest>"))
        .collect();
    let body = format!("<?xml version=\"1.0\" encoding=\"utf-8\"?><BlockList>{list}</BlockList>");
    let commit = blob(
        &node,
        Method::PUT,
        &format!("{path}?comp=blocklist"),
        &[("content-type", "application/xml")],
        body.as_bytes(),
    )
    .expect(201);
    assert!(commit.headers().contains_key("etag"));

    let whole = blob(&node, Method::GET, path, &[], b"").expect(200);
    assert_eq!(whole.headers()["content-length"], "18");
    assert_eq!(whole.text().unwrap(), "AAAAAAAABBBBBBBBCC");
    let part = blob(&node, Method::GET, path, &[("range", "bytes=6-9")], b"").expect(206);
    assert_eq!(part.headers()["content-range"], "bytes 6-9/18");
    assert_eq!(part.text().unwrap(), "AABB");
    let committed = blob(
        &node,
        Method::GET,
        &format!("{path}?comp=blocklist&blocklisttype=committed"),
        &[],
        b"",
    )
    .expect(200)
    .text()
    .unwrap();
    assert_eq!(committed.matches("<Block><Name>").count(), 3);
}
