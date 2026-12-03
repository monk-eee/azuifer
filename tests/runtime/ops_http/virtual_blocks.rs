use super::{
    Server,
    admin_reset::{ACCOUNT, send_signed},
    client,
};
use crate::common::{http::Reply, server};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use md5::{Digest as _, Md5};

const FILE: &str = "/devstoreaccount1/box1/data";
const MOVED: &str = "/devstoreaccount1/box1/moved";

fn request(
    server: &Server,
    service: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Reply {
    send_signed(server, service, method, path, headers, None, body.to_vec()).into()
}

fn admin(server: &Server, method: &str, path: &str) -> Reply {
    client()
        .request(
            method.parse().unwrap(),
            format!("{}{path}", server.url("admin")),
        )
        .send()
        .unwrap()
        .into()
}

#[test]
fn virtual_blocks_support_dfs_ranges_rename_checkpoint_restore_and_seed_export() {
    let directory = tempfile::tempdir().unwrap();
    let state = directory.path().join("state");
    let start = || {
        Server::start(
            &[
                "--location",
                state.to_str().unwrap(),
                "--hns-accounts",
                ACCOUNT,
                "--admin-checkpoints",
            ],
            &[],
        )
    };
    let mut instance = start();
    request(
        &instance,
        "blob",
        "PUT",
        "/devstoreaccount1/box1?restype=container",
        &[],
        b"",
    )
    .expect(201);
    for (id, body) in [
        ("YQ==", b"first".as_slice()),
        ("Yg==", b"second".as_slice()),
    ] {
        request(
            &instance,
            "blob",
            "PUT",
            &format!("{FILE}?comp=block&blockid={id}"),
            &[],
            body,
        )
        .expect(201);
    }
    let committed = request(
        &instance,
        "blob",
        "PUT",
        &format!("{FILE}?comp=blocklist"),
        &[],
        b"<BlockList><Latest>Yg==</Latest><Latest>YQ==</Latest><Latest>Yg==</Latest></BlockList>",
    )
    .expect(201);
    let etag = committed.header("etag").to_owned();
    let mut hasher = azuifer_core::checksum::Hasher::new();
    hasher.update(b"ndfirstse");
    let crc64 = hasher.finish(None).unwrap().crc64_text();
    for (checksum, header) in [
        ("x-ms-range-get-content-md5", "content-md5"),
        ("x-ms-range-get-content-crc64", "x-ms-content-crc64"),
    ] {
        for service in ["blob", "dfs"] {
            let range = request(
                &instance,
                service,
                "GET",
                FILE,
                &[("x-ms-range", "bytes=4-12"), (checksum, "true")],
                b"",
            )
            .expect(206);
            assert_eq!(range.header("etag"), etag);
            assert_eq!(range.body, b"ndfirstse");
            let expected = if header == "content-md5" {
                STANDARD.encode(Md5::digest(b"ndfirstse"))
            } else {
                crc64.clone()
            };
            assert_eq!(range.header(header), expected);
        }
    }
    request(
        &instance,
        "blob",
        "PUT",
        "/devstoreaccount1?restype=service&comp=properties",
        &[("content-type", "application/xml")],
        b"<StorageServiceProperties><DeleteRetentionPolicy><Enabled>true</Enabled><Days>7</Days></DeleteRetentionPolicy></StorageServiceProperties>",
    )
    .expect(202);
    let deleted = request(&instance, "dfs", "DELETE", FILE, &[], b"").expect(200);
    let source = format!("?deletionid={}", deleted.header("x-ms-deletion-id"));
    let listed = request(
        &instance,
        "blob",
        "GET",
        "/devstoreaccount1/box1?restype=container&comp=list&showonly=deleted",
        &[],
        b"",
    )
    .expect(200)
    .text();
    let mut hasher = azuifer_core::checksum::Hasher::new();
    hasher.update(b"secondfirstsecond");
    let crc64 = hasher.finish(None).unwrap().crc64_text();
    assert!(
        listed.contains(&format!("<Content-CRC64>{crc64}</Content-CRC64>")),
        "{listed}"
    );
    assert!(
        listed.contains("<Content-Length>17</Content-Length>"),
        "{listed}"
    );
    drop(instance);
    instance = start();
    request(
        &instance,
        "blob",
        "PUT",
        &format!("{FILE}?comp=undelete"),
        &[("x-ms-undelete-source", &source)],
        b"",
    )
    .expect(200);
    let etag = request(&instance, "blob", "HEAD", FILE, &[], b"")
        .expect(200)
        .header("etag")
        .to_owned();
    admin(&instance, "POST", "/_admin/checkpoints/virtual").expect(201);
    request(
        &instance,
        "dfs",
        "PATCH",
        &format!("{FILE}?action=append&position=17"),
        &[],
        b"tail",
    )
    .expect(202);
    request(
        &instance,
        "dfs",
        "PATCH",
        &format!("{FILE}?action=flush&position=21"),
        &[],
        b"",
    )
    .expect(200);
    assert_eq!(
        request(&instance, "blob", "GET", FILE, &[], b"")
            .expect(200)
            .body,
        b"secondfirstsecondtail"
    );
    request(
        &instance,
        "dfs",
        "PUT",
        MOVED,
        &[("x-ms-rename-source", "/box1/data")],
        b"",
    )
    .expect(201);
    let listed = request(
        &instance,
        "blob",
        "GET",
        "/devstoreaccount1/box1?restype=container&comp=list",
        &[],
        b"",
    )
    .expect(200)
    .text();
    assert!(listed.contains("<Name>moved</Name>"), "{listed}");
    assert!(!listed.contains("<Name>data</Name>"), "{listed}");
    admin(&instance, "POST", "/_admin/checkpoints/virtual/restore").expect(204);
    for service in ["blob", "dfs"] {
        let restored = request(&instance, service, "GET", FILE, &[], b"").expect(200);
        assert_eq!(restored.header("etag"), etag);
        assert_eq!(restored.body, b"secondfirstsecond");
        request(&instance, service, "HEAD", MOVED, &[], b"").expect(404);
    }
    drop(instance);

    let bundle = directory.path().join("bundle");
    let output = server::command(&[])
        .arg("--location")
        .arg(&state)
        .args(["--hns-accounts", ACCOUNT, "seed", "export", "--out"])
        .arg(&bundle)
        .arg("--include-keys")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let config = bundle.join("azuifer.toml");
    let fresh = directory.path().join("fresh");
    let imported = Server::start(
        &[
            "--location",
            fresh.to_str().unwrap(),
            "--config",
            config.to_str().unwrap(),
        ],
        &[],
    );
    for service in ["blob", "dfs"] {
        assert_eq!(
            request(&imported, service, "GET", FILE, &[], b"")
                .expect(200)
                .body,
            b"secondfirstsecond"
        );
    }
}
