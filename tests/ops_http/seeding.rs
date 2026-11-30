//! Declarative startup resource seeding from `azuifer.toml` (ADR-0062):
//! verifies fresh startup seeding across all five services (Blob, DFS on HNS, Queue, Table,
//! FileREST SMB & NFS), strict idempotency preserving persisted data and runtime metadata across
//! restarts, and clean `--services` subset skipping.

use super::accounts::{Signer, key, write_config};
use super::*;
use reqwest::Method;

fn seed_toml(acct_key: &str) -> String {
    format!(
        r#"
[[accounts]]
name = "seedacct"
keys = ["{acct_key}"]
hns = true
containers = [
  "uploads",
  "$web",
  {{ name = "public", public_access = "blob", metadata = {{ env = "dev", team = "core" }} }},
]
queues = [
  {{ name = "jobs", metadata = {{ tier = "fast" }} }},
]
tables = ["Users", "Orders"]
shares = [
  {{ name = "docs", quota_gib = 10, protocol = "SMB", metadata = {{ team = "eng" }} }},
  {{ name = "posix", quota_gib = 50, protocol = "NFS" }},
]
"#
    )
}

#[test]
fn startup_seeding_creates_all_resources_and_is_idempotent_across_persistent_restarts() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let data_arg = data.to_str().unwrap();
    let k = key(7);
    let cfg = write_config(dir.path(), "seed.toml", &seed_toml(&k));

    // --- First start: verify all seeded resources exist immediately on startup ---
    {
        let server = Server::start(&["--config", &cfg, "--location", data_arg], &[]);
        let signer = Signer::new(&server);
        let acct = ("seedacct", k.as_str());

        // 1. Blob containers (names, metadata, public_access = "blob").
        let list = signer.send(
            "blob",
            acct,
            Method::GET,
            "?comp=list&include=metadata",
            &[],
            b"",
        );
        assert_eq!(list.status(), 200);
        let list_xml = list.text().unwrap();
        for expected in [
            "<Name>$web</Name>",
            "<Name>public</Name>",
            "<Name>uploads</Name>",
        ] {
            assert!(
                list_xml.contains(expected),
                "{expected} missing: {list_xml}"
            );
        }
        let props = signer.send(
            "blob",
            acct,
            Method::HEAD,
            "/public?restype=container",
            &[],
            b"",
        );
        assert_eq!(props.status(), 200);
        assert_eq!(
            props
                .headers()
                .get("x-ms-blob-public-access")
                .and_then(|v| v.to_str().ok()),
            Some("blob")
        );
        assert_eq!(
            props
                .headers()
                .get("x-ms-meta-env")
                .and_then(|v| v.to_str().ok()),
            Some("dev")
        );
        assert_eq!(
            props
                .headers()
                .get("x-ms-meta-team")
                .and_then(|v| v.to_str().ok()),
            Some("core")
        );
        // Write a blob into `public` and verify anonymous read works because public_access = "blob".
        let put = signer.send(
            "blob",
            acct,
            Method::PUT,
            "/public/hello.txt",
            &[("x-ms-blob-type", "BlockBlob")],
            b"seeded-blob-payload",
        );
        assert_eq!(put.status(), 201);
        let anon = client()
            .get(format!("{}/seedacct/public/hello.txt", server.url("blob")))
            .send()
            .unwrap();
        assert_eq!(anon.status(), 200);
        assert_eq!(anon.text().unwrap(), "seeded-blob-payload");

        // 2. DFS (HNS account): seeded containers are immediately usable as DFS filesystems.
        let fs_list = signer.send("dfs", acct, Method::GET, "?resource=account", &[], b"");
        assert_eq!(fs_list.status(), 200);
        let fs_json = fs_list.text().unwrap();
        assert!(fs_json.contains("\"name\":\"uploads\""), "{fs_json}");
        assert_eq!(
            signer
                .send(
                    "dfs",
                    acct,
                    Method::PUT,
                    "/uploads/dir/note.txt?resource=file",
                    &[],
                    b"",
                )
                .status(),
            201
        );
        assert_eq!(
            signer
                .send(
                    "dfs",
                    acct,
                    Method::PATCH,
                    "/uploads/dir/note.txt?action=append&position=0&flush=true",
                    &[],
                    b"dfs-data",
                )
                .status(),
            202
        );

        // 3. Queue: seeded queue has metadata, accepts messages, and tolerates runtime metadata change.
        let qmeta = signer.send("queue", acct, Method::GET, "/jobs?comp=metadata", &[], b"");
        assert_eq!(qmeta.status(), 200);
        assert_eq!(
            qmeta
                .headers()
                .get("x-ms-meta-tier")
                .and_then(|v| v.to_str().ok()),
            Some("fast")
        );
        assert_eq!(
            signer
                .send(
                    "queue",
                    acct,
                    Method::PUT,
                    "/jobs?comp=metadata",
                    &[("x-ms-meta-tier", "mutated")],
                    b"",
                )
                .status(),
            204
        );
        assert_eq!(
            signer
                .send(
                    "queue",
                    acct,
                    Method::POST,
                    "/jobs/messages",
                    &[],
                    b"<QueueMessage><MessageText>keep-me</MessageText></QueueMessage>",
                )
                .status(),
            201
        );

        // 4. Table: seeded tables exist and accept entities.
        let tables = signer.send(
            "table",
            acct,
            Method::GET,
            "/Tables",
            &[("accept", "application/json;odata=minimalmetadata")],
            b"",
        );
        assert_eq!(tables.status(), 200);
        let tables_body = tables.text().unwrap();
        assert!(tables_body.contains("Users"), "{tables_body}");
        assert!(tables_body.contains("Orders"), "{tables_body}");
        let inserted = signer.send(
            "table",
            acct,
            Method::POST,
            "/Users",
            &[
                ("content-type", "application/json"),
                ("accept", "application/json;odata=minimalmetadata"),
            ],
            br#"{"PartitionKey":"p1","RowKey":"r1","Name":"Ada"}"#,
        );
        assert_eq!(inserted.status(), 201);

        // 5. FileREST: SMB and NFS shares exist with exact quota, protocol, and metadata.
        let smb_props = signer.send("file", acct, Method::HEAD, "/docs?restype=share", &[], b"");
        assert_eq!(smb_props.status(), 200);
        assert_eq!(
            smb_props
                .headers()
                .get("x-ms-share-quota")
                .and_then(|v| v.to_str().ok()),
            Some("10")
        );
        assert_eq!(
            smb_props
                .headers()
                .get("x-ms-enabled-protocols")
                .and_then(|v| v.to_str().ok()),
            Some("SMB")
        );
        assert_eq!(
            smb_props
                .headers()
                .get("x-ms-meta-team")
                .and_then(|v| v.to_str().ok()),
            Some("eng")
        );
        assert_eq!(
            signer
                .send(
                    "file",
                    acct,
                    Method::PUT,
                    "/docs/readme.txt",
                    &[("x-ms-type", "file"), ("x-ms-content-length", "5")],
                    b"",
                )
                .status(),
            201
        );
        assert_eq!(
            signer
                .send(
                    "file",
                    acct,
                    Method::PUT,
                    "/docs/readme.txt?comp=range",
                    &[("x-ms-range", "bytes=0-4"), ("x-ms-write", "update")],
                    b"hello",
                )
                .status(),
            201
        );
        let nfs_props = signer.send("file", acct, Method::HEAD, "/posix?restype=share", &[], b"");
        assert_eq!(nfs_props.status(), 200);
        assert_eq!(
            nfs_props
                .headers()
                .get("x-ms-share-quota")
                .and_then(|v| v.to_str().ok()),
            Some("50")
        );
        assert_eq!(
            nfs_props
                .headers()
                .get("x-ms-enabled-protocols")
                .and_then(|v| v.to_str().ok()),
            Some("NFS")
        );
    }

    // --- Second start on same persisted data directory: idempotent, preserves all data ---
    {
        let server = Server::start(&["--config", &cfg, "--location", data_arg], &[]);
        let signer = Signer::new(&server);
        let acct = ("seedacct", k.as_str());

        let blob = signer.send("blob", acct, Method::GET, "/public/hello.txt", &[], b"");
        assert_eq!(blob.status(), 200);
        assert_eq!(blob.text().unwrap(), "seeded-blob-payload");

        let dfs_file = signer.send("dfs", acct, Method::GET, "/uploads/dir/note.txt", &[], b"");
        assert_eq!(dfs_file.status(), 200);
        assert_eq!(dfs_file.text().unwrap(), "dfs-data");

        // Runtime queue metadata mutation AND queued message survived restart untouched.
        let qmeta = signer.send("queue", acct, Method::GET, "/jobs?comp=metadata", &[], b"");
        assert_eq!(qmeta.status(), 200);
        assert_eq!(
            qmeta
                .headers()
                .get("x-ms-meta-tier")
                .and_then(|v| v.to_str().ok()),
            Some("mutated")
        );
        let peek = signer.send(
            "queue",
            acct,
            Method::GET,
            "/jobs/messages?peekonly=true",
            &[],
            b"",
        );
        assert_eq!(peek.status(), 200);
        assert!(peek.text().unwrap().contains("keep-me"));

        let entity = signer.send(
            "table",
            acct,
            Method::GET,
            "/Users(PartitionKey='p1',RowKey='r1')",
            &[("accept", "application/json;odata=minimalmetadata")],
            b"",
        );
        assert_eq!(entity.status(), 200);
        assert!(entity.text().unwrap().contains("Ada"));

        let file = signer.send("file", acct, Method::GET, "/docs/readme.txt", &[], b"");
        assert_eq!(file.status(), 200);
        assert_eq!(file.text().unwrap(), "hello");
    }
}

#[test]
fn subset_services_run_reuses_multi_service_seed_config_without_failing() {
    let dir = tempfile::tempdir().unwrap();
    let k = key(9);
    let cfg = write_config(dir.path(), "all.toml", &seed_toml(&k));

    // Config declares containers, queues, tables, and shares; `--services blob` seeds only
    // containers and skips non-running services cleanly.
    let server = Server::start(&["--config", &cfg, "--services", "blob"], &[]);
    let signer = Signer::new(&server);
    let acct = ("seedacct", k.as_str());
    let props = signer.send(
        "blob",
        acct,
        Method::HEAD,
        "/uploads?restype=container",
        &[],
        b"",
    );
    assert_eq!(props.status(), 200);
}
