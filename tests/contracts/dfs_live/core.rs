use super::{
    Body, Exchange, PathSummary, Probe, Reply, Step, remove_filesystem, with_fresh_filesystem,
};
use crate::contracts::{
    cassette::{Header, XmlEtag, header},
    finish_cleanup, request,
};
use anyhow::{Context as _, Result};
use reqwest::{Method, Url, blocking::Client};
use std::collections::BTreeMap;
use uuid::Uuid;

pub(super) fn project_paths(reply: &Reply, expected_etags: &BTreeMap<&str, &str>) -> Body {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&reply.bytes) else {
        return Body::Other;
    };
    let Some(items) = value["paths"].as_array() else {
        return Body::Other;
    };
    let mut entries = Vec::with_capacity(items.len());
    for item in items {
        let name = item["name"].as_str().unwrap_or_default().to_owned();
        let is_directory = item.get("isDirectory").and_then(|v| v.as_str()) == Some("true");
        let content_length = item["contentLength"].as_str().and_then(|v| v.parse().ok());
        let expected = expected_etags.get(name.as_str()).copied();
        let etag = match expected {
            Some(tag) => XmlEtag::observe(item["etag"].as_str(), Some(tag)),
            None => match item["etag"].as_str() {
                Some(raw) if !raw.is_empty() && !raw.starts_with('"') => XmlEtag::UnquotedMatch,
                Some(_) => XmlEtag::Different,
                None => XmlEtag::Missing,
            },
        };
        let expiry_zero = item["expiryTime"].as_str() == Some("0");
        let has_creation_time = item["creationTime"]
            .as_str()
            .is_some_and(|v| v.parse::<u64>().is_ok());
        entries.push(PathSummary {
            name,
            is_directory,
            content_length,
            etag,
            expiry_zero,
            has_creation_time,
        });
    }
    Body::PathPage {
        continuation: reply
            .field("x-ms-continuation")
            .is_some_and(|token| !token.is_empty()),
        entries,
    }
}

pub(super) fn urlencode(text: &str) -> String {
    percent_encoding::utf8_percent_encode(text, percent_encoding::NON_ALPHANUMERIC).to_string()
}

/// D-01: Create, duplicate, set/get properties, paginated filtered list, delete, read missing.
pub(super) fn filesystem_lifecycle(
    client: &Client,
    blob: &Url,
    dfs: &Url,
    bearer: &str,
) -> Result<Vec<Exchange>> {
    let prefix = format!("azuifer-dfs-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let fs_a = format!("{prefix}-a");
    let fs_b = format!("{prefix}-b");
    let url_a = dfs.join(&format!("{fs_a}?resource=filesystem"))?;
    let url_b = dfs.join(&format!("{fs_b}?resource=filesystem"))?;

    // Unrecorded second filesystem so maxResults=1 paginates deterministically.
    Probe::setup(
        request(client, Method::PUT, url_b.clone())
            .bearer_auth(bearer)
            .header("content-length", "0"),
        201,
        "seed second filesystem for listing",
    )?;

    let outcome = (|| -> Result<Vec<Exchange>> {
        let mut p = Probe::new(client, blob, dfs, bearer, fs_a.clone());

        let created = Reply::receive(
            p.dfs_empty(Method::PUT, &format!("{fs_a}?resource=filesystem"))?,
            "D-01 create filesystem",
        )?;
        p.record(
            Step::CreateFilesystem,
            &created,
            None,
            Body::FilesystemHeader {
                empty: created.bytes.is_empty(),
                namespace_enabled: created.value("x-ms-namespace-enabled", "true"),
                properties: created.value("x-ms-properties", ""),
            },
        );

        let dup = Reply::receive(
            p.dfs_empty(Method::PUT, &format!("{fs_a}?resource=filesystem"))?,
            "D-01 duplicate filesystem",
        )?;
        let dup_body = dup.dfs_error();
        p.record(Step::DuplicateFilesystem, &dup, None, dup_body);

        let prop_val = "purpose=Y29udHJhY3Q=";
        let updated = Reply::receive(
            p.dfs_empty(Method::PATCH, &format!("{fs_a}?resource=filesystem"))?
                .header("x-ms-properties", prop_val),
            "D-01 set filesystem properties",
        )?;
        let updated_etag = updated.etag_value()?;
        p.record(
            Step::SetFilesystemProperties,
            &updated,
            Some(&updated_etag),
            Body::FilesystemHeader {
                empty: updated.bytes.is_empty(),
                namespace_enabled: updated.value("x-ms-namespace-enabled", "true"),
                properties: updated.value("x-ms-properties", prop_val),
            },
        );

        let got = Reply::receive(
            p.dfs_req(Method::HEAD, &format!("{fs_a}?resource=filesystem"))?,
            "D-01 get filesystem properties",
        )?;
        p.record(
            Step::GetFilesystemProperties,
            &got,
            Some(&updated_etag),
            Body::FilesystemHeader {
                empty: got.bytes.is_empty(),
                namespace_enabled: got.value("x-ms-namespace-enabled", "true"),
                properties: got.value("x-ms-properties", prop_val),
            },
        );

        let page1 = Reply::receive(
            p.dfs_req(
                Method::GET,
                &format!("?resource=account&prefix={prefix}&maxResults=1"),
            )?,
            "D-01 list filesystems page 1",
        )?;
        let token = page1
            .field("x-ms-continuation")
            .context("D-01 missing continuation token on first filesystem page")?
            .to_owned();
        let body1 = project_fs_page(&page1, &fs_a, Some(&updated_etag));
        p.record(Step::ListFilesystemsFirst, &page1, None, body1);

        let page2 = Reply::receive(
            p.dfs_req(
                Method::GET,
                &format!(
                    "?resource=account&prefix={prefix}&maxResults=1&continuation={}",
                    urlencode(&token)
                ),
            )?,
            "D-01 list filesystems page 2",
        )?;
        let body2 = project_fs_page(&page2, &fs_b, None);
        p.record(Step::ListFilesystemsNext, &page2, None, body2);

        let deleted = Reply::receive(
            p.dfs_req(Method::DELETE, &format!("{fs_a}?resource=filesystem"))?,
            "D-01 delete filesystem",
        )?;
        p.record(
            Step::DeleteFilesystem,
            &deleted,
            None,
            Body::Empty {
                empty: deleted.bytes.is_empty(),
            },
        );

        let missing = Reply::receive(
            p.dfs_req(Method::HEAD, &format!("{fs_a}?resource=filesystem"))?,
            "D-01 read missing filesystem",
        )?;
        p.record(
            Step::ReadMissingFilesystem,
            &missing,
            None,
            Body::Empty {
                empty: missing.bytes.is_empty(),
            },
        );

        Ok(p.exchanges)
    })();

    let cleanup_a = remove_filesystem(client, url_a, bearer);
    let cleanup_b = remove_filesystem(client, url_b, bearer);
    finish_cleanup(finish_cleanup(outcome, cleanup_a), cleanup_b)
}

fn project_fs_page(reply: &Reply, expected_name: &str, expected_etag: Option<&str>) -> Body {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&reply.bytes) else {
        return Body::Other;
    };
    let Some(items) = value["filesystems"].as_array() else {
        return Body::Other;
    };
    if items.len() != 1 {
        return Body::Other;
    }
    let item = &items[0];
    let etag = match expected_etag {
        Some(tag) => XmlEtag::observe(item["etag"].as_str(), Some(tag)),
        None => match item["etag"].as_str() {
            Some(raw) if !raw.is_empty() && !raw.starts_with('"') => XmlEtag::UnquotedMatch,
            Some(_) => XmlEtag::Different,
            None => XmlEtag::Missing,
        },
    };
    Body::FilesystemPage {
        continuation: reply
            .field("x-ms-continuation")
            .is_some_and(|token| !token.is_empty()),
        matched_target: item["name"].as_str() == Some(expected_name),
        etag,
        last_modified: item["lastModified"]
            .as_str()
            .is_some_and(|v| httpdate::parse_http_date(v).is_ok()),
    }
}

/// D-02: Create dir/file, append at 0, read before flush, flush, read, gap error, unchanged, append+flush retained tail.
pub(super) fn path_append_flush(
    client: &Client,
    blob: &Url,
    dfs: &Url,
    bearer: &str,
) -> Result<Vec<Exchange>> {
    with_fresh_filesystem(client, dfs, bearer, |fs| {
        let mut p = Probe::new(client, blob, dfs, bearer, fs.clone());

        let dir = Reply::receive(
            p.dfs_empty(Method::PUT, &format!("{fs}/dir?resource=directory"))?,
            "D-02 create directory",
        )?;
        p.record(
            Step::CreateDirectory,
            &dir,
            None,
            Body::Empty {
                empty: dir.bytes.is_empty(),
            },
        );

        let file = Reply::receive(
            p.dfs_empty(Method::PUT, &format!("{fs}/dir/data.txt?resource=file"))?
                .header("x-ms-content-type", "text/plain"),
            "D-02 create file",
        )?;
        let initial_etag = file.etag_value()?;
        p.record(
            Step::CreateFile,
            &file,
            Some(&initial_etag),
            Body::Empty {
                empty: file.bytes.is_empty(),
            },
        );

        let chunk1 = b"hello ";
        let app1 = Reply::receive(
            p.dfs_req(
                Method::PATCH,
                &format!("{fs}/dir/data.txt?action=append&position=0"),
            )?
            .header("content-length", chunk1.len().to_string())
            .body(chunk1.to_vec()),
            "D-02 append at zero",
        )?;
        p.record(
            Step::AppendAtZero,
            &app1,
            None,
            Body::AppendAck {
                empty: app1.bytes.is_empty(),
                server_encrypted: app1.value("x-ms-request-server-encrypted", "true"),
            },
        );

        let before = Reply::receive(
            p.dfs_req(Method::GET, &format!("{fs}/dir/data.txt"))?,
            "D-02 read before flush",
        )?;
        p.record(
            Step::ReadBeforeFlush,
            &before,
            Some(&initial_etag),
            Body::Bytes {
                matches: before.bytes.is_empty(),
                length: before.value("content-length", "0"),
                content_range: before.value("content-range", ""),
                checksum: Header::Missing,
            },
        );

        let flush1 = Reply::receive(
            p.dfs_empty(
                Method::PATCH,
                &format!("{fs}/dir/data.txt?action=flush&position=6"),
            )?,
            "D-02 flush contiguous",
        )?;
        let flushed_etag = flush1.etag_value()?;
        p.record(
            Step::FlushContiguous,
            &flush1,
            Some(&flushed_etag),
            Body::Empty {
                empty: flush1.bytes.is_empty(),
            },
        );

        let read1 = Reply::receive(
            p.dfs_req(Method::GET, &format!("{fs}/dir/data.txt"))?,
            "D-02 read flushed",
        )?;
        p.record(
            Step::ReadFlushed,
            &read1,
            Some(&flushed_etag),
            Body::Bytes {
                matches: read1.bytes == chunk1,
                length: read1.value("content-length", "6"),
                content_range: read1.value("content-range", ""),
                checksum: Header::Missing,
            },
        );

        let gap = Reply::receive(
            p.dfs_empty(
                Method::PATCH,
                &format!("{fs}/dir/data.txt?action=flush&position=99"),
            )?,
            "D-02 reject flush gap",
        )?;
        let gap_body = gap.dfs_error();
        p.record(Step::RejectFlushGap, &gap, None, gap_body);

        let head = Reply::receive(
            p.dfs_req(Method::HEAD, &format!("{fs}/dir/data.txt"))?,
            "D-02 verify unchanged length",
        )?;
        p.record(
            Step::VerifyUnchangedLength,
            &head,
            Some(&flushed_etag),
            Body::PathHead {
                empty: head.bytes.is_empty(),
                length: head.value("content-length", "6"),
                resource_type: head.value("x-ms-resource-type", "file"),
                properties: Header::Missing,
                expiry: header(&head.headers, "x-ms-expiry-time", |_| true),
                acl_matches: None,
            },
        );

        let chunk2 = b"world";
        let app2 = Reply::receive(
            p.dfs_req(
                Method::PATCH,
                &format!("{fs}/dir/data.txt?action=append&position=6"),
            )?
            .header("content-length", chunk2.len().to_string())
            .body(chunk2.to_vec()),
            "D-02 append retained tail",
        )?;
        p.record(
            Step::AppendRetainedTail,
            &app2,
            None,
            Body::AppendAck {
                empty: app2.bytes.is_empty(),
                server_encrypted: app2.value("x-ms-request-server-encrypted", "true"),
            },
        );

        let flush2 = Reply::receive(
            p.dfs_empty(
                Method::PATCH,
                &format!("{fs}/dir/data.txt?action=flush&position=11&retainUncommittedData=true"),
            )?,
            "D-02 flush retained tail",
        )?;
        let tail_etag = flush2.etag_value()?;
        p.record(
            Step::FlushRetainedTail,
            &flush2,
            Some(&tail_etag),
            Body::Empty {
                empty: flush2.bytes.is_empty(),
            },
        );

        Ok(p.exchanges)
    })
}

/// D-03: List Paths nonrecursive, recursive paginated + resume, guarded Rename Path, collision rejection.
pub(super) fn list_rename(
    client: &Client,
    blob: &Url,
    dfs: &Url,
    bearer: &str,
) -> Result<Vec<Exchange>> {
    with_fresh_filesystem(client, dfs, bearer, |fs| {
        let mut p = Probe::new(client, blob, dfs, bearer, fs.clone());
        let src_dir = Probe::setup(
            p.dfs_empty(Method::PUT, &format!("{fs}/src?resource=directory"))?,
            201,
            "D-03 seed src dir",
        )?;
        let src_dir_etag = src_dir.etag_value()?;
        let a_etag = p.seed_file("src/a.txt", b"alpha")?;
        let b_etag = p.seed_file("src/sub/b.txt", b"beta")?;
        let keep_etag = p.seed_file("existing.txt", b"keep")?;

        let nonrec = Reply::receive(
            p.dfs_req(
                Method::GET,
                &format!("{fs}?resource=filesystem&recursive=false"),
            )?,
            "D-03 list nonrecursive",
        )?;
        let mut top_etags = BTreeMap::new();
        top_etags.insert("existing.txt", keep_etag.as_str());
        let nonrec_body = project_paths(&nonrec, &top_etags);
        p.record(Step::ListNonRecursive, &nonrec, None, nonrec_body);

        let rec1 = Reply::receive(
            p.dfs_req(
                Method::GET,
                &format!("{fs}?resource=filesystem&directory=src&recursive=true&maxResults=2"),
            )?,
            "D-03 list recursive page 1",
        )?;
        let token = rec1
            .field("x-ms-continuation")
            .context("D-03 missing continuation on recursive page 1")?
            .to_owned();
        let mut src_etags = BTreeMap::new();
        src_etags.insert("src/a.txt", a_etag.as_str());
        src_etags.insert("src/sub/b.txt", b_etag.as_str());
        let rec1_body = project_paths(&rec1, &src_etags);
        p.record(Step::ListRecursiveFirst, &rec1, None, rec1_body);

        let rec2 = Reply::receive(
            p.dfs_req(
                Method::GET,
                &format!(
                    "{fs}?resource=filesystem&directory=src&recursive=true&maxResults=2&continuation={}",
                    urlencode(&token)
                ),
            )?,
            "D-03 list recursive page 2",
        )?;
        let rec2_body = project_paths(&rec2, &src_etags);
        p.record(Step::ListRecursiveNext, &rec2, None, rec2_body);

        let renamed = Reply::receive(
            p.dfs_empty(Method::PUT, &format!("{fs}/dst"))?
                .header("x-ms-rename-source", format!("/{fs}/src"))
                .header("x-ms-source-if-match", &src_dir_etag)
                .header("if-none-match", "*"),
            "D-03 guarded rename",
        )?;
        p.record(
            Step::RenameGuarded,
            &renamed,
            None,
            Body::Empty {
                empty: renamed.bytes.is_empty(),
            },
        );

        let old_missing = Reply::receive(
            p.dfs_req(Method::HEAD, &format!("{fs}/src/a.txt"))?,
            "D-03 old path missing",
        )?;
        p.record(
            Step::OldPathMissing,
            &old_missing,
            None,
            Body::Empty {
                empty: old_missing.bytes.is_empty(),
            },
        );

        let dst_list = Reply::receive(
            p.dfs_req(
                Method::GET,
                &format!("{fs}?resource=filesystem&directory=dst&recursive=true"),
            )?,
            "D-03 list renamed tree",
        )?;
        let mut dst_etags = BTreeMap::new();
        dst_etags.insert("dst/a.txt", a_etag.as_str());
        dst_etags.insert("dst/sub/b.txt", b_etag.as_str());
        let dst_body = project_paths(&dst_list, &dst_etags);
        p.record(Step::ListRenamedTree, &dst_list, None, dst_body);

        let collision = Reply::receive(
            p.dfs_empty(Method::PUT, &format!("{fs}/existing.txt"))?
                .header("x-ms-rename-source", format!("/{fs}/dst/a.txt"))
                .header("if-none-match", "*"),
            "D-03 reject collision",
        )?;
        let collision_body = collision.dfs_error();
        p.record(
            Step::RejectRenameCollision,
            &collision,
            None,
            collision_body,
        );

        let intact = Reply::receive(
            p.dfs_req(Method::GET, &format!("{fs}/dst/a.txt"))?,
            "D-03 verify no partial move",
        )?;
        p.record(
            Step::VerifyNoPartialMove,
            &intact,
            Some(&a_etag),
            Body::Bytes {
                matches: intact.bytes == b"alpha",
                length: intact.value("content-length", "5"),
                content_range: intact.value("content-range", ""),
                checksum: Header::Missing,
            },
        );

        Ok(p.exchanges)
    })
}
