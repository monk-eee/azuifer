use super::{Body, Exchange, Probe, Reply, Step, remove_filesystem, with_fresh_filesystem};
use crate::contracts::{
    cassette::{Header, header},
    finish_cleanup, request,
};
use anyhow::{Context as _, Result};
use reqwest::{Method, Url, blocking::Client};
use std::{
    thread,
    time::{Duration, SystemTime},
};
use uuid::Uuid;

fn head_expiry(reply: &Reply, expected: Option<&str>) -> Body {
    let expiry = match expected {
        Some(value) => reply.value("x-ms-expiry-time", value),
        None => header(&reply.headers, "x-ms-expiry-time", |value| {
            httpdate::parse_http_date(value).is_ok()
        }),
    };
    Body::PathHead {
        empty: reply.bytes.is_empty(),
        length: header(&reply.headers, "content-length", |value| {
            value.parse::<u64>().is_ok()
        }),
        resource_type: Header::Missing,
        properties: Header::Missing,
        expiry,
        acl_matches: None,
    }
}

/// D-12: ADR-0030 Create Path expiry (RelativeToNow, Absolute, NeverExpire, live expiry visibility).
pub(super) fn create_path_expiry(
    client: &Client,
    blob: &Url,
    dfs: &Url,
    bearer: &str,
) -> Result<Vec<Exchange>> {
    with_fresh_filesystem(client, dfs, bearer, |fs| {
        let mut p = Probe::new(client, blob, dfs, bearer, fs.clone());

        let created = Reply::receive(
            p.dfs_empty(Method::PUT, &format!("{fs}/ttl.txt?resource=file"))?
                .header("x-ms-expiry-option", "RelativeToNow")
                .header("x-ms-expiry-time", "3000"),
            "D-12 create RelativeToNow",
        )?;
        p.record(
            Step::CreateRelativeExpiry,
            &created,
            None,
            Body::Empty {
                empty: created.bytes.is_empty(),
            },
        );

        let app = Reply::receive(
            p.dfs_req(
                Method::PATCH,
                &format!("{fs}/ttl.txt?action=append&position=0"),
            )?
            .header("content-length", "3")
            .body(b"ttl".to_vec()),
            "D-12 append expiring file",
        )?;
        p.record(
            Step::AppendExpiring,
            &app,
            None,
            Body::AppendAck {
                empty: app.bytes.is_empty(),
                server_encrypted: app.value("x-ms-request-server-encrypted", "true"),
            },
        );

        let flushed = Reply::receive(
            p.dfs_empty(
                Method::PATCH,
                &format!("{fs}/ttl.txt?action=flush&position=3"),
            )?,
            "D-12 flush expiring file",
        )?;
        let e1 = flushed.etag_value()?;
        p.record(
            Step::FlushExpiring,
            &flushed,
            Some(&e1),
            Body::Empty {
                empty: flushed.bytes.is_empty(),
            },
        );

        let blob_head = Reply::receive(
            p.blob_req(Method::HEAD, &format!("{fs}/ttl.txt"))?,
            "D-12 blob HEAD expiry",
        )?;
        p.record(
            Step::BlobHeadExpiry,
            &blob_head,
            Some(&e1),
            head_expiry(&blob_head, None),
        );

        thread::sleep(Duration::from_secs(4));

        let dfs_gone = Reply::receive(
            p.dfs_req(Method::GET, &format!("{fs}/ttl.txt"))?,
            "D-12 DFS read after expiry",
        )?;
        let dfs_gone_body = dfs_gone.dfs_error();
        p.record(Step::DfsReadAfterExpiry, &dfs_gone, None, dfs_gone_body);

        let blob_gone = Reply::receive(
            p.blob_req(Method::GET, &format!("{fs}/ttl.txt"))?,
            "D-12 Blob read after expiry",
        )?;
        let blob_gone_body = blob_gone.xml_error();
        p.record(Step::BlobReadAfterExpiry, &blob_gone, None, blob_gone_body);

        let deadline = httpdate::fmt_http_date(SystemTime::now() + Duration::from_secs(120));
        let abs = Reply::receive(
            p.dfs_empty(Method::PUT, &format!("{fs}/abs.txt?resource=file"))?
                .header("x-ms-expiry-option", "Absolute")
                .header("x-ms-expiry-time", &deadline),
            "D-12 create Absolute expiry",
        )?;
        let e_abs = abs.etag_value()?;
        p.record(
            Step::CreateAbsoluteExpiry,
            &abs,
            Some(&e_abs),
            Body::Empty {
                empty: abs.bytes.is_empty(),
            },
        );

        let head_abs = Reply::receive(
            p.blob_req(Method::HEAD, &format!("{fs}/abs.txt"))?,
            "D-12 verify Absolute deadline",
        )?;
        p.record(
            Step::BlobHeadAbsolute,
            &head_abs,
            Some(&e_abs),
            head_expiry(&head_abs, Some(&deadline)),
        );

        let cleared = Reply::receive(
            p.dfs_empty(Method::PUT, &format!("{fs}/abs.txt?resource=file"))?
                .header("x-ms-expiry-option", "NeverExpire"),
            "D-12 recreate NeverExpire",
        )?;
        let e_never = cleared.etag_value()?;
        p.record(
            Step::RecreateNeverExpire,
            &cleared,
            Some(&e_never),
            Body::Empty {
                empty: cleared.bytes.is_empty(),
            },
        );

        let head_cleared = Reply::receive(
            p.blob_req(Method::HEAD, &format!("{fs}/abs.txt"))?,
            "D-12 verify expiry cleared",
        )?;
        p.record(
            Step::BlobHeadCleared,
            &head_cleared,
            Some(&e_never),
            head_expiry(&head_cleared, None),
        );

        Ok(p.exchanges)
    })
}

/// D-13: ADR-0030 Create Path expiry rejections (directory, RelativeToCreation, past/malformed/missing headers).
pub(super) fn create_path_expiry_errors(
    client: &Client,
    blob: &Url,
    dfs: &Url,
    bearer: &str,
) -> Result<Vec<Exchange>> {
    with_fresh_filesystem(client, dfs, bearer, |fs| {
        let mut p = Probe::new(client, blob, dfs, bearer, fs.clone());

        let dir_err = Reply::receive(
            p.dfs_empty(Method::PUT, &format!("{fs}/expdir?resource=directory"))?
                .header("x-ms-expiry-option", "RelativeToNow")
                .header("x-ms-expiry-time", "60000"),
            "D-13 directory expiry",
        )?;
        let body = dir_err.dfs_error();
        p.record(Step::RejectDirectoryExpiry, &dir_err, None, body);

        let dir_head = Reply::receive(
            p.dfs_req(Method::HEAD, &format!("{fs}/expdir"))?,
            "D-13 check directory absent",
        )?;
        p.record(
            Step::CheckDirectoryAbsent,
            &dir_head,
            None,
            Body::Empty {
                empty: dir_head.bytes.is_empty(),
            },
        );

        let rel_create = Reply::receive(
            p.dfs_empty(Method::PUT, &format!("{fs}/relcreate.txt?resource=file"))?
                .header("x-ms-expiry-option", "RelativeToCreation")
                .header("x-ms-expiry-time", "60000"),
            "D-13 RelativeToCreation",
        )?;
        let body = rel_create.dfs_error();
        p.record(Step::RejectRelativeToCreation, &rel_create, None, body);

        let rel_head = Reply::receive(
            p.blob_req(Method::HEAD, &format!("{fs}/relcreate.txt"))?,
            "D-13 check RelativeToCreation absent",
        )?;
        p.record(
            Step::CheckRelativeFileAbsent,
            &rel_head,
            None,
            Body::Empty {
                empty: rel_head.bytes.is_empty(),
            },
        );

        type ExpiryErrorCase<'a> = (Step, &'a str, &'a [(&'a str, &'a str)]);
        let past = httpdate::fmt_http_date(SystemTime::now() - Duration::from_secs(3600));
        let cases: [ExpiryErrorCase<'_>; 6] = [
            (
                Step::RejectPastAbsolute,
                "past.txt",
                &[
                    ("x-ms-expiry-option", "Absolute"),
                    ("x-ms-expiry-time", &past),
                ],
            ),
            (
                Step::RejectNonNumericRelative,
                "nan.txt",
                &[
                    ("x-ms-expiry-option", "RelativeToNow"),
                    ("x-ms-expiry-time", "notanumber"),
                ],
            ),
            (
                Step::RejectNeverExpireWithTime,
                "nevertime.txt",
                &[
                    ("x-ms-expiry-option", "NeverExpire"),
                    ("x-ms-expiry-time", "60000"),
                ],
            ),
            (
                Step::RejectUnknownOption,
                "unknown.txt",
                &[
                    ("x-ms-expiry-option", "Bogus"),
                    ("x-ms-expiry-time", "60000"),
                ],
            ),
            (
                Step::RejectTimeWithoutOption,
                "noopt.txt",
                &[("x-ms-expiry-time", "60000")],
            ),
            (
                Step::RejectOptionWithoutTime,
                "notime.txt",
                &[("x-ms-expiry-option", "RelativeToNow")],
            ),
        ];

        for (step, name, headers) in cases {
            let mut req = p.dfs_empty(Method::PUT, &format!("{fs}/{name}?resource=file"))?;
            for (k, v) in headers {
                req = req.header(*k, *v);
            }
            let reply = Reply::receive(req, "D-13 reject expiry combination")?;
            let body = reply.dfs_error();
            p.record(step, &reply, None, body);
        }

        Ok(p.exchanges)
    })
}

/// D-14: ADR-0030 Rename Path preserves expiry deadline across rename and enforces it on both endpoints.
pub(super) fn rename_preserves_expiry(
    client: &Client,
    blob: &Url,
    dfs: &Url,
    bearer: &str,
) -> Result<Vec<Exchange>> {
    with_fresh_filesystem(client, dfs, bearer, |fs| {
        let mut p = Probe::new(client, blob, dfs, bearer, fs.clone());

        let created = Reply::receive(
            p.dfs_empty(Method::PUT, &format!("{fs}/before.txt?resource=file"))?
                .header("x-ms-expiry-option", "RelativeToNow")
                .header("x-ms-expiry-time", "5000")
                .header("x-ms-content-type", "text/plain"),
            "D-14 create expiring file",
        )?;
        p.record(
            Step::CreateExpiringForRename,
            &created,
            None,
            Body::Empty {
                empty: created.bytes.is_empty(),
            },
        );

        // Unrecorded write so Step 5 verifies bytes survived the rename before expiry.
        Probe::setup(
            p.dfs_req(
                Method::PATCH,
                &format!("{fs}/before.txt?action=append&position=0&flush=true"),
            )?
            .header("content-length", "4")
            .body(b"kept".to_vec()),
            202,
            "D-14 seed bytes on expiring file",
        )?;

        let renamed = Reply::receive(
            p.dfs_empty(Method::PUT, &format!("{fs}/after.txt"))?
                .header("x-ms-rename-source", format!("/{fs}/before.txt")),
            "D-14 rename expiring file",
        )?;
        let e_after = renamed.etag_value()?;
        p.record(
            Step::RenameExpiring,
            &renamed,
            Some(&e_after),
            Body::Empty {
                empty: renamed.bytes.is_empty(),
            },
        );

        let old_gone = Reply::receive(
            p.dfs_req(Method::HEAD, &format!("{fs}/before.txt"))?,
            "D-14 check old name gone",
        )?;
        p.record(
            Step::CheckOldNameGone,
            &old_gone,
            None,
            Body::Empty {
                empty: old_gone.bytes.is_empty(),
            },
        );

        let head_new = Reply::receive(
            p.blob_req(Method::HEAD, &format!("{fs}/after.txt"))?,
            "D-14 Blob HEAD renamed expiry",
        )?;
        p.record(
            Step::BlobHeadRenamedExpiry,
            &head_new,
            Some(&e_after),
            head_expiry(&head_new, None),
        );

        let read_before = Reply::receive(
            p.dfs_req(Method::GET, &format!("{fs}/after.txt"))?,
            "D-14 DFS read before expiry",
        )?;
        p.record(
            Step::DfsReadBeforeExpiry,
            &read_before,
            Some(&e_after),
            Body::Bytes {
                matches: read_before.bytes == b"kept",
                length: read_before.value("content-length", "4"),
                content_range: read_before.value("content-range", ""),
                checksum: Header::Missing,
            },
        );

        thread::sleep(Duration::from_secs(6));

        let dfs_exp = Reply::receive(
            p.dfs_req(Method::GET, &format!("{fs}/after.txt"))?,
            "D-14 DFS read after expiry",
        )?;
        let dfs_exp_body = dfs_exp.dfs_error();
        p.record(Step::DfsReadRenamedExpired, &dfs_exp, None, dfs_exp_body);

        let blob_exp = Reply::receive(
            p.blob_req(Method::GET, &format!("{fs}/after.txt"))?,
            "D-14 Blob read after expiry",
        )?;
        let blob_exp_body = blob_exp.xml_error();
        p.record(Step::BlobReadRenamedExpired, &blob_exp, None, blob_exp_body);

        Ok(p.exchanges)
    })
}

/// B-31: Set Blob Expiry on HNS account (set, read, reject malformed, verify preserved, remove, verify cleared).
pub(super) fn blob_set_expiry_hns(
    client: &Client,
    blob: &Url,
    dfs: &Url,
    bearer: &str,
) -> Result<Vec<Exchange>> {
    with_fresh_filesystem(client, dfs, bearer, |fs| {
        let mut p = Probe::new(client, blob, dfs, bearer, fs.clone());
        let seed = Probe::setup(
            p.blob_req(Method::PUT, &format!("{fs}/exp.txt"))?
                .header("x-ms-blob-type", "BlockBlob")
                .header("content-length", "6")
                .body(b"expiry".to_vec()),
            201,
            "B-31 seed blob",
        )?;
        let etag = seed.etag_value()?;

        let set = Reply::receive(
            p.blob_empty(Method::PUT, &format!("{fs}/exp.txt?comp=expiry"))?
                .header("x-ms-expiry-option", "RelativeToNow")
                .header("x-ms-expiry-time", "120000"),
            "B-31 set blob expiry",
        )?;
        p.record(
            Step::SetBlobExpiryRelative,
            &set,
            Some(&etag),
            Body::Empty {
                empty: set.bytes.is_empty(),
            },
        );

        let head1 = Reply::receive(
            p.blob_req(Method::HEAD, &format!("{fs}/exp.txt"))?,
            "B-31 read expiry header",
        )?;
        let deadline = head1
            .field("x-ms-expiry-time")
            .context("B-31 missing x-ms-expiry-time")?
            .to_owned();
        p.record(
            Step::ReadBlobExpiryHeader,
            &head1,
            Some(&etag),
            head_expiry(&head1, Some(&deadline)),
        );

        let malformed = Reply::receive(
            p.blob_empty(Method::PUT, &format!("{fs}/exp.txt?comp=expiry"))?
                .header("x-ms-expiry-option", "RelativeToNow")
                .header("x-ms-expiry-time", "bad"),
            "B-31 malformed expiry",
        )?;
        let mal_body = malformed.xml_error();
        p.record(Step::RejectMalformedBlobExpiry, &malformed, None, mal_body);

        let head2 = Reply::receive(
            p.blob_req(Method::HEAD, &format!("{fs}/exp.txt"))?,
            "B-31 verify old expiry preserved",
        )?;
        p.record(
            Step::VerifyBlobExpiryPreserved,
            &head2,
            Some(&etag),
            head_expiry(&head2, Some(&deadline)),
        );

        let clear = Reply::receive(
            p.blob_empty(Method::PUT, &format!("{fs}/exp.txt?comp=expiry"))?
                .header("x-ms-expiry-option", "NeverExpire"),
            "B-31 clear expiry",
        )?;
        p.record(
            Step::ClearBlobExpiry,
            &clear,
            Some(&etag),
            Body::Empty {
                empty: clear.bytes.is_empty(),
            },
        );

        let head3 = Reply::receive(
            p.blob_req(Method::HEAD, &format!("{fs}/exp.txt"))?,
            "B-31 verify expiry cleared",
        )?;
        p.record(
            Step::VerifyBlobExpiryCleared,
            &head3,
            Some(&etag),
            head_expiry(&head3, None),
        );

        Ok(p.exchanges)
    })
}

/// D-19: ADR-0054 Container-level WORM on HNS (15 exchanges; recorded live as gap cassette).
pub(super) fn worm_immutability(
    client: &Client,
    blob: &Url,
    dfs: &Url,
    bearer: &str,
    create_policy: impl FnOnce(&str) -> Result<String>,
    delete_policy: impl FnOnce(&str, &str) -> Result<()>,
) -> Result<Vec<Exchange>> {
    let fs = format!(
        "azuifer-worm-{}",
        &Uuid::new_v4().simple().to_string()[..12]
    );
    let fs_url = dfs.join(&format!("{fs}?resource=filesystem"))?;
    Probe::setup(
        request(client, Method::PUT, fs_url.clone())
            .bearer_auth(bearer)
            .header("content-length", "0"),
        201,
        "D-19 create worm filesystem",
    )?;

    let policy_etag = match create_policy(&fs) {
        Ok(etag) => etag,
        Err(error) => {
            let _ = remove_filesystem(client, fs_url, bearer);
            return Err(error);
        }
    };

    let outcome = (|| -> Result<Vec<Exchange>> {
        let mut p = Probe::new(client, blob, dfs, bearer, fs.clone());

        let created = Reply::receive(
            p.dfs_empty(Method::PUT, &format!("{fs}/dir/held.txt?resource=file"))?,
            "D-19 create dir/held.txt",
        )?;
        let held_etag = created.etag_value()?;
        p.record(
            Step::WormCreateFile,
            &created,
            Some(&held_etag),
            Body::Empty {
                empty: created.bytes.is_empty(),
            },
        );

        // Seed sibling file so step 9 can attempt renaming it onto dir/held.txt.
        Probe::setup(
            p.dfs_empty(Method::PUT, &format!("{fs}/other.txt?resource=file"))?,
            201,
            "D-19 seed other.txt",
        )?;

        let app_no_flush = Reply::receive(
            p.dfs_req(
                Method::PATCH,
                &format!("{fs}/dir/held.txt?action=append&position=0&flush=false"),
            )?
            .header("content-length", "2")
            .body(b"hi".to_vec()),
            "D-19 append flush=false",
        )?;
        let body = app_no_flush.dfs_error();
        p.record(Step::WormAppendNoFlush, &app_no_flush, None, body);

        let app_flush = Reply::receive(
            p.dfs_req(
                Method::PATCH,
                &format!("{fs}/dir/held.txt?action=append&position=0&flush=true"),
            )?
            .header("content-length", "2")
            .body(b"hi".to_vec()),
            "D-19 append flush=true",
        )?;
        let body = app_flush.dfs_error();
        p.record(Step::WormAppendFlush, &app_flush, None, body);

        let flush = Reply::receive(
            p.dfs_empty(
                Method::PATCH,
                &format!("{fs}/dir/held.txt?action=flush&position=0"),
            )?,
            "D-19 flush",
        )?;
        let body = flush.dfs_error();
        p.record(Step::WormFlush, &flush, None, body);

        let overwrite = Reply::receive(
            p.dfs_empty(Method::PUT, &format!("{fs}/dir/held.txt?resource=file"))?,
            "D-19 overwrite create",
        )?;
        let body = overwrite.dfs_error();
        p.record(Step::WormOverwriteCreate, &overwrite, None, body);

        let set_props = Reply::receive(
            p.dfs_empty(
                Method::PATCH,
                &format!("{fs}/dir/held.txt?action=setProperties"),
            )?
            .header("x-ms-properties", "a=MQ=="),
            "D-19 set properties",
        )?;
        let body = set_props.dfs_error();
        p.record(Step::WormSetProperties, &set_props, None, body);

        let ren_file = Reply::receive(
            p.dfs_empty(Method::PUT, &format!("{fs}/dir/moved.txt"))?
                .header("x-ms-rename-source", format!("/{fs}/dir/held.txt")),
            "D-19 rename file",
        )?;
        let body = ren_file.dfs_error();
        p.record(Step::WormRenameFile, &ren_file, None, body);

        let ren_parent = Reply::receive(
            p.dfs_empty(Method::PUT, &format!("{fs}/dir2"))?
                .header("x-ms-rename-source", format!("/{fs}/dir")),
            "D-19 rename parent",
        )?;
        let body = ren_parent.dfs_error();
        p.record(Step::WormRenameParent, &ren_parent, None, body);

        let ren_onto = Reply::receive(
            p.dfs_empty(Method::PUT, &format!("{fs}/dir/held.txt"))?
                .header("x-ms-rename-source", format!("/{fs}/other.txt")),
            "D-19 rename onto held",
        )?;
        let body = ren_onto.dfs_error();
        p.record(Step::WormRenameOntoHeld, &ren_onto, None, body);

        let del_file = Reply::receive(
            p.dfs_req(Method::DELETE, &format!("{fs}/dir/held.txt"))?,
            "D-19 delete file",
        )?;
        let body = del_file.dfs_error();
        p.record(Step::WormDeleteFile, &del_file, None, body);

        let del_parent = Reply::receive(
            p.dfs_req(Method::DELETE, &format!("{fs}/dir?recursive=true"))?,
            "D-19 delete parent recursive",
        )?;
        let body = del_parent.dfs_error();
        p.record(Step::WormDeleteParentRecursive, &del_parent, None, body);

        let del_fs = Reply::receive(
            p.dfs_req(Method::DELETE, &format!("{fs}?resource=filesystem"))?,
            "D-19 delete filesystem",
        )?;
        let body = del_fs.dfs_error();
        p.record(Step::WormDeleteFilesystem, &del_fs, None, body);

        let set_acl = Reply::receive(
            p.dfs_empty(
                Method::PATCH,
                &format!("{fs}/dir/held.txt?action=setAccessControl"),
            )?
            .header("x-ms-permissions", "0644"),
            "D-19 set access control",
        )?;
        p.record(
            Step::WormSetAccessControl,
            &set_acl,
            Some(&held_etag),
            Body::Empty {
                empty: set_acl.bytes.is_empty(),
            },
        );

        let set_expiry = Reply::receive(
            p.blob_empty(Method::PUT, &format!("{fs}/dir/held.txt?comp=expiry"))?
                .header("x-ms-expiry-option", "RelativeToNow")
                .header("x-ms-expiry-time", "60000"),
            "D-19 set path expiry",
        )?;
        let body = set_expiry.xml_error();
        p.record(Step::WormSetPathExpiry, &set_expiry, None, body);

        let dfs_get = Reply::receive(
            p.dfs_req(Method::GET, &format!("{fs}/dir/held.txt"))?,
            "D-19 DFS GET held.txt",
        )?;
        let blob_get = Reply::receive(
            p.blob_req(Method::GET, &format!("{fs}/dir/held.txt"))?,
            "D-19 Blob GET held.txt",
        )?;
        let etags_equal = dfs_get.field("etag").is_some()
            && dfs_get.field("etag") == blob_get.field("etag")
            && dfs_get.field("etag") == Some(held_etag.as_str());
        p.record(
            Step::WormCrossRead,
            &dfs_get,
            Some(&held_etag),
            Body::CrossRead {
                dfs_matches: dfs_get.bytes.is_empty(),
                blob_status: blob_get.status,
                blob_matches: blob_get.bytes.is_empty(),
                etags_equal,
            },
        );

        Ok(p.exchanges)
    })();

    let cleanup_policy = delete_policy(&fs, &policy_etag);
    // ARM policy deletion takes a moment to clear the data-plane filesystem cache.
    let blob_container_url = blob.join(&format!("{fs}?restype=container"))?;
    let mut cleanup_fs = Ok(());
    for attempt in 0..12 {
        if attempt > 0 {
            thread::sleep(Duration::from_secs(3));
        }
        cleanup_fs = remove_filesystem(client, fs_url.clone(), bearer)
            .or_else(|_| remove_filesystem(client, blob_container_url.clone(), bearer));
        if cleanup_fs.is_ok() {
            break;
        }
    }
    finish_cleanup(finish_cleanup(outcome, cleanup_policy), cleanup_fs)
}
