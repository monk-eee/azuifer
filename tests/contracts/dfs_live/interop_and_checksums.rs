use super::{Body, Exchange, Probe, Reply, Step, crc64_b64, md5_b64, with_fresh_filesystem};
use crate::contracts::cassette::{Header, XmlEtag, project_xml};
use anyhow::Result;
use reqwest::{Method, Url, blocking::Client};
use serde::Deserialize;
use std::time::{Duration, SystemTime};
use uuid::Uuid;

#[derive(Deserialize)]
struct BlobEnumeration {
    #[serde(rename = "Blobs", default)]
    blobs: BlobListNode,
}

#[derive(Default, Deserialize)]
struct BlobListNode {
    #[serde(rename = "Blob", default)]
    items: Vec<BlobItemNode>,
}

#[derive(Deserialize)]
struct BlobItemNode {
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "Properties", default)]
    properties: BlobPropsNode,
}

#[derive(Default, Deserialize)]
struct BlobPropsNode {
    #[serde(rename = "Etag")]
    etag: Option<String>,
}

fn project_blob_list(reply: &Reply, expected_name: Option<(&str, &str)>) -> Body {
    let Ok(parsed) = project_xml::<BlobEnumeration>(&reply.bytes, "EnumerationResults") else {
        return Body::Other;
    };
    let names = parsed
        .blobs
        .items
        .iter()
        .map(|item| item.name.clone())
        .collect();
    let expected_etag = expected_name.map(|(name, etag)| {
        let found = parsed
            .blobs
            .items
            .iter()
            .find(|item| item.name == name)
            .and_then(|item| item.properties.etag.as_deref());
        XmlEtag::observe(found, Some(etag))
    });
    Body::BlobList {
        names,
        expected_etag,
    }
}

/// D-08: Cross-protocol Blob <-> DFS shared namespace, rename, and directory collision guards.
/// Azure rejects DFS Append/Flush on a Blob-created object (`409 InvalidAppendOperation`),
/// so Blob->DFS uses `old/from-blob.txt` and DFS->Blob uses DFS-created `old/from-dfs.txt`.
pub(super) fn blob_interop(
    client: &Client,
    blob: &Url,
    dfs: &Url,
    bearer: &str,
) -> Result<Vec<Exchange>> {
    with_fresh_filesystem(client, dfs, bearer, |fs| {
        let mut p = Probe::new(client, blob, dfs, bearer, fs.clone());

        let blob_bytes = b"blob:";
        let put = Reply::receive(
            p.blob_req(Method::PUT, &format!("{fs}/old/from-blob.txt"))?
                .header("x-ms-blob-type", "BlockBlob")
                .header("content-type", "text/plain")
                .header("content-length", blob_bytes.len().to_string())
                .body(blob_bytes.to_vec()),
            "D-08 blob put",
        )?;
        let e1 = put.etag_value()?;
        p.record(
            Step::BlobPut,
            &put,
            Some(&e1),
            Body::Empty {
                empty: put.bytes.is_empty(),
            },
        );

        let dfs_read = Reply::receive(
            p.dfs_req(Method::GET, &format!("{fs}/old/from-blob.txt"))?,
            "D-08 dfs read blob",
        )?;
        p.record(
            Step::DfsReadBlob,
            &dfs_read,
            Some(&e1),
            Body::Bytes {
                matches: dfs_read.bytes == blob_bytes,
                length: dfs_read.value("content-length", "5"),
                content_range: dfs_read.value("content-range", ""),
                checksum: Header::Missing,
            },
        );

        // Seed an empty DFS-created file for the DFS append -> flush -> Blob read path.
        Probe::setup(
            p.dfs_empty(Method::PUT, &format!("{fs}/old/from-dfs.txt?resource=file"))?
                .header("x-ms-content-type", "text/plain"),
            201,
            "D-08 seed dfs file",
        )?;

        let dfs_bytes = b"dfs-data";
        let dfs_app = Reply::receive(
            p.dfs_req(
                Method::PATCH,
                &format!("{fs}/old/from-dfs.txt?action=append&position=0"),
            )?
            .header("content-length", dfs_bytes.len().to_string())
            .body(dfs_bytes.to_vec()),
            "D-08 dfs append",
        )?;
        p.record(
            Step::DfsAppend,
            &dfs_app,
            None,
            Body::AppendAck {
                empty: dfs_app.bytes.is_empty(),
                server_encrypted: dfs_app.value("x-ms-request-server-encrypted", "true"),
            },
        );

        let dfs_flush = Reply::receive(
            p.dfs_empty(
                Method::PATCH,
                &format!("{fs}/old/from-dfs.txt?action=flush&position=8"),
            )?,
            "D-08 dfs flush",
        )?;
        let e2 = dfs_flush.etag_value()?;
        p.record(
            Step::DfsFlush,
            &dfs_flush,
            Some(&e2),
            Body::Empty {
                empty: dfs_flush.bytes.is_empty(),
            },
        );

        let blob_read = Reply::receive(
            p.blob_req(Method::GET, &format!("{fs}/old/from-dfs.txt"))?,
            "D-08 blob read flushed",
        )?;
        p.record(
            Step::BlobReadFlushed,
            &blob_read,
            Some(&e2),
            Body::Bytes {
                matches: blob_read.bytes == dfs_bytes,
                length: blob_read.value("content-length", "8"),
                content_range: blob_read.value("content-range", ""),
                checksum: Header::Missing,
            },
        );

        let rename = Reply::receive(
            p.dfs_empty(Method::PUT, &format!("{fs}/new"))?
                .header("x-ms-rename-source", format!("/{fs}/old")),
            "D-08 dfs rename prefix",
        )?;
        p.record(
            Step::DfsRenamePrefix,
            &rename,
            None,
            Body::Empty {
                empty: rename.bytes.is_empty(),
            },
        );

        let moved_list = Reply::receive(
            p.blob_req(
                Method::GET,
                &format!("{fs}?restype=container&comp=list&prefix=new/"),
            )?,
            "D-08 blob list moved",
        )?;
        let moved_body = project_blob_list(&moved_list, Some(("new/from-dfs.txt", &e2)));
        p.record(Step::BlobListMoved, &moved_list, None, moved_body);

        let del_dir = Reply::receive(
            p.blob_req(Method::DELETE, &format!("{fs}/new"))?,
            "D-08 reject blob delete populated directory",
        )?;
        let del_body = del_dir.xml_error();
        p.record(Step::RejectBlobDeleteDirectory, &del_dir, None, del_body);

        let put_dir = Reply::receive(
            p.blob_req(Method::PUT, &format!("{fs}/new"))?
                .header("x-ms-blob-type", "BlockBlob")
                .header("content-length", "7")
                .body(b"collide".to_vec()),
            "D-08 reject blob put on directory",
        )?;
        let put_dir_body = put_dir.xml_error();
        p.record(Step::RejectBlobPutOnDirectory, &put_dir, None, put_dir_body);

        let old_list = Reply::receive(
            p.blob_req(
                Method::GET,
                &format!("{fs}?restype=container&comp=list&prefix=old/"),
            )?,
            "D-08 blob list old prefix empty",
        )?;
        let old_body = project_blob_list(&old_list, None);
        p.record(Step::BlobListOldEmpty, &old_list, None, old_body);

        Ok(p.exchanges)
    })
}

/// D-11: ADR-0030 Read File ranged MD5, conflicting Range/x-ms-range, >4 MiB, CRC64, both checksums, IMS/IUS.
pub(super) fn read_range_checksums(
    client: &Client,
    blob: &Url,
    dfs: &Url,
    bearer: &str,
) -> Result<Vec<Exchange>> {
    with_fresh_filesystem(client, dfs, bearer, |fs| {
        let mut p = Probe::new(client, blob, dfs, bearer, fs.clone());
        let payload = b"0123456789abcdef";
        let etag = p.seed_file("check.txt", payload)?;

        let md5_range = Reply::receive(
            p.dfs_req(Method::GET, &format!("{fs}/check.txt"))?
                .header("range", "bytes=0-7")
                .header("x-ms-range-get-content-md5", "true"),
            "D-11 ranged MD5",
        )?;
        let expected_md5 = md5_b64(&payload[0..8]);
        p.record(
            Step::ReadRangeMd5,
            &md5_range,
            Some(&etag),
            Body::Bytes {
                matches: md5_range.bytes == payload[0..8],
                length: md5_range.value("content-length", "8"),
                content_range: md5_range.value("content-range", "bytes 0-7/16"),
                checksum: md5_range.value("content-md5", &expected_md5),
            },
        );

        let conflict = Reply::receive(
            p.dfs_req(Method::GET, &format!("{fs}/check.txt"))?
                .header("range", "bytes=0-3")
                .header("x-ms-range", "bytes=4-7")
                .header("x-ms-range-get-content-md5", "true"),
            "D-11 conflicting Range and x-ms-range",
        )?;
        let expected_md5_2 = md5_b64(&payload[4..8]);
        p.record(
            Step::ReadConflictingRangeMd5,
            &conflict,
            Some(&etag),
            Body::Bytes {
                matches: conflict.bytes == payload[4..8],
                length: conflict.value("content-length", "4"),
                content_range: conflict.value("content-range", "bytes 4-7/16"),
                checksum: conflict.value("content-md5", &expected_md5_2),
            },
        );

        let no_range = Reply::receive(
            p.dfs_req(Method::GET, &format!("{fs}/check.txt"))?
                .header("x-ms-range-get-content-md5", "true"),
            "D-11 MD5 without range",
        )?;
        let no_range_body = no_range.dfs_error();
        p.record(Step::RejectMd5WithoutRange, &no_range, None, no_range_body);

        let over_4mib = Reply::receive(
            p.dfs_req(Method::GET, &format!("{fs}/check.txt"))?
                .header("range", "bytes=0-4194304")
                .header("x-ms-range-get-content-md5", "true"),
            "D-11 MD5 over 4 MiB",
        )?;
        let over_body = over_4mib.dfs_error();
        p.record(Step::RejectMd5Over4MiB, &over_4mib, None, over_body);

        let crc_range = Reply::receive(
            p.dfs_req(Method::GET, &format!("{fs}/check.txt"))?
                .header("range", "bytes=0-3")
                .header("x-ms-range-get-content-crc64", "true"),
            "D-11 ranged CRC64",
        )?;
        let expected_crc = crc64_b64(&payload[0..4]);
        p.record(
            Step::ReadRangeCrc64,
            &crc_range,
            Some(&etag),
            Body::Bytes {
                matches: crc_range.bytes == payload[0..4],
                length: crc_range.value("content-length", "4"),
                content_range: crc_range.value("content-range", "bytes 0-3/16"),
                checksum: crc_range.value("x-ms-content-crc64", &expected_crc),
            },
        );

        let both = Reply::receive(
            p.dfs_req(Method::GET, &format!("{fs}/check.txt"))?
                .header("range", "bytes=0-3")
                .header("x-ms-range-get-content-md5", "true")
                .header("x-ms-range-get-content-crc64", "true"),
            "D-11 both checksums",
        )?;
        let both_body = both.dfs_error();
        p.record(Step::RejectBothChecksums, &both, None, both_body);

        let future = httpdate::fmt_http_date(SystemTime::now() + Duration::from_secs(3600));
        let ims = Reply::receive(
            p.dfs_req(Method::GET, &format!("{fs}/check.txt"))?
                .header("if-modified-since", &future),
            "D-11 If-Modified-Since",
        )?;
        p.record(
            Step::ReadIfModifiedSince,
            &ims,
            None,
            Body::Empty {
                empty: ims.bytes.is_empty(),
            },
        );

        let past = httpdate::fmt_http_date(SystemTime::now() - Duration::from_secs(3600));
        let ius = Reply::receive(
            p.dfs_req(Method::GET, &format!("{fs}/check.txt"))?
                .header("if-unmodified-since", &past),
            "D-11 If-Unmodified-Since",
        )?;
        let ius_body = ius.dfs_error();
        p.record(Step::ReadIfUnmodifiedSince, &ius, None, ius_body);

        Ok(p.exchanges)
    })
}

/// D-17: ADR-0044 Append Data path existence (missing file, missing parent, existing directory).
pub(super) fn append_existence(
    client: &Client,
    blob: &Url,
    dfs: &Url,
    bearer: &str,
) -> Result<Vec<Exchange>> {
    with_fresh_filesystem(client, dfs, bearer, |fs| {
        let mut p = Probe::new(client, blob, dfs, bearer, fs.clone());
        Probe::setup(
            p.dfs_empty(Method::PUT, &format!("{fs}/folder?resource=directory"))?,
            201,
            "D-17 seed folder",
        )?;

        let miss_file = Reply::receive(
            p.dfs_req(
                Method::PATCH,
                &format!("{fs}/missing.txt?action=append&position=0"),
            )?
            .header("content-length", "1")
            .body(b"x".to_vec()),
            "D-17 append missing file",
        )?;
        let miss_file_body = miss_file.dfs_error();
        p.record(
            Step::RejectAppendMissingFile,
            &miss_file,
            None,
            miss_file_body,
        );

        let head_file = Reply::receive(
            p.dfs_req(Method::HEAD, &format!("{fs}/missing.txt"))?,
            "D-17 head missing file",
        )?;
        p.record(
            Step::CheckMissingFileAbsent,
            &head_file,
            None,
            Body::Empty {
                empty: head_file.bytes.is_empty(),
            },
        );

        let miss_parent = Reply::receive(
            p.dfs_req(
                Method::PATCH,
                &format!("{fs}/nope/child.txt?action=append&position=0"),
            )?
            .header("content-length", "1")
            .body(b"x".to_vec()),
            "D-17 append missing parent",
        )?;
        let miss_parent_body = miss_parent.dfs_error();
        p.record(
            Step::RejectAppendMissingParent,
            &miss_parent,
            None,
            miss_parent_body,
        );

        let head_parent = Reply::receive(
            p.dfs_req(Method::HEAD, &format!("{fs}/nope"))?,
            "D-17 head missing parent",
        )?;
        p.record(
            Step::CheckMissingParentAbsent,
            &head_parent,
            None,
            Body::Empty {
                empty: head_parent.bytes.is_empty(),
            },
        );

        let on_dir = Reply::receive(
            p.dfs_req(
                Method::PATCH,
                &format!("{fs}/folder?action=append&position=0"),
            )?
            .header("content-length", "1")
            .body(b"x".to_vec()),
            "D-17 append existing directory",
        )?;
        let on_dir_body = on_dir.dfs_error();
        p.record(Step::RejectAppendDirectory, &on_dir, None, on_dir_body);

        Ok(p.exchanges)
    })
}

/// D-18: ADR-0050 Append Data with flush=true (17 exchanges; resolves WD-041).
pub(super) fn append_flush(
    client: &Client,
    blob: &Url,
    dfs: &Url,
    bearer: &str,
) -> Result<Vec<Exchange>> {
    with_fresh_filesystem(client, dfs, bearer, |fs| {
        let mut p = Probe::new(client, blob, dfs, bearer, fs.clone());

        let created = Reply::receive(
            p.dfs_empty(Method::PUT, &format!("{fs}/one.txt?resource=file"))?
                .header("x-ms-content-type", "text/plain"),
            "D-18 create empty file",
        )?;
        p.record(
            Step::CreateEmptyFile,
            &created,
            None,
            Body::Empty {
                empty: created.bytes.is_empty(),
            },
        );

        let chunk1 = b"hello ";
        let app1 = Reply::receive(
            p.dfs_req(
                Method::PATCH,
                &format!("{fs}/one.txt?action=append&position=0&flush=true"),
            )?
            .header("content-length", chunk1.len().to_string())
            .body(chunk1.to_vec()),
            "D-18 append flush=true at 0",
        )?;
        let e1 = app1.etag_value()?;
        p.record(
            Step::AppendFlushZero,
            &app1,
            Some(&e1),
            Body::AppendAck {
                empty: app1.bytes.is_empty(),
                server_encrypted: app1.value("x-ms-request-server-encrypted", "true"),
            },
        );

        let dfs1 = Reply::receive(
            p.dfs_req(Method::GET, &format!("{fs}/one.txt"))?,
            "D-18 dfs read single RTT",
        )?;
        p.record(
            Step::ReadDfsSingleRtt,
            &dfs1,
            Some(&e1),
            Body::Bytes {
                matches: dfs1.bytes == chunk1,
                length: dfs1.value("content-length", "6"),
                content_range: dfs1.value("content-range", ""),
                checksum: Header::Missing,
            },
        );

        let blob1 = Reply::receive(
            p.blob_req(Method::GET, &format!("{fs}/one.txt"))?,
            "D-18 blob read single RTT",
        )?;
        p.record(
            Step::ReadBlobSingleRtt,
            &blob1,
            Some(&e1),
            Body::Bytes {
                matches: blob1.bytes == chunk1,
                length: blob1.value("content-length", "6"),
                content_range: blob1.value("content-range", ""),
                checksum: Header::Missing,
            },
        );

        let chunk2 = b"wor";
        let app2 = Reply::receive(
            p.dfs_req(
                Method::PATCH,
                &format!("{fs}/one.txt?action=append&position=6&flush=false"),
            )?
            .header("content-length", chunk2.len().to_string())
            .body(chunk2.to_vec()),
            "D-18 append flush=false",
        )?;
        p.record(
            Step::AppendNoFlush,
            &app2,
            None,
            Body::AppendAck {
                empty: app2.bytes.is_empty(),
                server_encrypted: app2.value("x-ms-request-server-encrypted", "true"),
            },
        );

        let unpub = Reply::receive(
            p.dfs_req(Method::GET, &format!("{fs}/one.txt"))?,
            "D-18 read unpublished",
        )?;
        p.record(
            Step::ReadUnpublished,
            &unpub,
            Some(&e1),
            Body::Bytes {
                matches: unpub.bytes == chunk1,
                length: unpub.value("content-length", "6"),
                content_range: unpub.value("content-range", ""),
                checksum: Header::Missing,
            },
        );

        let chunk3 = b"ld";
        let app3 = Reply::receive(
            p.dfs_req(
                Method::PATCH,
                &format!("{fs}/one.txt?action=append&position=9&flush=true"),
            )?
            .header("content-length", chunk3.len().to_string())
            .body(chunk3.to_vec()),
            "D-18 append flush=true continuation",
        )?;
        let e2 = app3.etag_value()?;
        p.record(
            Step::AppendFlushContinuation,
            &app3,
            Some(&e2),
            Body::AppendAck {
                empty: app3.bytes.is_empty(),
                server_encrypted: app3.value("x-ms-request-server-encrypted", "true"),
            },
        );

        let pub_both = Reply::receive(
            p.dfs_req(Method::GET, &format!("{fs}/one.txt"))?,
            "D-18 read published both",
        )?;
        p.record(
            Step::ReadPublishedBoth,
            &pub_both,
            Some(&e2),
            Body::Bytes {
                matches: pub_both.bytes == b"hello world",
                length: pub_both.value("content-length", "11"),
                content_range: pub_both.value("content-range", ""),
                checksum: Header::Missing,
            },
        );

        let bad_flush = Reply::receive(
            p.dfs_req(
                Method::PATCH,
                &format!("{fs}/one.txt?action=append&position=11&flush=maybe"),
            )?
            .header("content-length", "1")
            .body(b"x".to_vec()),
            "D-18 flush=maybe",
        )?;
        let bad_flush_body = bad_flush.dfs_error();
        p.record(Step::RejectBadFlushValue, &bad_flush, None, bad_flush_body);

        let gap = Reply::receive(
            p.dfs_req(
                Method::PATCH,
                &format!("{fs}/one.txt?action=append&position=20&flush=true"),
            )?
            .header("content-length", "1")
            .body(b"x".to_vec()),
            "D-18 gap with flush=true",
        )?;
        let gap_body = gap.dfs_error();
        p.record(Step::RejectFlushGapAppend, &gap, None, gap_body);

        let after_gap = Reply::receive(
            p.dfs_req(Method::GET, &format!("{fs}/one.txt"))?,
            "D-18 read unchanged after gap",
        )?;
        p.record(
            Step::ReadAfterGapUnchanged,
            &after_gap,
            Some(&e2),
            Body::Bytes {
                matches: after_gap.bytes == b"hello world",
                length: after_gap.value("content-length", "11"),
                content_range: after_gap.value("content-range", ""),
                checksum: Header::Missing,
            },
        );

        let wrong_md5 = md5_b64(b"mismatch");
        let bad_md5 = Reply::receive(
            p.dfs_req(
                Method::PATCH,
                &format!("{fs}/one.txt?action=append&position=11&flush=true"),
            )?
            .header("content-md5", &wrong_md5)
            .header("content-length", "1")
            .body(b"x".to_vec()),
            "D-18 wrong Content-MD5",
        )?;
        let bad_md5_body = bad_md5.dfs_error();
        p.record(Step::RejectWrongMd5Flush, &bad_md5, None, bad_md5_body);

        let lid = Uuid::new_v4().to_string();
        let acq = Reply::receive(
            p.dfs_req(
                Method::PATCH,
                &format!("{fs}/one.txt?action=append&position=11&flush=true"),
            )?
            .header("x-ms-lease-action", "acquire")
            .header("x-ms-lease-duration", "15")
            .header("x-ms-proposed-lease-id", &lid)
            .header("content-length", "1")
            .body(b"!".to_vec()),
            "D-18 append flush=true lease acquire",
        )?;
        let e3 = acq.etag_value()?;
        p.record(
            Step::AppendFlushAcquireLease,
            &acq,
            Some(&e3),
            Body::AppendAck {
                empty: acq.bytes.is_empty(),
                server_encrypted: acq.value("x-ms-request-server-encrypted", "true"),
            },
        );

        let rel = Reply::receive(
            p.dfs_req(
                Method::PATCH,
                &format!("{fs}/one.txt?action=append&position=12&flush=true"),
            )?
            .header("x-ms-lease-action", "release")
            .header("x-ms-lease-id", &lid)
            .header("content-length", "1")
            .body(b"?".to_vec()),
            "D-18 append flush=true lease release",
        )?;
        let e4 = rel.etag_value()?;
        p.record(
            Step::AppendFlushReleaseLease,
            &rel,
            Some(&e4),
            Body::AppendAck {
                empty: rel.bytes.is_empty(),
                server_encrypted: rel.value("x-ms-request-server-encrypted", "true"),
            },
        );

        let bad_rel = Reply::receive(
            p.dfs_req(
                Method::PATCH,
                &format!("{fs}/one.txt?action=append&position=13&flush=false"),
            )?
            .header("x-ms-lease-action", "release")
            .header("x-ms-lease-id", &lid)
            .header("content-length", "1")
            .body(b"z".to_vec()),
            "D-18 lease release with flush=false",
        )?;
        let bad_rel_body = bad_rel.dfs_error();
        p.record(
            Step::RejectReleaseWithoutFlush,
            &bad_rel,
            None,
            bad_rel_body,
        );

        let bad_ct = Reply::receive(
            p.dfs_req(
                Method::PATCH,
                &format!("{fs}/one.txt?action=append&position=13&flush=true"),
            )?
            .header("x-ms-content-type", "text/plain")
            .header("content-length", "1")
            .body(b"z".to_vec()),
            "D-18 x-ms-content-type on append",
        )?;
        let bad_ct_body = bad_ct.dfs_error();
        p.record(Step::RejectContentTypeOnAppend, &bad_ct, None, bad_ct_body);

        let closed = Reply::receive(
            p.dfs_req(
                Method::PATCH,
                &format!("{fs}/one.txt?action=append&position=13&flush=true&close=true"),
            )?
            .header("content-length", "1")
            .body(b".".to_vec()),
            "D-18 append flush=true close=true",
        )?;
        let e5 = closed.etag_value()?;
        p.record(
            Step::AppendFlushCloseTrue,
            &closed,
            Some(&e5),
            Body::AppendAck {
                empty: closed.bytes.is_empty(),
                server_encrypted: closed.value("x-ms-request-server-encrypted", "true"),
            },
        );

        Ok(p.exchanges)
    })
}
