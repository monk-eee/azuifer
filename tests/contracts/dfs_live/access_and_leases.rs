use super::{
    Body, Exchange, Probe, Reply, Step,
    core::{project_paths, urlencode},
    sign_directory_sas, with_fresh_filesystem,
};
use crate::contracts::{
    cassette::{Header, header},
    delegation_key_document, iso, request,
};
use anyhow::{Context as _, Result};
use reqwest::{Method, Url, blocking::Client};
use std::collections::BTreeMap;
use uuid::Uuid;

fn project_recursive(reply: &Reply) -> Body {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&reply.bytes) else {
        return Body::Other;
    };
    let (Some(dirs), Some(files), Some(failures), Some(failed)) = (
        value["directoriesSuccessful"].as_u64(),
        value["filesSuccessful"].as_u64(),
        value["failureCount"].as_u64(),
        value["failedEntries"].as_array(),
    ) else {
        return Body::Other;
    };
    Body::RecursiveAcl {
        continuation: reply
            .field("x-ms-continuation")
            .is_some_and(|token| !token.is_empty()),
        directories_successful: dirs,
        files_successful: files,
        failure_count: failures,
        failed_empty: failed.is_empty(),
        namespace_enabled: reply.value("x-ms-namespace-enabled", "true"),
    }
}

/// D-06: Set Access Control Recursive with bounded page, resume, verify, modify, remove, unaffected sibling.
pub(super) fn acl_recursive(
    client: &Client,
    blob: &Url,
    dfs: &Url,
    bearer: &str,
) -> Result<Vec<Exchange>> {
    const NAMED_OID: &str = "00000000-0000-0000-0000-000000000001";
    with_fresh_filesystem(client, dfs, bearer, |fs| {
        let mut p = Probe::new(client, blob, dfs, bearer, fs.clone());
        p.seed_file("tree/sub/leaf.txt", b"leaf")?;
        p.seed_file("outside/keep.txt", b"keep")?;

        let set_acl = "user::rwx,group::r-x,other::r--";
        let page1 = Reply::receive(
            p.dfs_empty(
                Method::PATCH,
                &format!("{fs}/tree?action=setAccessControlRecursive&mode=set&maxRecords=2"),
            )?
            .header("x-ms-acl", set_acl),
            "D-06 set ACL recursive page 1",
        )?;
        let token = page1
            .field("x-ms-continuation")
            .context("D-06 missing continuation on first ACL recursive page")?
            .to_owned();
        let body1 = project_recursive(&page1);
        p.record(Step::SetAclRecursiveFirst, &page1, None, body1);

        let page2 = Reply::receive(
            p.dfs_empty(
                Method::PATCH,
                &format!(
                    "{fs}/tree?action=setAccessControlRecursive&mode=set&maxRecords=2&continuation={}",
                    urlencode(&token)
                ),
            )?
            .header("x-ms-acl", set_acl),
            "D-06 set ACL recursive page 2",
        )?;
        let body2 = project_recursive(&page2);
        p.record(Step::SetAclRecursiveNext, &page2, None, body2);

        let leaf_acl = Reply::receive(
            p.dfs_req(
                Method::HEAD,
                &format!("{fs}/tree/sub/leaf.txt?action=getAccessControl"),
            )?,
            "D-06 verify descendant ACL",
        )?;
        let has_other_r = leaf_acl
            .field("x-ms-acl")
            .is_some_and(|acl| acl.split(',').any(|entry| entry == "other::r--"));
        p.record(
            Step::VerifyDescendantAcl,
            &leaf_acl,
            None,
            Body::PathHead {
                empty: leaf_acl.bytes.is_empty(),
                length: Header::Missing,
                resource_type: Header::Missing,
                properties: Header::Missing,
                expiry: Header::Missing,
                acl_matches: Some(has_other_r),
            },
        );

        let modified = Reply::receive(
            p.dfs_empty(
                Method::PATCH,
                &format!("{fs}/tree?action=setAccessControlRecursive&mode=modify"),
            )?
            .header("x-ms-acl", format!("user:{NAMED_OID}:r-x")),
            "D-06 modify ACL recursive",
        )?;
        let mod_body = project_recursive(&modified);
        p.record(Step::ModifyAclRecursive, &modified, None, mod_body);

        let removed = Reply::receive(
            p.dfs_empty(
                Method::PATCH,
                &format!("{fs}/tree?action=setAccessControlRecursive&mode=remove"),
            )?
            .header("x-ms-acl", format!("user:{NAMED_OID}")),
            "D-06 remove ACL recursive",
        )?;
        let rem_body = project_recursive(&removed);
        p.record(Step::RemoveAclRecursive, &removed, None, rem_body);

        let outside_acl = Reply::receive(
            p.dfs_req(
                Method::HEAD,
                &format!("{fs}/outside/keep.txt?action=getAccessControl"),
            )?,
            "D-06 verify unaffected sibling ACL",
        )?;
        let unaffected = outside_acl.field("x-ms-acl").is_some_and(|acl| {
            acl.split(',').any(|entry| entry == "other::---") && !acl.contains(NAMED_OID)
        });
        p.record(
            Step::VerifyUnaffectedAcl,
            &outside_acl,
            None,
            Body::PathHead {
                empty: outside_acl.bytes.is_empty(),
                length: Header::Missing,
                resource_type: Header::Missing,
                properties: Header::Missing,
                expiry: Header::Missing,
                acl_matches: Some(unaffected),
            },
        );

        Ok(p.exchanges)
    })
}

/// D-07: Lease Path acquire, append guard, append with lease, rename guard, release, rename, verify data.
pub(super) fn lease_path(
    client: &Client,
    blob: &Url,
    dfs: &Url,
    bearer: &str,
) -> Result<Vec<Exchange>> {
    with_fresh_filesystem(client, dfs, bearer, |fs| {
        let mut p = Probe::new(client, blob, dfs, bearer, fs.clone());
        let initial_etag = p.seed_file("leased.txt", b"init")?;
        let lease_id = Uuid::new_v4().to_string();

        let acquired = Reply::receive(
            p.dfs_empty(Method::POST, &format!("{fs}/leased.txt"))?
                .header("x-ms-lease-action", "acquire")
                .header("x-ms-lease-duration", "30")
                .header("x-ms-proposed-lease-id", &lease_id),
            "D-07 acquire lease",
        )?;
        p.record(
            Step::AcquireLease,
            &acquired,
            Some(&initial_etag),
            Body::Lease {
                empty: acquired.bytes.is_empty(),
                lease_id: acquired.value("x-ms-lease-id", &lease_id),
            },
        );

        let no_lease_app = Reply::receive(
            p.dfs_req(
                Method::PATCH,
                &format!("{fs}/leased.txt?action=append&position=4&flush=true"),
            )?
            .header("content-length", "3")
            .body(b"+no".to_vec()),
            "D-07 reject append without lease",
        )?;
        let no_lease_body = no_lease_app.dfs_error();
        p.record(
            Step::RejectAppendWithoutLease,
            &no_lease_app,
            None,
            no_lease_body,
        );

        let with_lease = Reply::receive(
            p.dfs_req(
                Method::PATCH,
                &format!("{fs}/leased.txt?action=append&position=4&flush=true"),
            )?
            .header("x-ms-lease-id", &lease_id)
            .header("content-length", "3")
            .body(b"+ok".to_vec()),
            "D-07 append with lease",
        )?;
        let updated_etag = with_lease.etag_value()?;
        p.record(
            Step::AppendWithLease,
            &with_lease,
            Some(&updated_etag),
            Body::AppendAck {
                empty: with_lease.bytes.is_empty(),
                server_encrypted: with_lease.value("x-ms-request-server-encrypted", "true"),
            },
        );

        let no_lease_ren = Reply::receive(
            p.dfs_empty(Method::PUT, &format!("{fs}/moved.txt"))?
                .header("x-ms-rename-source", format!("/{fs}/leased.txt")),
            "D-07 reject rename without lease",
        )?;
        let no_ren_body = no_lease_ren.dfs_error();
        p.record(
            Step::RejectRenameWithoutLease,
            &no_lease_ren,
            None,
            no_ren_body,
        );

        let released = Reply::receive(
            p.dfs_empty(Method::POST, &format!("{fs}/leased.txt"))?
                .header("x-ms-lease-action", "release")
                .header("x-ms-lease-id", &lease_id),
            "D-07 release lease",
        )?;
        p.record(
            Step::ReleaseLease,
            &released,
            Some(&updated_etag),
            Body::Empty {
                empty: released.bytes.is_empty(),
            },
        );

        let renamed = Reply::receive(
            p.dfs_empty(Method::PUT, &format!("{fs}/moved.txt"))?
                .header("x-ms-rename-source", format!("/{fs}/leased.txt")),
            "D-07 rename after release",
        )?;
        let moved_etag = renamed.etag_value()?;
        p.record(
            Step::RenameAfterRelease,
            &renamed,
            Some(&moved_etag),
            Body::Empty {
                empty: renamed.bytes.is_empty(),
            },
        );

        let verified = Reply::receive(
            p.dfs_req(Method::GET, &format!("{fs}/moved.txt"))?,
            "D-07 verify data",
        )?;
        p.record(
            Step::VerifyRenamedData,
            &verified,
            Some(&moved_etag),
            Body::Bytes {
                matches: verified.bytes == b"init+ok",
                length: verified.value("content-length", "7"),
                content_range: verified.value("content-range", ""),
                checksum: Header::Missing,
            },
        );

        Ok(p.exchanges)
    })
}

/// D-09: Directory-scoped UserDelegationSAS (sr=d, sdd=2).
pub(super) fn directory_sas(
    client: &Client,
    account: &str,
    blob: &Url,
    dfs: &Url,
    bearer: &str,
) -> Result<Vec<Exchange>> {
    with_fresh_filesystem(client, dfs, bearer, |fs| {
        let mut p = Probe::new(client, blob, dfs, bearer, fs.clone());
        let mut inside_etag = p.seed_file("scope/sub/inside.txt", b"inside-data")?;
        p.seed_file("other/outside.txt", b"outside-data")?;
        // Grant traverse+read permissions so the test isolates directory SAS scope
        // (`sr=d`, `sdd=2`, `sp=rl`) independently of delegating-user RBAC propagation.
        for (path, mode, update_etag) in [
            (format!("{fs}/?action=setAccessControl"), "0755", false),
            (format!("{fs}/scope?action=setAccessControl"), "0755", false),
            (
                format!("{fs}/scope/sub?action=setAccessControl"),
                "0755",
                false,
            ),
            (
                format!("{fs}/scope/sub/inside.txt?action=setAccessControl"),
                "0644",
                true,
            ),
            (format!("{fs}/other?action=setAccessControl"), "0755", false),
            (
                format!("{fs}/other/outside.txt?action=setAccessControl"),
                "0644",
                false,
            ),
        ] {
            let reply = Probe::setup(
                p.dfs_empty(Method::PATCH, &path)?
                    .header("x-ms-permissions", mode),
                200,
                "D-09 grant read/traverse permissions for SAS scope test",
            )?;
            if update_etag {
                inside_etag = reply.etag_value()?;
            }
        }

        let expiry = iso(900);
        let key = delegation_key_document(client, blob, bearer, &expiry)?;
        let sas = sign_directory_sas(&key, account, &fs, "scope/sub", "rl", &expiry)?;

        let read1 = Reply::receive(
            request(
                client,
                Method::GET,
                dfs.join(&format!("{fs}/scope/sub/inside.txt?{sas}"))?,
            ),
            "D-09 read inside directory",
        )?;
        p.record(
            Step::SasReadInside,
            &read1,
            Some(&inside_etag),
            Body::Bytes {
                matches: read1.bytes == b"inside-data",
                length: read1.value("content-length", "11"),
                content_range: read1.value("content-range", ""),
                checksum: Header::Missing,
            },
        );

        let list = Reply::receive(
            request(
                client,
                Method::GET,
                dfs.join(&format!(
                    "{fs}?resource=filesystem&directory=scope/sub&recursive=false&{sas}"
                ))?,
            ),
            "D-09 list within signed directory",
        )?;
        let mut expected = BTreeMap::new();
        expected.insert("scope/sub/inside.txt", inside_etag.as_str());
        let list_body = project_paths(&list, &expected);
        p.record(Step::SasListDirectory, &list, None, list_body);

        let outside = Reply::receive(
            request(
                client,
                Method::GET,
                dfs.join(&format!("{fs}/other/outside.txt?{sas}"))?,
            ),
            "D-09 deny outside directory",
        )?;
        let outside_body = outside.dfs_error();
        p.record(Step::SasDenyOutside, &outside, None, outside_body);

        let deny_write = Reply::receive(
            request(
                client,
                Method::PATCH,
                dfs.join(&format!(
                    "{fs}/scope/sub/inside.txt?action=append&position=11&flush=true&{sas}"
                ))?,
            )
            .header("content-length", "1")
            .body(b"!".to_vec()),
            "D-09 deny write with read-only SAS",
        )?;
        let write_body = deny_write.dfs_error();
        p.record(Step::SasDenyWrite, &deny_write, None, write_body);

        let read_back = Reply::receive(
            request(
                client,
                Method::GET,
                dfs.join(&format!("{fs}/scope/sub/inside.txt?{sas}"))?,
            ),
            "D-09 signed read back",
        )?;
        p.record(
            Step::SasReadBack,
            &read_back,
            Some(&inside_etag),
            Body::Bytes {
                matches: read_back.bytes == b"inside-data",
                length: read_back.value("content-length", "11"),
                content_range: read_back.value("content-range", ""),
                checksum: Header::Missing,
            },
        );

        Ok(p.exchanges)
    })
}

/// D-10: Set/Get Path Properties, stale condition, byte-range read, past EOF, read unchanged.
pub(super) fn path_properties_range(
    client: &Client,
    blob: &Url,
    dfs: &Url,
    bearer: &str,
) -> Result<Vec<Exchange>> {
    with_fresh_filesystem(client, dfs, bearer, |fs| {
        let mut p = Probe::new(client, blob, dfs, bearer, fs.clone());
        let payload = b"0123456789abcdef";
        p.seed_file("props.txt", payload)?;

        let prop_val = "tag=dmFsdWU=";
        let set = Reply::receive(
            p.dfs_empty(
                Method::PATCH,
                &format!("{fs}/props.txt?action=setProperties"),
            )?
            .header("x-ms-properties", prop_val)
            .header("x-ms-content-type", "text/plain"),
            "D-10 set path properties",
        )?;
        let etag = set.etag_value()?;
        p.record(
            Step::SetPathProperties,
            &set,
            Some(&etag),
            Body::Empty {
                empty: set.bytes.is_empty(),
            },
        );

        let head = Reply::receive(
            p.dfs_req(Method::HEAD, &format!("{fs}/props.txt"))?,
            "D-10 get path properties",
        )?;
        p.record(
            Step::GetPathProperties,
            &head,
            Some(&etag),
            Body::PathHead {
                empty: head.bytes.is_empty(),
                length: head.value("content-length", "16"),
                resource_type: head.value("x-ms-resource-type", "file"),
                properties: head.value("x-ms-properties", prop_val),
                expiry: header(&head.headers, "x-ms-expiry-time", |_| true),
                acl_matches: None,
            },
        );

        let stale = Reply::receive(
            p.dfs_empty(
                Method::PATCH,
                &format!("{fs}/props.txt?action=setProperties"),
            )?
            .header("if-match", "\"0x000000000000001\"")
            .header("x-ms-properties", "tag=YmFk"),
            "D-10 reject stale condition",
        )?;
        let stale_body = stale.dfs_error();
        p.record(Step::RejectStaleProperties, &stale, None, stale_body);

        let ranged = Reply::receive(
            p.dfs_req(Method::GET, &format!("{fs}/props.txt"))?
                .header("range", "bytes=4-9"),
            "D-10 byte-range read",
        )?;
        p.record(
            Step::ReadByteRange,
            &ranged,
            Some(&etag),
            Body::Bytes {
                matches: ranged.bytes == b"456789",
                length: ranged.value("content-length", "6"),
                content_range: ranged.value("content-range", "bytes 4-9/16"),
                checksum: Header::Missing,
            },
        );

        let past = Reply::receive(
            p.dfs_req(Method::GET, &format!("{fs}/props.txt"))?
                .header("range", "bytes=100-120"),
            "D-10 reject range past EOF",
        )?;
        let past_body = past.range_error("bytes */16");
        p.record(Step::RejectRangePastEof, &past, None, past_body);

        let full = Reply::receive(
            p.dfs_req(Method::GET, &format!("{fs}/props.txt"))?,
            "D-10 read unchanged",
        )?;
        p.record(
            Step::ReadUnchanged,
            &full,
            Some(&etag),
            Body::Bytes {
                matches: full.bytes == payload,
                length: full.value("content-length", "16"),
                content_range: full.value("content-range", ""),
                checksum: Header::Missing,
            },
        );

        Ok(p.exchanges)
    })
}
