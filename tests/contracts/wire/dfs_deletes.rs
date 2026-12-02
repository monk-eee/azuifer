//! Data Lake path soft delete (recording-plan row D-21): runs on an HNS account, so it needs both
//! the Blob and the Data Lake endpoints. Undelete is a Blob-host request; the Data Lake host
//! refuses it.

use super::{
    Case, Cassette, Expect, Show,
    probe::{Call, Probe},
};
use crate::contracts::{
    cassette::{ApiVersion, Source},
    finish_cleanup, send,
};
use anyhow::{Context as _, Result, ensure};
use reqwest::{Method, Url, blocking::Client};
use uuid::Uuid;

const RETENTION: &str = "<?xml version=\"1.0\" encoding=\"utf-8\"?><StorageServiceProperties><DeleteRetentionPolicy><Enabled>true</Enabled><Days>1</Days></DeleteRetentionPolicy></StorageServiceProperties>";
const PUT: Method = Method::PUT;
const GET: Method = Method::GET;
const HEAD: Method = Method::HEAD;
const PATCH: Method = Method::PATCH;
const DELETE: Method = Method::DELETE;

const DELETED: Show<'static> = Show {
    present: &["x-ms-deletion-id"],
    exact: &["content-length"],
    body: Expect::Empty,
};
const LISTING: Show<'static> = Show {
    present: &[],
    exact: &["content-type"],
    body: Expect::Leaves,
};
const RESTORED: Show<'static> = Show {
    present: &[],
    exact: &["x-ms-resource-type", "content-length"],
    body: Expect::Empty,
};
const READ: Show<'static> = Show {
    present: &["etag"],
    exact: &["x-ms-resource-type"],
    body: Expect::Bytes(b"AZUIFER-"),
};

fn undelete_from(id: &str) -> String {
    format!("?deletionid={id}")
}

impl Probe<'_> {
    fn dfs_setup(&self, call: Call, status: u16, phase: &'static str) -> Result<()> {
        self.setup(call.dfs(), status, phase)
    }

    /// Row D-04: Delete Path on a non-empty directory, with and without `recursive`.
    pub(super) fn path_delete(&mut self) -> Result<()> {
        for (path, phase) in [
            ("/tree/sub/a.txt?resource=file", "create the nested file"),
            ("/keep.txt?resource=file", "create the sibling file"),
        ] {
            self.dfs_setup(Call::blob(PUT, path), 201, phase)?;
        }
        self.step(
            "Delete Path of a non-empty directory without recursive",
            Call::blob(DELETE, "/tree?recursive=false").dfs(),
            Show::default(),
        )?;
        self.step(
            "Delete Path of the directory recursively",
            Call::blob(DELETE, "/tree?recursive=true").dfs(),
            Show {
                present: &[],
                exact: &["content-length"],
                body: Expect::Empty,
            },
        )?;
        self.step(
            "Get Path Properties of the deleted directory",
            Call::blob(HEAD, "/tree").dfs(),
            Show::default(),
        )?;
        self.step(
            "Get Path Properties of a file under the deleted directory",
            Call::blob(HEAD, "/tree/sub/a.txt").dfs(),
            Show::default(),
        )?;
        self.step(
            "Get Path Properties of the sibling file",
            Call::blob(HEAD, "/keep.txt").dfs(),
            Show {
                present: &["etag"],
                exact: &["x-ms-resource-type"],
                body: Expect::Empty,
            },
        )?;
        Ok(())
    }

    /// Row D-21: soft-deleted paths, their deletion IDs, and Undelete Path.
    pub(super) fn path_soft_delete(&mut self) -> Result<()> {
        self.dfs_setup(
            Call::blob(PUT, "/dir/a.txt?resource=file"),
            201,
            "create the file",
        )?;
        self.dfs_setup(
            Call::blob(PATCH, "/dir/a.txt?action=append&position=0").body(b"AZUIFER-"),
            202,
            "append to the file",
        )?;
        self.dfs_setup(
            Call::blob(PATCH, "/dir/a.txt?action=flush&position=8"),
            200,
            "flush the file",
        )?;
        let file = self.step(
            "Delete Path of the file",
            Call::blob(DELETE, "/dir/a.txt").dfs(),
            DELETED,
        )?;
        let file_id = deletion_id(&file)?;
        let dir = self.step(
            "Delete Path of the directory recursively",
            Call::blob(DELETE, "/dir?recursive=true").dfs(),
            DELETED,
        )?;
        let dir_id = deletion_id(&dir)?;
        self.step(
            "List deleted paths on the Data Lake endpoint",
            Call::blob(GET, "?resource=filesystem&showDeleted=true&recursive=true").dfs(),
            Show {
                body: Expect::Rows("paths"),
                ..Show::default()
            },
        )?;
        self.step(
            "List deleted blobs on the Blob endpoint",
            Call::blob(GET, "?restype=container&comp=list&showonly=deleted"),
            LISTING,
        )?;
        self.step(
            "Undelete Path of the file while its parent is deleted",
            Call::blob(PUT, "/dir/a.txt?comp=undelete")
                .header("x-ms-undelete-source", &undelete_from(&file_id)),
            Show::default(),
        )?;
        self.step(
            "Undelete Path with an unknown deletion ID",
            Call::blob(PUT, "/dir/a.txt?comp=undelete")
                .header("x-ms-undelete-source", &undelete_from("00000000000000000")),
            Show::default(),
        )?;
        self.step(
            "Undelete Path of the directory",
            Call::blob(PUT, "/dir?comp=undelete")
                .header("x-ms-undelete-source", &undelete_from(&dir_id)),
            RESTORED,
        )?;
        self.step(
            "Undelete Path of the file",
            Call::blob(PUT, "/dir/a.txt?comp=undelete")
                .header("x-ms-undelete-source", &undelete_from(&file_id)),
            RESTORED,
        )?;
        self.step(
            "Read the restored file through the Data Lake endpoint",
            Call::blob(GET, "/dir/a.txt").dfs(),
            READ,
        )?;
        self.step(
            "Read the restored file through the Blob endpoint",
            Call::blob(GET, "/dir/a.txt"),
            READ,
        )?;
        self.step(
            "Undelete Path with comp=undelete on the Data Lake endpoint",
            Call::blob(PUT, "/dir/a.txt?comp=undelete")
                .dfs()
                .header("x-ms-undelete-source", &undelete_from(&file_id)),
            Show::default(),
        )?;
        self.step(
            "Undelete Path with action=undelete on the Data Lake endpoint",
            Call::blob(PUT, "/dir/a.txt?action=undelete")
                .dfs()
                .header("x-ms-undelete-source", &undelete_from(&file_id)),
            Show::default(),
        )?;
        Ok(())
    }
}

fn deletion_id(reply: &super::Reply) -> Result<String> {
    reply
        .headers
        .get("x-ms-deletion-id")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
        .context("Delete Path returned no deletion ID")
}

/// Runs the journey on a fresh filesystem of the HNS account.
pub(super) fn observe_hns(
    client: &Client,
    blob: &Url,
    dfs: &Url,
    bearer: &str,
    source: Source,
    case: Case,
) -> Result<Cassette> {
    let fs = format!("azuifer-dfs-{}", Uuid::new_v4().simple());
    let call = |method: Method, status: u16, phase: &'static str| -> Result<()> {
        let response = send(
            client
                .request(method, dfs.join(&format!("{fs}?resource=filesystem"))?)
                .header("x-ms-version", super::probe::BASELINE)
                .bearer_auth(bearer)
                .header("content-length", "0"),
            phase,
        )?;
        ensure!(
            response.status().as_u16() == status,
            "{phase}: HTTP {}",
            response.status()
        );
        Ok(())
    };
    call(PUT, 201, "create the test filesystem")?;
    if source == Source::Synthetic {
        // The Azure account is created with a one-day delete retention policy.
        let enabled = send(
            client
                .request(PUT, blob.join("?restype=service&comp=properties")?)
                .header("x-ms-version", super::probe::BASELINE)
                .bearer_auth(bearer)
                .body(RETENTION),
            "enable delete retention",
        )?;
        ensure!(
            enabled.status().as_u16() == 202,
            "enable delete retention: HTTP {}",
            enabled.status()
        );
    }
    let outcome = (|| {
        let mut probe = Probe::new(client, blob, bearer, &fs).with_dfs(dfs.clone());
        match case {
            Case::DfsPathSoftDelete => probe.path_soft_delete()?,
            Case::DfsPathDelete => probe.path_delete()?,
            _ => anyhow::bail!("{case:?} is not an HNS case"),
        }
        Ok(Cassette {
            schema_version: 1,
            api_version: ApiVersion::Baseline,
            source,
            case,
            exchanges: probe.into_exchanges(),
        })
    })();
    finish_cleanup(outcome, call(DELETE, 202, "delete the test filesystem"))
}
