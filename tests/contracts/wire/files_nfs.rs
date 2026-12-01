//! FileREST NFS journeys on a premium NFS share (recording-plan rows F-13, F-18, F-19, F-21,
//! F-22 and F-23). NFS links need the newer API version, kept apart from the 2023-11-03 baseline.

use super::{
    Expect, Show,
    probe::{Call, Probe},
};
use anyhow::Result;
use reqwest::Method;

const PUT: Method = Method::PUT;
const GET: Method = Method::GET;
const HEAD: Method = Method::HEAD;
const NFS: &str = "2025-07-05";

const NODE: &[&str] = &[
    "etag",
    "last-modified",
    "x-ms-file-change-time",
    "x-ms-file-creation-time",
    "x-ms-file-last-write-time",
    "x-ms-file-id",
    "x-ms-file-parent-id",
    "x-ms-mode",
    "x-ms-owner",
    "x-ms-group",
];
const CREATED: Show<'static> = Show {
    present: NODE,
    exact: &["x-ms-file-file-type", "content-length"],
    body: Expect::Empty,
};
const LINKED: Show<'static> = Show {
    present: NODE,
    exact: &["x-ms-file-file-type", "x-ms-link-count", "content-length"],
    body: Expect::Empty,
};
const LISTING: Show<'static> = Show {
    present: &[],
    exact: &["content-type"],
    body: Expect::Leaves,
};

fn call(method: Method, path: &str) -> Call {
    Call::new(method, path).version(NFS)
}

impl Probe<'_> {
    fn nfs_file(&self, path: &str, length: &str) -> Result<()> {
        self.setup(
            call(PUT, path)
                .header("x-ms-type", "file")
                .header("x-ms-content-length", length),
            201,
            "create the NFS file",
        )
    }

    fn nfs_link(&self, path: &str, target: &str) -> Call {
        call(PUT, &format!("{path}?restype=hardlink"))
            .header("x-ms-type", "file")
            .header("x-ms-file-target-file", target)
    }

    fn nfs_symlink(&self, path: &str, text: &str) -> Call {
        call(PUT, &format!("{path}?restype=symboliclink")).header("x-ms-link-text", text)
    }

    /// Row F-13: hard links, symbolic links and reading a link's text.
    pub(super) fn nfs_links(&mut self) -> Result<()> {
        self.nfs_file("/data.txt", "8")?;
        self.step(
            "Create Hard Link",
            self.nfs_link("/hard.txt", "data.txt"),
            LINKED,
        )?;
        self.step(
            "Create Symbolic Link",
            self.nfs_symlink("/sym", "data.txt"),
            CREATED,
        )?;
        self.step(
            "Read Symbolic Link",
            call(GET, "/sym?restype=symboliclink"),
            Show {
                present: &["etag", "last-modified"],
                exact: &["x-ms-link-text"],
                body: Expect::Empty,
            },
        )?;
        Ok(())
    }

    /// Row F-18: a symbolic link created without a mode, and the directory link count.
    pub(super) fn nfs_symlink_defaults(&mut self) -> Result<()> {
        self.step(
            "Create Symbolic Link without a mode",
            self.nfs_symlink("/sym", "target.txt"),
            CREATED,
        )?;
        self.step(
            "Get File Properties of the link",
            call(HEAD, "/sym"),
            LINKED,
        )?;
        self.step(
            "Get Directory Properties of the share root",
            call(GET, "?restype=directory"),
            Show {
                present: &["x-ms-link-count", "x-ms-mode", "x-ms-owner", "x-ms-group"],
                exact: &["x-ms-file-file-type"],
                body: Expect::Empty,
            },
        )?;
        Ok(())
    }

    /// Row F-19: creating under a parent that does not exist.
    pub(super) fn nfs_missing_parent(&mut self) -> Result<()> {
        self.step(
            "Create File under a missing parent",
            call(PUT, "/absent/file.txt")
                .header("x-ms-type", "file")
                .header("x-ms-content-length", "8"),
            Show::default(),
        )?;
        self.step(
            "Create Directory under a missing parent",
            call(PUT, "/absent/dir?restype=directory"),
            Show::default(),
        )?;
        Ok(())
    }

    /// Row F-21: a symbolic link in a directory listing and in its own properties.
    pub(super) fn nfs_list_link(&mut self) -> Result<()> {
        self.setup(self.nfs_symlink("/sym", "data.txt"), 201, "create the link")?;
        self.step(
            "List Directories and Files with a symbolic link",
            call(GET, "?restype=directory&comp=list"),
            LISTING,
        )?;
        self.step(
            "Get File Properties of the link",
            call(HEAD, "/sym"),
            LINKED,
        )?;
        Ok(())
    }

    /// Row F-23: Create File over one name of a hard-linked file.
    pub(super) fn nfs_recreate_linked(&mut self) -> Result<()> {
        self.nfs_file("/first.txt", "8")?;
        self.setup(
            self.nfs_link("/second.txt", "first.txt"),
            201,
            "create the link",
        )?;
        self.step(
            "Create File over one name of a hard-linked file",
            call(PUT, "/first.txt")
                .header("x-ms-type", "file")
                .header("x-ms-content-length", "0"),
            CREATED,
        )?;
        self.step(
            "Get File Properties of the recreated name",
            call(HEAD, "/first.txt"),
            LINKED,
        )?;
        self.step(
            "Get File Properties of the sibling name",
            call(HEAD, "/second.txt"),
            LINKED,
        )?;
        Ok(())
    }

    /// Row F-22: the premium NFS share's own properties, read and listed.
    pub(super) fn nfs_share_properties(&mut self) -> Result<()> {
        self.step(
            "Get Share Properties of an NFS share",
            call(GET, "?restype=share"),
            Show {
                present: &["etag", "last-modified"],
                exact: &[
                    "x-ms-share-quota",
                    "x-ms-enabled-protocols",
                    "x-ms-root-squash",
                    "x-ms-access-tier",
                ],
                body: Expect::Empty,
            },
        )?;
        let prefix = self.share().to_owned();
        self.step(
            "List Shares reports the NFS share",
            call(GET, &format!("?comp=list&prefix={prefix}")).account(),
            Show {
                body: Expect::LeavesWith(&["AccessTier"]),
                ..LISTING
            },
        )?;
        Ok(())
    }
}
