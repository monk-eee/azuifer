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

    /// A 100 GiB SMB share beside the NFS one, made through the data plane.
    fn smb_share(&self) -> Result<String> {
        let name = format!("{}-s", self.share());
        self.setup(
            Call::new(PUT, &format!("{name}?restype=share"))
                .version("2024-11-04")
                .account()
                .header("x-ms-share-quota", "100"),
            201,
            "create the SMB share",
        )?;
        Ok(name)
    }

    fn drop_smb_share(&self, name: &str) -> Result<()> {
        self.setup(
            Call::new(Method::DELETE, &format!("{name}?restype=share"))
                .version("2024-11-04")
                .account(),
            202,
            "delete the SMB share",
        )
    }

    /// Row F-16: SMB headers on an NFS share and POSIX headers on an SMB share.
    pub(super) fn nfs_header_models(&mut self) -> Result<()> {
        let smb = self.smb_share()?;
        self.step(
            "Create File with SMB attribute and permission headers on NFS",
            call(PUT, "/smb-headers.txt")
                .header("x-ms-type", "file")
                .header("x-ms-content-length", "8")
                .header("x-ms-file-attributes", "ReadOnly")
                .header("x-ms-file-permission", "inherit"),
            Show::default(),
        )?;
        self.step(
            "Get File Properties of the NFS file",
            call(HEAD, "/smb-headers.txt"),
            Show {
                present: NODE,
                exact: &["x-ms-file-file-type", "content-length"],
                body: Expect::Empty,
            },
        )?;
        self.step(
            "Create File with POSIX headers on SMB",
            call(PUT, &format!("{smb}/posix.txt"))
                .account()
                .header("x-ms-type", "file")
                .header("x-ms-content-length", "8")
                .header("x-ms-mode", "0640")
                .header("x-ms-owner", "1001")
                .header("x-ms-group", "1002"),
            Show::default(),
        )?;
        self.step(
            "Get File Properties of the SMB file",
            call(HEAD, &format!("{smb}/posix.txt")).account(),
            Show {
                present: NODE,
                exact: &["x-ms-file-attributes", "content-length"],
                body: Expect::Empty,
            },
        )?;
        self.drop_smb_share(&smb)
    }

    /// Row F-20: Copy File carries the source's POSIX properties when no copy mode is named.
    pub(super) fn nfs_copy_posix(&mut self) -> Result<()> {
        self.setup(
            call(PUT, "/source.txt")
                .header("x-ms-type", "file")
                .header("x-ms-content-length", "8")
                .header("x-ms-mode", "0640")
                .header("x-ms-owner", "1001")
                .header("x-ms-group", "1002"),
            201,
            "create the source",
        )?;
        let source = format!("{}{}/source.txt", self.endpoint(), self.share());
        self.step(
            "Copy File without a copy-mode header",
            call(PUT, "/copy.txt").header("x-ms-copy-source", &source),
            Show {
                present: &["etag", "last-modified", "x-ms-copy-id"],
                exact: &["x-ms-copy-status"],
                body: Expect::Empty,
            },
        )?;
        self.step(
            "Get File Properties of the copy",
            call(HEAD, "/copy.txt"),
            Show {
                present: &["etag", "last-modified"],
                exact: &[
                    "x-ms-mode",
                    "x-ms-owner",
                    "x-ms-group",
                    "x-ms-file-file-type",
                ],
                body: Expect::Empty,
            },
        )?;
        Ok(())
    }

    /// Row F-17: operations that address a symbolic link as if it were a file.
    pub(super) fn nfs_link_operations(&mut self) -> Result<()> {
        self.nfs_file("/data.txt", "8")?;
        self.nfs_file("/dest.txt", "8")?;
        for name in ["/link", "/l2", "/l3", "/l4", "/l5", "/l6", "/l7"] {
            self.setup(self.nfs_symlink(name, "data.txt"), 201, "create a link")?;
        }
        let base = format!("{}{}", self.endpoint(), self.share());
        let url = |name: &str| format!("{base}{name}");
        let range = |path: &str| {
            call(PUT, &format!("{path}?comp=range"))
                .header("x-ms-range", "bytes=0-3")
                .header("x-ms-write", "update")
        };
        self.step(
            "Try Get File on a symbolic link",
            call(GET, "/link"),
            Show::default(),
        )?;
        self.step(
            "Try Put Range on a fresh link",
            range("/l2").body(b"abcd"),
            Show::default(),
        )?;
        self.step(
            "Try Put Range From URL with a link as source",
            range("/dest.txt")
                .header("x-ms-copy-source", &url("/link"))
                .header("x-ms-source-range", "bytes=0-3"),
            Show::default(),
        )?;
        self.step(
            "Try Put Range From URL with a link as destination",
            range("/l3")
                .header("x-ms-copy-source", &url("/data.txt"))
                .header("x-ms-source-range", "bytes=0-3"),
            Show::default(),
        )?;
        self.step(
            "Try List Ranges on a link",
            call(GET, "/l4?comp=rangelist"),
            Show::default(),
        )?;
        self.step(
            "Try Copy File from a link",
            call(PUT, "/copied.txt").header("x-ms-copy-source", &url("/link")),
            Show::default(),
        )?;
        self.step(
            "Try Copy File over a fresh link",
            call(PUT, "/l5").header("x-ms-copy-source", &url("/data.txt")),
            Show::default(),
        )?;
        self.step(
            "Try Create File over a fresh link",
            call(PUT, "/l6")
                .header("x-ms-type", "file")
                .header("x-ms-content-length", "8"),
            Show::default(),
        )?;
        self.step(
            "Try Set File Properties to resize a fresh link",
            call(PUT, "/l7?comp=properties").header("x-ms-content-length", "16"),
            Show::default(),
        )?;
        self.step(
            "Try Create Hard Link to a symbolic link",
            self.nfs_link("/h1", "link"),
            Show::default(),
        )?;
        self.setup(
            call(PUT, "/dir?restype=directory"),
            201,
            "create a directory",
        )?;
        self.step(
            "Try Create Hard Link to a directory",
            self.nfs_link("/h2", "dir"),
            Show::default(),
        )?;
        self.step(
            "Read Symbolic Link of the attempted hard link",
            call(GET, "/h1?restype=symboliclink"),
            Show::default(),
        )?;
        Ok(())
    }

    /// Row F-14: SMB-only and NFS-only operations on the wrong protocol. Azure drops the
    /// connection for Create Hard Link and Create Symbolic Link on an SMB share, so neither is here.
    pub(super) fn nfs_protocol_gate(&mut self) -> Result<()> {
        self.nfs_file("/src.txt", "8")?;
        self.step(
            "Try Get Share ACL on NFS",
            call(GET, "?restype=share&comp=acl"),
            Show::default(),
        )?;
        let from = format!("/{}/src.txt", self.share());
        self.step(
            "Try Rename File on NFS",
            call(PUT, "/renamed.txt?comp=rename").header("x-ms-file-rename-source", &from),
            Show::default(),
        )?;
        let smb = self.smb_share()?;
        self.setup(
            Call::new(PUT, &format!("{smb}/data.txt"))
                .version("2024-11-04")
                .account()
                .header("x-ms-type", "file")
                .header("x-ms-content-length", "8"),
            201,
            "create the SMB file",
        )?;
        self.step(
            "Try Set Share Properties with x-ms-root-squash on SMB",
            call(PUT, &format!("{smb}?restype=share&comp=properties"))
                .account()
                .header("x-ms-root-squash", "NoRootSquash"),
            Show::default(),
        )?;
        self.step(
            "Get Share Properties of the SMB share",
            call(GET, &format!("{smb}?restype=share")).account(),
            Show {
                present: &["etag", "last-modified"],
                exact: &["x-ms-share-quota", "x-ms-root-squash"],
                body: Expect::Empty,
            },
        )?;
        self.drop_smb_share(&smb)
    }

    /// Row F-15: NFS operations at the versions that know them. Azure drops the connection for
    /// any request to an NFS share at 2023-11-03, so none is recorded there.
    pub(super) fn nfs_version_gate(&mut self) -> Result<()> {
        self.nfs_file("/data.txt", "8")?;
        self.setup(
            self.nfs_symlink("/seeded", "data.txt"),
            201,
            "seed a link at 2025-07-05",
        )?;
        self.step(
            "Get File Properties on NFS at 2025-05-05",
            call(HEAD, "/data.txt").version("2025-05-05"),
            Show {
                present: NODE,
                exact: &["x-ms-file-file-type", "content-length"],
                body: Expect::Empty,
            },
        )?;
        self.step(
            "Create Symbolic Link at 2025-05-05",
            call(PUT, "/sym2?restype=symboliclink")
                .version("2025-05-05")
                .header("x-ms-link-text", "data.txt"),
            Show::default(),
        )?;
        self.step(
            "Read Symbolic Link at 2025-05-05",
            call(GET, "/seeded?restype=symboliclink").version("2025-05-05"),
            Show::default(),
        )?;
        Ok(())
    }
}
