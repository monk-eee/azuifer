//! The directory, file, copy and link operations of the FileREST authorization grid
//! (recording-plan rows F-49 to F-55). The credentials and the runner are in `files_grid`.

use super::{
    Expect, Show,
    files_grid::{
        Auth, BODY, DELETE, EVERY, GET, HEAD, MADE, PLAIN, PUT, SHARED, nothing, preserved,
    },
    probe::{Call, Probe},
};
use anyhow::Result;

const FAR: &str = "2099-01-01T00:00:00Z";
const LEASE: &str = "11111111-1111-4111-8111-111111111111";
const BYTES: &[u8] = b"AZUIFER-";
const NFS: &str = "2025-07-05";

const READ: Show<'static> = Show {
    present: &["etag", "last-modified"],
    exact: &[],
    body: Expect::Bytes(BYTES),
};
const LEASED: Show<'static> = Show::empty_body(&["etag", "last-modified", "x-ms-lease-id"], &[]);
const NODE: &[&str] = &[
    "etag",
    "last-modified",
    "x-ms-file-id",
    "x-ms-mode",
    "x-ms-owner",
];

fn directory(name: &str) -> String {
    format!("/{name}?restype=directory")
}

impl Probe<'_> {
    fn grid_directory(&self, name: &str) -> Result<()> {
        self.keyed_setup(Call::new(PUT, &directory(name)), 201, "create a directory")
    }

    /// The directory and file that the read and change operations work on.
    fn grid_fixtures(&self) -> Result<()> {
        self.grid_directory("d")?;
        self.sk_file("/f.txt", true)
    }

    fn grid_url(&self, path: &str) -> String {
        format!("{}{}{path}", self.endpoint(), self.share())
    }

    /// The URL of the fixture file with a read-only SAS, for the copy source headers.
    fn grid_source(&self) -> Result<String> {
        Ok(self.source_url("/f.txt", &self.file_sas("f.txt", "r", FAR)?))
    }

    /// Row F-49: reading a directory and listing what is in it.
    pub(super) fn files_grid_directory_read(&mut self) -> Result<()> {
        self.grid_fixtures()?;
        let grid = self.grid_state(true)?;
        let at = |query: &'static str| move |_: &Probe<'_>, _: Auth| Ok(Call::new(GET, query));
        self.grid(
            &grid,
            "Get Directory Properties",
            &EVERY,
            MADE,
            &at("/d?restype=directory"),
            &nothing,
        )?;
        self.grid(
            &grid,
            "Get Directory Metadata",
            &EVERY,
            MADE,
            &at("/d?restype=directory&comp=metadata"),
            &nothing,
        )?;
        self.grid(
            &grid,
            "List Directories and Files",
            &SHARED,
            BODY,
            &at("?restype=directory&comp=list"),
            &nothing,
        )?;
        self.grid(
            &grid,
            "List Handles",
            &EVERY,
            BODY,
            &at("/d?comp=listhandles"),
            &nothing,
        )
    }

    /// Row F-50: creating, changing and deleting directories, and closing their handles.
    pub(super) fn files_grid_directory_write(&mut self) -> Result<()> {
        self.grid_fixtures()?;
        let grid = self.grid_state(true)?;
        self.grid(
            &grid,
            "Create Directory",
            &SHARED,
            Show::empty_body(NODE, &[]),
            &|_, auth| Ok(Call::new(PUT, &directory(&format!("c-{}", auth.tag())))),
            &nothing,
        )?;
        self.grid(
            &grid,
            "Delete Directory",
            &SHARED,
            PLAIN,
            &|p, auth| {
                let name = format!("x-{}", auth.tag());
                p.grid_directory(&name)?;
                Ok(Call::new(DELETE, &directory(&name)))
            },
            &nothing,
        )?;
        self.grid(
            &grid,
            "Set Directory Metadata",
            &EVERY,
            MADE,
            &|_, auth| {
                Ok(Call::new(PUT, "/d?restype=directory&comp=metadata")
                    .header("x-ms-meta-grid", auth.tag()))
            },
            &nothing,
        )?;
        self.grid(
            &grid,
            "Set Directory Properties",
            &EVERY,
            MADE,
            &|_, _| {
                Ok(preserved(Call::new(
                    PUT,
                    "/d?restype=directory&comp=properties",
                )))
            },
            &nothing,
        )?;
        self.grid(
            &grid,
            "Force Close Handles",
            &EVERY,
            Show::empty_body(&["x-ms-number-of-handles-closed"], &[]),
            &|_, _| Ok(Call::new(PUT, "/d?comp=forceclosehandles").header("x-ms-handle-id", "*")),
            &nothing,
        )
    }

    /// Row F-51: renaming directories and files, and leasing a file.
    pub(super) fn files_grid_rename_lease(&mut self) -> Result<()> {
        self.grid_fixtures()?;
        let grid = self.grid_state(true)?;
        self.grid(
            &grid,
            "Rename Directory",
            &EVERY,
            MADE,
            &|p, auth| {
                let name = format!("rd-{}", auth.tag());
                p.grid_directory(&name)?;
                Ok(
                    Call::new(PUT, &format!("/{name}-new?restype=directory&comp=rename")).header(
                        "x-ms-file-rename-source",
                        &(p.grid_url(&format!("/{name}")) + &p.source_sas(auth)?),
                    ),
                )
            },
            &nothing,
        )?;
        self.grid(
            &grid,
            "Rename File",
            &EVERY,
            MADE,
            &|p, auth| {
                let name = format!("rf-{}.txt", auth.tag());
                p.sk_file(&format!("/{name}"), false)?;
                Ok(Call::new(PUT, &format!("/rn-{name}?comp=rename")).header(
                    "x-ms-file-rename-source",
                    &(p.grid_url(&format!("/{name}")) + &p.source_sas(auth)?),
                ))
            },
            &nothing,
        )?;
        self.grid(
            &grid,
            "Lease File",
            &EVERY,
            LEASED,
            &|_, _| {
                Ok(Call::new(PUT, "/f.txt?comp=lease")
                    .header("x-ms-lease-action", "acquire")
                    .header("x-ms-lease-duration", "-1")
                    .header("x-ms-proposed-lease-id", LEASE))
            },
            &|p, _, reply| {
                if reply.status == 201 {
                    p.keyed_setup(
                        Call::new(PUT, "/f.txt?comp=lease")
                            .header("x-ms-lease-action", "release")
                            .header("x-ms-lease-id", LEASE),
                        200,
                        "release the file lease",
                    )?;
                }
                Ok(())
            },
        )
    }

    /// Row F-52: reading a file, its properties, metadata and ranges.
    pub(super) fn files_grid_file_read(&mut self) -> Result<()> {
        self.grid_fixtures()?;
        let grid = self.grid_state(true)?;
        self.grid(
            &grid,
            "Get File",
            &SHARED,
            READ,
            &|_, _| Ok(Call::new(GET, "/f.txt")),
            &nothing,
        )?;
        self.grid(
            &grid,
            "Get File Properties",
            &EVERY,
            MADE,
            &|_, _| Ok(Call::new(HEAD, "/f.txt")),
            &nothing,
        )?;
        self.grid(
            &grid,
            "Get File Metadata",
            &EVERY,
            MADE,
            &|_, _| Ok(Call::new(GET, "/f.txt?comp=metadata")),
            &nothing,
        )?;
        self.grid(
            &grid,
            "List Ranges",
            &EVERY,
            BODY,
            &|_, _| Ok(Call::new(GET, "/f.txt?comp=rangelist")),
            &nothing,
        )
    }

    /// Row F-53: creating, writing, changing and deleting files.
    pub(super) fn files_grid_file_write(&mut self) -> Result<()> {
        self.grid_fixtures()?;
        let grid = self.grid_state(true)?;
        self.grid(
            &grid,
            "Create File",
            &SHARED,
            Show::empty_body(NODE, &[]),
            &|_, auth| {
                Ok(Call::new(PUT, &format!("/n-{}.txt", auth.tag()))
                    .header("x-ms-type", "file")
                    .header("x-ms-content-length", "8"))
            },
            &nothing,
        )?;
        self.grid(
            &grid,
            "Delete File",
            &SHARED,
            PLAIN,
            &|p, auth| {
                let name = format!("/x-{}.txt", auth.tag());
                p.sk_file(&name, false)?;
                Ok(Call::new(DELETE, &name))
            },
            &nothing,
        )?;
        self.grid(
            &grid,
            "Set File Metadata",
            &EVERY,
            MADE,
            &|_, auth| {
                Ok(Call::new(PUT, "/f.txt?comp=metadata").header("x-ms-meta-grid", auth.tag()))
            },
            &nothing,
        )?;
        self.grid(
            &grid,
            "Set File Properties",
            &EVERY,
            MADE,
            &|_, _| Ok(preserved(Call::new(PUT, "/f.txt?comp=properties"))),
            &nothing,
        )?;
        self.grid(
            &grid,
            "Put Range",
            &SHARED,
            Show::FILE_RANGE_WRITTEN,
            &|_, _| {
                Ok(Call::new(PUT, "/f.txt?comp=range")
                    .header("x-ms-write", "update")
                    .header("x-ms-range", "bytes=0-7")
                    .body(BYTES))
            },
            &nothing,
        )
    }

    /// Row F-54: copying a file, reading a range from another, and aborting a copy.
    pub(super) fn files_grid_copy(&mut self) -> Result<()> {
        self.grid_fixtures()?;
        let grid = self.grid_state(true)?;
        self.grid(
            &grid,
            "Put Range From URL",
            &EVERY,
            Show::FILE_RANGE_WRITTEN,
            &|p, auth| {
                let name = format!("/pr-{}.txt", auth.tag());
                p.sk_file(&name, false)?;
                Ok(Call::new(PUT, &format!("{name}?comp=range"))
                    .header("x-ms-write", "update")
                    .header("x-ms-range", "bytes=0-7")
                    .header("x-ms-copy-source", &p.grid_source()?)
                    .header("x-ms-source-range", "bytes=0-7"))
            },
            &nothing,
        )?;
        self.grid(
            &grid,
            "Copy File",
            &EVERY,
            Show::empty_body(
                &["etag", "last-modified", "x-ms-copy-id"],
                &["x-ms-copy-status"],
            ),
            &|p, auth| {
                Ok(Call::new(PUT, &format!("/cp-{}.txt", auth.tag()))
                    .header("x-ms-copy-source", &p.grid_source()?))
            },
            &nothing,
        )?;
        self.grid(
            &grid,
            "Abort Copy File",
            &EVERY,
            PLAIN,
            &|_, _| {
                Ok(Call::new(
                    PUT,
                    "/f.txt?comp=copy&copyid=00000000-0000-4000-8000-000000000000",
                )
                .header("x-ms-copy-action", "abort"))
            },
            &nothing,
        )
    }

    /// Row F-55: NFS links with the account key, on a premium NFS share.
    pub(super) fn files_grid_nfs_links(&mut self) -> Result<()> {
        let grid = self.grid_state(false)?;
        let at = |method, path: &str| Call::new(method, path).version(NFS);
        self.setup(
            Self::sk(
                at(PUT, "/data.txt")
                    .header("x-ms-type", "file")
                    .header("x-ms-content-length", "8"),
            ),
            201,
            "create the NFS file",
        )?;
        let linked = Show::empty_body(NODE, &["x-ms-link-count"]);
        self.grid(
            &grid,
            "Create Hard Link",
            &[Auth::Key, Auth::Lite],
            linked,
            &|_, auth| {
                Ok(
                    at(PUT, &format!("/hard-{}.txt?restype=hardlink", auth.tag()))
                        .header("x-ms-type", "file")
                        .header("x-ms-file-target-file", "data.txt"),
                )
            },
            &nothing,
        )?;
        self.grid(
            &grid,
            "Create Symbolic Link",
            &[Auth::Key, Auth::Lite],
            Show::empty_body(NODE, &[]),
            &|_, auth| {
                Ok(
                    at(PUT, &format!("/sym-{}?restype=symboliclink", auth.tag()))
                        .header("x-ms-link-text", "data.txt"),
                )
            },
            &nothing,
        )?;
        self.grid(
            &grid,
            "Read Symbolic Link",
            &[Auth::Key, Auth::Lite],
            Show::empty_body(&["etag", "last-modified"], &["x-ms-link-text"]),
            &|_, _| Ok(at(GET, "/sym-k?restype=symboliclink")),
            &nothing,
        )
    }
}
