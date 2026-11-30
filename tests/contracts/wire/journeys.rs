//! The FileREST journeys behind recording-plan rows F-04, F-05, F-06, F-09, F-33 and F-36.

use super::{
    Expect, Show,
    probe::{Call, Probe},
};
use anyhow::{Context as _, Result};
use reqwest::Method;

const PUT: Method = Method::PUT;
const GET: Method = Method::GET;
const HEAD: Method = Method::HEAD;
const DELETE: Method = Method::DELETE;

/// What Create File, Create Directory and Rename return about the new entry.
const ENTRY: &[&str] = &[
    "etag",
    "last-modified",
    "x-ms-file-change-time",
    "x-ms-file-creation-time",
    "x-ms-file-last-write-time",
    "x-ms-file-permission-key",
    "x-ms-file-id",
    "x-ms-file-parent-id",
];
const CREATED: Show<'static> = Show {
    present: ENTRY,
    exact: &[
        "x-ms-file-attributes",
        "content-length",
        "x-ms-request-server-encrypted",
    ],
    body: Expect::Empty,
};
/// A write that returns a new ETag and nothing else of the entry.
const WRITTEN: Show<'static> = Show {
    present: &["etag", "last-modified"],
    exact: &["content-length", "x-ms-request-server-encrypted"],
    body: Expect::Empty,
};
const PROPERTIES: &[&str] = &[
    "etag",
    "last-modified",
    "x-ms-file-change-time",
    "x-ms-file-creation-time",
    "x-ms-file-last-write-time",
    "x-ms-file-permission-key",
    "x-ms-file-id",
    "x-ms-file-parent-id",
];
const ACCEPTED: Show<'static> = Show {
    present: &[],
    exact: &["content-length"],
    body: Expect::Empty,
};
const PRESERVE: [(&str, &str); 4] = [
    ("x-ms-file-attributes", "preserve"),
    ("x-ms-file-creation-time", "preserve"),
    ("x-ms-file-last-write-time", "preserve"),
    ("x-ms-file-permission", "preserve"),
];
const FILE_BYTES: &[u8] = b"AZUIFER-";

fn preserved(mut call: Call) -> Call {
    for (name, value) in PRESERVE {
        call = call.header(name, value);
    }
    call
}

impl Probe<'_> {
    fn file(&self, path: &str, length: usize) -> Result<()> {
        self.setup(
            Call::new(PUT, path)
                .header("x-ms-type", "file")
                .header("x-ms-content-length", &length.to_string()),
            201,
            "create test file",
        )
    }

    fn directory(&self, path: &str) -> Result<()> {
        self.setup(
            Call::new(PUT, &format!("{path}?restype=directory")),
            201,
            "create test directory",
        )
    }

    /// The URL of an entry of the test share: the only form of rename source Azure accepts.
    fn source(&self, path: &str) -> String {
        format!("{}{}/{path}", self.endpoint(), self.share())
    }

    pub(super) fn directories(&mut self) -> Result<()> {
        self.step(
            "Create Directory",
            Call::new(PUT, "/d1?restype=directory"),
            CREATED,
        )?;
        self.step(
            "Set Directory Metadata",
            Call::new(PUT, "/d1?restype=directory&comp=metadata")
                .header("x-ms-meta-purpose", "contract")
                .header("x-ms-meta-kind", "dir"),
            WRITTEN,
        )?;
        self.step(
            "Get Directory Metadata",
            Call::new(GET, "/d1?restype=directory&comp=metadata"),
            Show {
                present: &["etag", "last-modified"],
                exact: &["content-length", "x-ms-meta-purpose", "x-ms-meta-kind"],
                body: Expect::Empty,
            },
        )?;
        self.step(
            "Set Directory Properties",
            preserved(Call::new(PUT, "/d1?restype=directory&comp=properties")),
            Show {
                present: PROPERTIES,
                exact: &["x-ms-file-attributes", "x-ms-request-server-encrypted"],
                body: Expect::Empty,
            },
        )?;
        self.step(
            "Get Directory Properties",
            Call::new(GET, "/d1?restype=directory"),
            Show {
                present: PROPERTIES,
                exact: &[
                    "x-ms-file-attributes",
                    "x-ms-meta-purpose",
                    "x-ms-meta-kind",
                    "x-ms-server-encrypted",
                    "content-length",
                ],
                body: Expect::Empty,
            },
        )?;
        let from = self.source("d1");
        self.step(
            "Rename Directory",
            Call::new(PUT, "/d2?restype=directory&comp=rename")
                .header("x-ms-file-rename-source", &from),
            Show {
                present: PROPERTIES,
                exact: &["x-ms-file-attributes", "content-length"],
                body: Expect::Empty,
            },
        )?;
        self.file("/d2/f.txt", 4)?;
        self.step(
            "Delete Directory that is not empty",
            Call::new(DELETE, "/d2?restype=directory"),
            Show::default(),
        )?;
        self.setup(Call::new(DELETE, "/d2/f.txt"), 202, "delete test file")?;
        self.step(
            "Delete Directory after emptying it",
            Call::new(DELETE, "/d2?restype=directory"),
            ACCEPTED,
        )?;
        Ok(())
    }

    pub(super) fn files(&mut self) -> Result<()> {
        let range = |call: Call, bounds: &str, write: &str| {
            call.header("x-ms-range", bounds)
                .header("x-ms-write", write)
        };
        self.step(
            "Create File with a sparse length",
            Call::new(PUT, "/f.bin")
                .header("x-ms-type", "file")
                .header("x-ms-content-length", "16"),
            CREATED,
        )?;
        self.step(
            "Put Range",
            range(Call::new(PUT, "/f.bin?comp=range"), "bytes=0-7", "update").body(FILE_BYTES),
            Show {
                present: &["etag", "last-modified", "content-md5", "x-ms-content-crc64"],
                exact: &["content-length", "x-ms-request-server-encrypted"],
                body: Expect::Empty,
            },
        )?;
        let whole = [FILE_BYTES, &[0; 8]].concat();
        let read = Show {
            present: &[
                "etag",
                "last-modified",
                "x-ms-file-change-time",
                "x-ms-file-creation-time",
                "x-ms-file-last-write-time",
                "x-ms-file-permission-key",
                "x-ms-file-id",
                "x-ms-file-parent-id",
            ],
            exact: &[
                "content-length",
                "content-type",
                "accept-ranges",
                "x-ms-type",
                "x-ms-file-attributes",
                "x-ms-lease-state",
                "x-ms-lease-status",
                "x-ms-server-encrypted",
            ],
            body: Expect::Bytes(&whole),
        };
        self.step("Get File with a hole", Call::new(GET, "/f.bin"), read)?;
        self.step(
            "List Ranges",
            Call::new(GET, "/f.bin?comp=rangelist"),
            Show {
                present: &["etag", "last-modified"],
                exact: &["x-ms-content-length", "content-type"],
                body: Expect::Leaves,
            },
        )?;
        self.step(
            "Clear Range",
            range(Call::new(PUT, "/f.bin?comp=range"), "bytes=0-7", "clear"),
            WRITTEN,
        )?;
        let zeros = [0u8; 16];
        self.step(
            "Get File reads zeros",
            Call::new(GET, "/f.bin"),
            Show {
                body: Expect::Bytes(&zeros),
                ..read
            },
        )?;
        self.step(
            "Set File Properties to grow the file",
            preserved(Call::new(PUT, "/f.bin?comp=properties")).header("x-ms-content-length", "32"),
            Show {
                present: PROPERTIES,
                exact: &["x-ms-file-attributes", "x-ms-request-server-encrypted"],
                body: Expect::Empty,
            },
        )?;
        let head = Show {
            body: Expect::Empty,
            ..read
        };
        self.step(
            "Get File Properties shows the new length",
            Call::new(HEAD, "/f.bin"),
            head,
        )?;
        self.step(
            "Put Range past the end of the file",
            range(Call::new(PUT, "/f.bin?comp=range"), "bytes=40-47", "update").body(FILE_BYTES),
            Show::default(),
        )?;
        self.step(
            "Get File Properties is unchanged",
            Call::new(HEAD, "/f.bin"),
            head,
        )?;
        Ok(())
    }

    pub(super) fn metadata(&mut self) -> Result<()> {
        self.file("/m1.txt", 4)?;
        let meta = Show {
            present: &["etag", "last-modified"],
            exact: &["content-length", "x-ms-meta-purpose", "x-ms-meta-kind"],
            body: Expect::Empty,
        };
        self.step(
            "Set File Metadata",
            Call::new(PUT, "/m1.txt?comp=metadata")
                .header("x-ms-meta-purpose", "contract")
                .header("x-ms-meta-kind", "file"),
            WRITTEN,
        )?;
        self.step(
            "Get File Metadata",
            Call::new(GET, "/m1.txt?comp=metadata"),
            meta,
        )?;
        let from = self.source("m1.txt");
        self.step(
            "Rename File",
            Call::new(PUT, "/m2.txt?comp=rename").header("x-ms-file-rename-source", &from),
            Show {
                present: PROPERTIES,
                exact: &["x-ms-file-attributes", "content-length"],
                body: Expect::Empty,
            },
        )?;
        let path_only = format!("/{}/m2.txt", self.share());
        self.step(
            "Rename File with a path instead of a URL as its source",
            Call::new(PUT, "/m4.txt?comp=rename").header("x-ms-file-rename-source", &path_only),
            Show::default(),
        )?;
        self.step(
            "The old path is missing",
            Call::new(HEAD, "/m1.txt"),
            Show::default(),
        )?;
        self.file("/m3.txt", 4)?;
        let from = self.source("m2.txt");
        self.step(
            "Rename File onto an existing file is rejected",
            Call::new(PUT, "/m3.txt?comp=rename").header("x-ms-file-rename-source", &from),
            Show::default(),
        )?;
        self.step("Delete File", Call::new(DELETE, "/m2.txt"), ACCEPTED)?;
        self.step(
            "Read the deleted file",
            Call::new(GET, "/m2.txt"),
            Show::default(),
        )?;
        Ok(())
    }

    pub(super) fn listing(&mut self) -> Result<()> {
        self.directory("/adir")?;
        self.directory("/bdir")?;
        for name in ["/a1.txt", "/a2.txt", "/b1.txt"] {
            self.file(name, 4)?;
        }
        let listing = Show {
            present: &[],
            exact: &["content-type"],
            body: Expect::Leaves,
        };
        let first = self.step(
            "List with a prefix and a page limit",
            Call::new(GET, "?restype=directory&comp=list&prefix=a&maxresults=2"),
            listing,
        )?;
        let text = String::from_utf8_lossy(&first.bytes).into_owned();
        let marker = text
            .split("<NextMarker>")
            .nth(1)
            .and_then(|rest| rest.split("</NextMarker>").next())
            .filter(|marker| !marker.is_empty())
            .context("the first page names no continuation marker")?;
        self.step(
            "Resume at the marker",
            Call::new(
                GET,
                &format!("?restype=directory&comp=list&prefix=a&maxresults=2&marker={marker}"),
            ),
            listing,
        )?;
        self.step(
            "List everything to tell files from directories",
            Call::new(GET, "?restype=directory&comp=list"),
            listing,
        )?;
        self.step(
            "List an empty directory",
            Call::new(GET, "/adir?restype=directory&comp=list"),
            listing,
        )?;
        Ok(())
    }

    pub(super) fn intent(&mut self) -> Result<()> {
        let create = |name: &str| {
            Call::new(PUT, name)
                .header("x-ms-type", "file")
                .header("x-ms-content-length", "6")
        };
        let refused = Show::default();
        self.step(
            "Create File without the intent",
            create("/i0.txt").intent(None),
            refused,
        )?;
        self.step(
            "Create File with intent bogus",
            create("/i1.txt").intent(Some("bogus")),
            refused,
        )?;
        self.step(
            "Create File with intent Backup",
            create("/i2.txt").intent(Some("Backup")),
            CREATED,
        )?;
        self.step(
            "Create File with an empty intent",
            create("/i3.txt").intent(Some("")),
            refused,
        )?;
        self.step(
            "Create File with a repeated intent",
            create("/i4.txt").intent(Some("backup,backup")),
            refused,
        )?;
        self.step(
            "Create File with intent restore",
            create("/i5.txt").intent(Some("restore")),
            refused,
        )?;
        let head = |version| Call::new(HEAD, "/i2.txt").version(version);
        let seen = Show {
            present: &["etag", "last-modified"],
            exact: &["content-length", "x-ms-type"],
            body: Expect::Empty,
        };
        self.step(
            "Get File Properties at 2021-10-04 without the intent",
            head("2021-10-04").intent(None),
            refused,
        )?;
        self.step(
            "Get File Properties at 2022-11-02 without the intent",
            head("2022-11-02").intent(None),
            refused,
        )?;
        self.step(
            "Get File Properties at 2022-11-02 with the intent",
            head("2022-11-02"),
            seen,
        )?;
        self.step(
            "Get File Properties at the baseline with the intent",
            head("2023-11-03"),
            seen,
        )?;
        Ok(())
    }

    pub(super) fn management(&mut self) -> Result<()> {
        let opaque = Show {
            body: Expect::Opaque,
            ..Show::default()
        };
        let share = |version| Call::new(GET, "?restype=share").version(version);
        let account = |path: &str, version| Call::new(GET, path).account().version(version);
        self.step(
            "List Shares at 2023-11-03",
            account("?comp=list", "2023-11-03"),
            opaque,
        )?;
        self.step(
            "Get Share Properties at 2023-11-03",
            share("2023-11-03"),
            opaque,
        )?;
        self.step(
            "Get File Service Properties at 2023-11-03",
            account("?restype=service&comp=properties", "2023-11-03"),
            opaque,
        )?;
        self.step(
            "Get Share Properties at 2023-11-03 without the intent",
            share("2023-11-03").intent(None),
            opaque,
        )?;
        Ok(())
    }
}
