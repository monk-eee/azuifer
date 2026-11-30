//! The FileREST journeys behind recording-plan rows F-07 (permissions), F-08 (leases),
//! F-10 (copies), F-34 (trailing dots), F-37 (versions) and F-39 (range allocation).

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

const LEASE: &str = "11111111-1111-4111-8111-111111111111";
const LEASE_2: &str = "22222222-2222-4222-8222-222222222222";
const SDDL: &str = "O:S-1-5-21-2127521184-1604012920-1887927527-72713G:S-1-5-21-2127521184-1604012920-1887927527-72713D:(A;;0x1301bf;;;S-1-5-21-2127521184-1604012920-1887927527-72713)";
const BYTES: &[u8] = b"AZUIFER-";

const NOTHING: Show<'static> = Show {
    present: &[],
    exact: &[],
    body: Expect::Empty,
};
// Azure sends no Content-Length with a lease response, so it is not part of the projection.
const LEASED: Show<'static> = Show {
    present: &["etag", "last-modified", "x-ms-lease-id"],
    exact: &[],
    body: Expect::Empty,
};
const RELEASED: Show<'static> = Show {
    present: &["etag", "last-modified"],
    exact: &[],
    body: Expect::Empty,
};
const STATE: Show<'static> = Show {
    present: &["etag", "last-modified"],
    exact: &[
        "content-length",
        "x-ms-lease-state",
        "x-ms-lease-status",
        "x-ms-lease-duration",
        "x-ms-type",
    ],
    body: Expect::Empty,
};
const WRITTEN: Show<'static> = Show {
    present: &["etag", "last-modified", "x-ms-file-last-write-time"],
    exact: &["content-length", "x-ms-request-server-encrypted"],
    body: Expect::Empty,
};
const CREATED: Show<'static> = Show {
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
        "x-ms-file-attributes",
        "x-ms-request-server-encrypted",
    ],
    body: Expect::Empty,
};
const COPIED: Show<'static> = Show {
    present: &["etag", "last-modified", "x-ms-copy-id"],
    exact: &["content-length", "x-ms-copy-status"],
    body: Expect::Empty,
};
const READ: Show<'static> = Show {
    present: &["etag", "last-modified"],
    exact: &["content-length", "x-ms-type"],
    body: Expect::Bytes(BYTES),
};
const PROPERTIES: Show<'static> = Show {
    present: &["etag", "last-modified", "x-ms-file-permission-key"],
    exact: &["content-length", "x-ms-type"],
    body: Expect::Empty,
};

impl Probe<'_> {
    fn blank(&self, path: &str, length: usize, written: bool) -> Result<()> {
        self.setup(
            Call::new(PUT, path)
                .header("x-ms-type", "file")
                .header("x-ms-content-length", &length.to_string()),
            201,
            "create test file",
        )?;
        if written {
            self.setup(
                Call::new(PUT, &format!("{path}?comp=range"))
                    .header("x-ms-write", "update")
                    .header("x-ms-range", &format!("bytes=0-{}", length - 1))
                    .body(BYTES),
                201,
                "write test bytes",
            )?;
        }
        Ok(())
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}{path}", self.endpoint(), self.share())
    }

    /// Row F-08: a file lease, and the share lease that Bearer may not take at the baseline.
    pub(super) fn leases(&mut self) -> Result<()> {
        self.blank("/lf", 8, true)?;
        let lease = |action: &str, id: &str| {
            Call::new(PUT, "/lf?comp=lease")
                .header("x-ms-lease-action", action)
                .header("x-ms-proposed-lease-id", id)
        };
        self.step(
            "Lease File acquire",
            lease("acquire", LEASE).header("x-ms-lease-duration", "-1"),
            LEASED,
        )?;
        self.step(
            "Get File Properties of the leased file",
            Call::new(HEAD, "/lf"),
            STATE,
        )?;
        self.step(
            "Put Range without the lease ID",
            Call::new(PUT, "/lf?comp=range")
                .header("x-ms-write", "update")
                .header("x-ms-range", "bytes=0-7")
                .body(BYTES),
            NOTHING,
        )?;
        self.step(
            "Delete File without the lease ID",
            Call::new(DELETE, "/lf"),
            NOTHING,
        )?;
        self.step(
            "Put Range with the lease ID",
            Call::new(PUT, "/lf?comp=range")
                .header("x-ms-write", "update")
                .header("x-ms-range", "bytes=0-7")
                .header("x-ms-lease-id", LEASE)
                .body(BYTES),
            WRITTEN,
        )?;
        self.step(
            "Lease File change",
            Call::new(PUT, "/lf?comp=lease")
                .header("x-ms-lease-action", "change")
                .header("x-ms-lease-id", LEASE)
                .header("x-ms-proposed-lease-id", LEASE_2),
            LEASED,
        )?;
        self.step(
            "Lease File release with the old lease ID",
            Call::new(PUT, "/lf?comp=lease")
                .header("x-ms-lease-action", "release")
                .header("x-ms-lease-id", LEASE),
            NOTHING,
        )?;
        self.step(
            "Lease File release",
            Call::new(PUT, "/lf?comp=lease")
                .header("x-ms-lease-action", "release")
                .header("x-ms-lease-id", LEASE_2),
            RELEASED,
        )?;
        self.step(
            "Get File Properties after the release",
            Call::new(HEAD, "/lf"),
            STATE,
        )?;
        let share = self.step(
            "Lease Share acquire",
            Call::new(PUT, "?restype=share&comp=lease")
                .header("x-ms-lease-action", "acquire")
                .header("x-ms-lease-duration", "-1"),
            NOTHING,
        )?;
        // Where the lease is granted, give it back so the share can be deleted.
        if let Some(id) = share.field("x-ms-lease-id") {
            self.fetch(
                Call::new(PUT, "?restype=share&comp=lease")
                    .header("x-ms-lease-action", "release")
                    .header("x-ms-lease-id", id),
            )?;
        }
        Ok(())
    }

    /// Row F-07: the share's permission store.
    pub(super) fn permissions(&mut self) -> Result<()> {
        let json = format!("{{\"permission\":\"{SDDL}\"}}");
        let created = self.step(
            "Create Permission",
            Call::new(PUT, "?restype=share&comp=filepermission")
                .header("content-type", "application/json")
                .body(json.as_bytes()),
            Show {
                present: &["x-ms-file-permission-key"],
                exact: &[],
                body: Expect::Empty,
            },
        )?;
        let key = created
            .field("x-ms-file-permission-key")
            .context("the permission key")?
            .to_owned();
        self.step(
            "Get Permission",
            Call::new(GET, "?restype=share&comp=filepermission")
                .header("x-ms-file-permission-key", &key),
            Show {
                body: Expect::Opaque,
                ..Show::default()
            },
        )?;
        self.step(
            "Create File with both a permission and a permission key",
            Call::new(PUT, "/pf")
                .header("x-ms-type", "file")
                .header("x-ms-content-length", "8")
                .header("x-ms-file-permission", "inherit")
                .header("x-ms-file-permission-key", &key),
            NOTHING,
        )?;
        self.step(
            "Create File with the permission key",
            Call::new(PUT, "/pf")
                .header("x-ms-type", "file")
                .header("x-ms-content-length", "8")
                .header("x-ms-file-permission-key", &key),
            CREATED,
        )?;
        self.step(
            "Get File Properties shows the permission key",
            Call::new(HEAD, "/pf"),
            PROPERTIES,
        )?;
        let bad = "{\"permission\":\"not a descriptor\"}";
        self.step(
            "Create Permission that is not valid",
            Call::new(PUT, "?restype=share&comp=filepermission")
                .header("content-type", "application/json")
                .body(bad.as_bytes()),
            NOTHING,
        )?;
        self.step(
            "Get Share Stats",
            Call::new(GET, "?restype=share&comp=stats"),
            NOTHING,
        )?;
        Ok(())
    }

    /// Row F-10: same-share copies, which Bearer reads without a source token for Copy File and
    /// with one for Put Range From URL.
    pub(super) fn copies(&mut self) -> Result<()> {
        self.blank("/src", 8, true)?;
        self.blank("/rng", 8, false)?;
        let source = self.url("/src");
        let token = format!("Bearer {}", self.token());
        let copied = self.step(
            "Copy File",
            Call::new(PUT, "/dst").header("x-ms-copy-source", &source),
            COPIED,
        )?;
        let id = copied
            .field("x-ms-copy-id")
            .context("the copy ID")?
            .to_owned();
        self.step("Get File of the copy", Call::new(GET, "/dst"), READ)?;
        self.step(
            "Copy File onto the existing copy",
            Call::new(PUT, "/dst").header("x-ms-copy-source", &source),
            COPIED,
        )?;
        let range = |call: Call| {
            call.header("x-ms-write", "update")
                .header("x-ms-range", "bytes=0-7")
                .header("x-ms-copy-source", &source)
                .header("x-ms-source-range", "bytes=0-7")
        };
        self.step(
            "Put Range From URL without source authorization",
            range(Call::new(PUT, "/rng?comp=range")),
            NOTHING,
        )?;
        self.step(
            "Put Range From URL with source authorization",
            range(Call::new(PUT, "/rng?comp=range"))
                .header("x-ms-copy-source-authorization", &token),
            Show {
                present: &[
                    "etag",
                    "last-modified",
                    "x-ms-content-crc64",
                    "x-ms-file-last-write-time",
                ],
                exact: &["content-length", "x-ms-request-server-encrypted"],
                body: Expect::Empty,
            },
        )?;
        self.step(
            "Get File after Put Range From URL",
            Call::new(GET, "/rng"),
            READ,
        )?;
        self.step(
            "Abort Copy File of a completed copy",
            Call::new(PUT, &format!("/dst?comp=copy&copyid={id}"))
                .header("x-ms-copy-action", "abort"),
            NOTHING,
        )?;
        self.step(
            "Copy File from a missing source",
            Call::new(PUT, "/missing-copy").header("x-ms-copy-source", &self.url("/absent")),
            NOTHING,
        )?;
        Ok(())
    }

    /// Row F-34: a trailing dot is kept only where its header says so, and the source and
    /// destination headers act separately.
    pub(super) fn trailing_dots(&mut self) -> Result<()> {
        let kept = |call: Call| call.header("x-ms-allow-trailing-dot", "true");
        self.step(
            "Create File with a trailing dot allowed",
            kept(
                Call::new(PUT, "/dotted.")
                    .header("x-ms-type", "file")
                    .header("x-ms-content-length", "8"),
            ),
            CREATED,
        )?;
        self.step(
            "Get File Properties with the dot allowed",
            kept(Call::new(HEAD, "/dotted.")),
            PROPERTIES,
        )?;
        self.step(
            "Get File Properties of the dotted name without the header",
            Call::new(HEAD, "/dotted."),
            NOTHING,
        )?;
        self.step(
            "Get File Properties of the name without the dot",
            Call::new(HEAD, "/dotted"),
            NOTHING,
        )?;
        let source = self.url("/dotted.");
        self.step(
            "Copy File with only the destination dot allowed",
            kept(Call::new(PUT, "/d1.").header("x-ms-copy-source", &source)),
            NOTHING,
        )?;
        self.step(
            "Copy File with only the source dot allowed",
            Call::new(PUT, "/d2.")
                .header("x-ms-copy-source", &source)
                .header("x-ms-source-allow-trailing-dot", "true"),
            COPIED,
        )?;
        self.step(
            "Get File Properties of the copy without a dot",
            Call::new(HEAD, "/d2"),
            PROPERTIES,
        )?;
        self.step(
            "Get File Properties of the copy with the dot allowed",
            kept(Call::new(HEAD, "/d2.")),
            NOTHING,
        )?;
        Ok(())
    }
}

const LISTED: Show<'static> = Show {
    present: &["etag", "last-modified"],
    exact: &["x-ms-content-length", "content-type"],
    body: Expect::Leaves,
};
const RANGE_WRITE: Show<'static> = Show {
    present: &[
        "etag",
        "last-modified",
        "content-md5",
        "x-ms-file-last-write-time",
    ],
    exact: &["content-length", "x-ms-request-server-encrypted"],
    body: Expect::Empty,
};

impl Probe<'_> {
    /// Row F-39: Azure Files allocates in 512-byte sectors, which List Ranges reports whole,
    /// joined where they touch and cut at the window, and a clear frees only sectors it covers.
    pub(super) fn range_allocation(&mut self) -> Result<()> {
        let write = |path: &str, from: u64, mode: &str| {
            Call::new(PUT, path)
                .header("x-ms-write", mode)
                .header("x-ms-range", &format!("bytes={from}-{}", from + 7))
        };
        self.step(
            "Create File of a mebibyte",
            Call::new(PUT, "/sectors")
                .header("x-ms-type", "file")
                .header("x-ms-content-length", "1048576"),
            CREATED,
        )?;
        for (name, from) in [
            ("Put Range of 8 bytes at 0", 0),
            ("Put Range of 8 bytes at 512", 512),
            ("Put Range of 8 bytes at 10000", 10_000),
        ] {
            self.step(
                name,
                write("/sectors?comp=range", from, "update").body(BYTES),
                RANGE_WRITE,
            )?;
        }
        self.step(
            "List Ranges reports whole sectors and joins touching ones",
            Call::new(GET, "/sectors?comp=rangelist"),
            LISTED,
        )?;
        self.step(
            "List Ranges in a window",
            Call::new(GET, "/sectors?comp=rangelist").header("x-ms-range", "bytes=100-10000"),
            LISTED,
        )?;
        self.step(
            "Clear Range over part of two sectors and all of two more",
            Call::new(PUT, "/sectors?comp=range")
                .header("x-ms-write", "clear")
                .header("x-ms-range", "bytes=100-1999"),
            WRITTEN,
        )?;
        self.step(
            "List Ranges after the partial clear",
            Call::new(GET, "/sectors?comp=rangelist"),
            LISTED,
        )?;
        self.step(
            "Clear Range of exactly the bytes written",
            Call::new(PUT, "/sectors?comp=range")
                .header("x-ms-write", "clear")
                .header("x-ms-range", "bytes=0-7"),
            WRITTEN,
        )?;
        self.step(
            "List Ranges after clearing exactly the bytes written",
            Call::new(GET, "/sectors?comp=rangelist"),
            LISTED,
        )?;
        Ok(())
    }

    /// Row F-37: a bearer token manages shares and the service from 2024-11-04, and not before.
    pub(super) fn management_versions(&mut self) -> Result<()> {
        let opaque = Show {
            body: Expect::Opaque,
            ..Show::default()
        };
        for version in ["2024-08-04", "2024-11-04"] {
            self.step(
                &format!("List Shares at {version}"),
                Call::new(GET, "?comp=list").account().version(version),
                opaque,
            )?;
        }
        let share = |intent| {
            Call::new(GET, "?restype=share")
                .version("2024-11-04")
                .intent(intent)
        };
        self.step(
            "Get Share Properties at 2024-11-04 without the intent",
            share(None),
            opaque,
        )?;
        self.step(
            "Get Share Properties at 2024-11-04 with the intent",
            share(Some("backup")),
            opaque,
        )?;
        self.step(
            "Get Share Properties at 2024-11-04 with intent bogus",
            share(Some("bogus")),
            opaque,
        )?;
        Ok(())
    }
}
