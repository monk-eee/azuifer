//! The rest of the Blob authorization grid (recording-plan rows B-66 to B-70): the user
//! delegation SAS and anonymous cells of the blob operations, and the page, append, copy,
//! lease, tier and query operations once with every credential the manifest advertises.

use super::{
    Show,
    blob::{JSON_FORMAT, QUERY_BLOB},
    blob_grid::{Auth, EVERY},
    blob_grid_blobs::TAGS,
    probe::{Call, Probe},
};
use anyhow::{Context as _, Result};
use reqwest::Method;

const PUT: Method = Method::PUT;
const GET: Method = Method::GET;
const HEAD: Method = Method::HEAD;
const POST: Method = Method::POST;
const DELETE: Method = Method::DELETE;
const DATA: &[u8] = b"AZUIFER-";
const BLOCK: &str = "blockid=MDAwMQ%3D%3D";
const BLOCK_LIST: &str = "<BlockList><Latest>MDAwMQ==</Latest></BlockList>";
const SECTOR: usize = 512;

/// What a write step keeps: the entity tag and modification time.
const WRITTEN: Show<'static> = Show::empty_body(&["etag", "last-modified"], &[]);
const PLAIN: Show<'static> = Show::empty_body(&[], &[]);

impl Probe<'_> {
    /// Opens the container to anonymous reads, so a copy or a read needs no credential for it
    /// (unrecorded setup).
    fn make_public(&self) -> Result<()> {
        self.setup(
            Call::blob(PUT, "?restype=container&comp=acl")
                .header("x-ms-blob-public-access", "container"),
            200,
            "open the container to anonymous reads",
        )
    }

    /// A block blob `name` of `size` bytes, left for the journey to use (unrecorded setup).
    fn seed_sized(&self, name: &str, size: usize) -> Result<()> {
        self.setup(
            Call::blob(PUT, &format!("/{name}"))
                .header("x-ms-blob-type", "BlockBlob")
                .body(&vec![b'S'; size]),
            201,
            "seed a source blob",
        )
    }

    /// A page blob or append blob `name` (unrecorded setup).
    fn seed_kind(&self, name: &str, kind: &str) -> Result<()> {
        let call = Call::blob(PUT, &format!("/{name}")).header("x-ms-blob-type", kind);
        let call = if kind == "PageBlob" {
            call.header("x-ms-blob-content-length", "1024")
        } else {
            call
        };
        self.setup(call, 201, "seed a page or append blob")
    }

    /// The address of blob `name` in this journey's container, for a copy source.
    fn blob_source_url(&self, name: &str) -> Result<String> {
        Ok(self
            .endpoint()
            .join(&format!("{}/{name}", self.share()))?
            .to_string())
    }

    /// Row B-66: user delegation SAS and anonymous reads of the blob operations that took
    /// the other credentials in B-61 to B-65.
    pub(super) fn blob_grid_delegation(&mut self) -> Result<()> {
        self.make_public()?;
        self.seed_blob("u1")?;
        self.setup(
            Call::blob(PUT, "/u1?comp=tags").body(TAGS.as_bytes()),
            204,
            "tag a blob",
        )?;
        let ud = Auth::Delegation;
        let label = ud.label();
        let steps = [
            (
                "Get Blob Metadata",
                GET,
                "/u1?comp=metadata",
                "u1",
                Show::empty_body(&["etag"], &["x-ms-meta-grid"]),
            ),
            (
                "Get Blob Tags",
                GET,
                "/u1?comp=tags",
                "u1",
                Show::XML_LEAVES,
            ),
            (
                "Get Block List",
                GET,
                "/u1?comp=blocklist&blocklisttype=all",
                "u1",
                Show::XML_LEAVES,
            ),
        ];
        for (op, method, path, name, show) in steps {
            let call = self.on_blob(ud, Call::blob(method, path), name)?;
            self.step(&format!("{op} with {label}"), call, show)?;
        }
        let call = Call::blob(PUT, "/u2")
            .header("x-ms-blob-type", "BlockBlob")
            .body(DATA);
        let call = self.on_blob(ud, call, "u2")?;
        self.step(
            &format!("Put Blob with {label}"),
            call,
            Show::empty_body(
                &["etag", "last-modified"],
                &["x-ms-request-server-encrypted"],
            ),
        )?;
        let call = Call::blob(PUT, "/u1?comp=metadata").header("x-ms-meta-grid", "two");
        let call = self.on_blob(ud, call, "u1")?;
        self.step(&format!("Set Blob Metadata with {label}"), call, WRITTEN)?;
        let call =
            Call::blob(PUT, "/u1?comp=properties").header("x-ms-blob-content-type", "text/plain");
        let call = self.on_blob(ud, call, "u1")?;
        self.step(&format!("Set Blob Properties with {label}"), call, WRITTEN)?;
        let call = Call::blob(PUT, "/u1?comp=tags").body(TAGS.as_bytes());
        let call = self.on_blob(ud, call, "u1")?;
        self.step(&format!("Set Blob Tags with {label}"), call, PLAIN)?;
        let call = self.on_blob(ud, Call::blob(PUT, "/u1?comp=snapshot"), "u1")?;
        self.step(
            &format!("Snapshot Blob with {label}"),
            call,
            Show::empty_body(&["etag", "x-ms-snapshot"], &[]),
        )?;
        self.seed_blob("u3")?;
        let call = self.on_blob(ud, Call::blob(DELETE, "/u3"), "u3")?;
        self.step(&format!("Delete Blob with {label}"), call, PLAIN)?;
        let anonymous = Auth::Anonymous.label();
        for (op, method, path, show) in [
            (
                "Get Blob Metadata",
                GET,
                "/u1?comp=metadata",
                Show::empty_body(&["etag"], &["x-ms-meta-grid"]),
            ),
            (
                "Get Blob Properties",
                HEAD,
                "/u1",
                Show::empty_body(&["etag"], &["content-length"]),
            ),
            (
                "Get Block List",
                GET,
                "/u1?comp=blocklist&blocklisttype=committed",
                Show::XML_LEAVES,
            ),
            (
                "Get Container Metadata",
                GET,
                "?restype=container&comp=metadata",
                Show::empty_body(&["etag"], &[]),
            ),
            (
                "Get Container Properties",
                GET,
                "?restype=container",
                Show::empty_body(&["etag"], &[]),
            ),
        ] {
            self.step(
                &format!("{op} with {anonymous}"),
                Call::blob(method, path).anonymous(),
                show,
            )?;
        }
        self.step(
            "Get Block List of all blocks with Anonymous",
            Call::blob(GET, "/u1?comp=blocklist&blocklisttype=all").anonymous(),
            Show::XML_LEAVES,
        )?;
        self.step(
            "Preflight Blob Request with a bearer token",
            Call::blob(Method::OPTIONS, "/u1")
                .header("origin", "https://grid.example")
                .header("access-control-request-method", "GET"),
            PLAIN,
        )?;
        Ok(())
    }

    /// Row B-67: page blobs.
    pub(super) fn blob_grid_pages(&mut self) -> Result<()> {
        self.make_public()?;
        self.seed_kind("pg", "PageBlob")?;
        self.seed_sized("src", SECTOR)?;
        let page = vec![b'P'; SECTOR];
        let written =
            Show::empty_body(&["etag", "last-modified", "x-ms-blob-sequence-number"], &[]);
        for auth in EVERY {
            let call = Call::blob(PUT, "/pg?comp=page")
                .header("x-ms-page-write", "update")
                .header("x-ms-range", "bytes=0-511")
                .body(&page);
            let call = self.on_blob(auth, call, "pg")?;
            self.step(&format!("Put Page with {}", auth.label()), call, written)?;
        }
        for auth in EVERY {
            let call = self.on_blob(auth, Call::blob(GET, "/pg?comp=pagelist"), "pg")?;
            self.step(
                &format!("Get Page Ranges with {}", auth.label()),
                call,
                Show::XML_LEAVES,
            )?;
        }
        for auth in EVERY {
            let call =
                Call::blob(PUT, "/pg?comp=properties").header("x-ms-blob-content-length", "1024");
            let call = self.on_blob(auth, call, "pg")?;
            self.step(
                &format!("Resize Page Blob with {}", auth.label()),
                call,
                Show::empty_body(&["etag", "x-ms-blob-sequence-number"], &[]),
            )?;
        }
        for auth in EVERY {
            let call = Call::blob(PUT, "/pg?comp=properties")
                .header("x-ms-sequence-number-action", "increment");
            let call = self.on_blob(auth, call, "pg")?;
            self.step(
                &format!("Update Sequence Number with {}", auth.label()),
                call,
                Show::empty_body(&["etag", "x-ms-blob-sequence-number"], &[]),
            )?;
        }
        let source = self.blob_source_url("src")?;
        for auth in EVERY {
            let call = Call::blob(PUT, "/pg?comp=page")
                .header("x-ms-page-write", "update")
                .header("x-ms-copy-source", &source)
                .header("x-ms-source-range", "bytes=0-511")
                .header("x-ms-range", "bytes=512-1023");
            let call = self.on_blob(auth, call, "pg")?;
            self.step(
                &format!("Put Page From URL with {}", auth.label()),
                call,
                written,
            )?;
        }
        Ok(())
    }

    /// Row B-68: block and append blobs.
    pub(super) fn blob_grid_blocks(&mut self) -> Result<()> {
        self.make_public()?;
        self.seed_sized("src", SECTOR)?;
        self.seed_kind("ap", "AppendBlob")?;
        self.seed_kind("ap2", "AppendBlob")?;
        for index in 0..EVERY.len() {
            self.seed_kind(&format!("sl{index}"), "AppendBlob")?;
        }
        let staged = Show::empty_body(&[], &["x-ms-request-server-encrypted"]);
        for (index, auth) in EVERY.into_iter().enumerate() {
            let name = format!("bk{index}");
            let call = Call::blob(PUT, &format!("/{name}?comp=block&{BLOCK}")).body(DATA);
            let call = self.on_blob(auth, call, &name)?;
            self.step(&format!("Put Block with {}", auth.label()), call, staged)?;
        }
        for (index, auth) in EVERY.into_iter().enumerate() {
            let name = format!("bk{index}");
            let call =
                Call::blob(PUT, &format!("/{name}?comp=blocklist")).body(BLOCK_LIST.as_bytes());
            let call = self.on_blob(auth, call, &name)?;
            self.step(
                &format!("Put Block List with {}", auth.label()),
                call,
                WRITTEN,
            )?;
        }
        let appended = Show::empty_body(
            &[
                "etag",
                "last-modified",
                "x-ms-blob-append-offset",
                "x-ms-blob-committed-block-count",
            ],
            &[],
        );
        for auth in EVERY {
            let call = Call::blob(PUT, "/ap?comp=appendblock").body(DATA);
            let call = self.on_blob(auth, call, "ap")?;
            self.step(
                &format!("Append Block with {}", auth.label()),
                call,
                appended,
            )?;
        }
        let source = self.blob_source_url("src")?;
        for auth in EVERY {
            let call = Call::blob(PUT, "/ap2?comp=appendblock")
                .header("x-ms-copy-source", &source)
                .header("x-ms-source-range", "bytes=0-511");
            let call = self.on_blob(auth, call, "ap2")?;
            self.step(
                &format!("Append Block From URL with {}", auth.label()),
                call,
                appended,
            )?;
        }
        for (index, auth) in EVERY.into_iter().enumerate() {
            let name = format!("sl{index}");
            let call = self.on_blob(auth, Call::blob(PUT, &format!("/{name}?comp=seal")), &name)?;
            self.step(
                &format!("Seal Append Blob with {}", auth.label()),
                call,
                Show::empty_body(&["etag", "x-ms-blob-sealed"], &[]),
            )?;
        }
        Ok(())
    }

    /// Row B-69: copying a blob, and writing one from a URL.
    pub(super) fn blob_grid_copies(&mut self) -> Result<()> {
        self.make_public()?;
        self.seed_sized("src", SECTOR)?;
        self.seed_kind("ic", "PageBlob")?;
        let snapshot = self.fetch(Call::blob(PUT, "/ic?comp=snapshot"))?;
        let time = snapshot
            .field("x-ms-snapshot")
            .context("no snapshot time")?
            .to_owned();
        let source = self.blob_source_url("src")?;
        let copy_ids = std::cell::RefCell::new(Vec::new());
        for (index, auth) in EVERY.into_iter().enumerate() {
            let name = format!("cp{index}");
            let call = Call::blob(PUT, &format!("/{name}")).header("x-ms-copy-source", &source);
            let call = self.on_blob(auth, call, &name)?;
            let reply = self.step(
                &format!("Copy Blob with {}", auth.label()),
                call,
                Show::empty_body(&["etag", "x-ms-copy-id"], &["x-ms-copy-status"]),
            )?;
            copy_ids
                .borrow_mut()
                .push(reply.field("x-ms-copy-id").unwrap_or_default().to_owned());
        }
        for (index, auth) in EVERY.into_iter().enumerate() {
            let name = format!("cp{index}");
            let id = copy_ids.borrow()[index].clone();
            let call = Call::blob(PUT, &format!("/{name}?comp=copy&copyid={id}"))
                .header("x-ms-copy-action", "abort");
            let call = self.on_blob(auth, call, &name)?;
            self.step(
                &format!("Abort Copy Blob with {}", auth.label()),
                call,
                PLAIN,
            )?;
        }
        for (index, auth) in EVERY.into_iter().enumerate() {
            let name = format!("pf{index}");
            let call = Call::blob(PUT, &format!("/{name}"))
                .header("x-ms-blob-type", "BlockBlob")
                .header("x-ms-copy-source", &source);
            let call = self.on_blob(auth, call, &name)?;
            self.step(
                &format!("Put Blob From URL with {}", auth.label()),
                call,
                Show::empty_body(
                    &["etag", "last-modified"],
                    &["x-ms-request-server-encrypted"],
                ),
            )?;
        }
        for (index, auth) in EVERY.into_iter().enumerate() {
            let name = format!("pb{index}");
            let call = Call::blob(PUT, &format!("/{name}?comp=block&{BLOCK}"))
                .header("x-ms-copy-source", &source);
            let call = self.on_blob(auth, call, &name)?;
            self.step(
                &format!("Put Block From URL with {}", auth.label()),
                call,
                Show::empty_body(&[], &["x-ms-request-server-encrypted"]),
            )?;
        }
        let incremental = format!("{}/ic?snapshot={time}", self.source_prefix()?);
        for (index, auth) in EVERY.into_iter().enumerate() {
            let name = format!("id{index}");
            let call = Call::blob(PUT, &format!("/{name}?comp=incrementalcopy"))
                .header("x-ms-copy-source", &incremental);
            let call = self.on_blob(auth, call, &name)?;
            self.step(
                &format!("Incremental Copy Blob with {}", auth.label()),
                call,
                Show::empty_body(&["etag", "x-ms-copy-id"], &["x-ms-copy-status"]),
            )?;
        }
        Ok(())
    }

    /// The address of this journey's container, without a trailing slash.
    fn source_prefix(&self) -> Result<String> {
        Ok(self.endpoint().join(self.share())?.to_string())
    }

    /// Row B-70: leases, tiers and queries, and the account-level search.
    pub(super) fn blob_grid_lease_query(&mut self) -> Result<()> {
        self.seed_blob("l1")?;
        self.seed_blob("t1")?;
        self.setup(
            Call::blob(PUT, "/data")
                .header("x-ms-blob-type", "BlockBlob")
                .header("content-type", "application/json")
                .body(QUERY_BLOB),
            201,
            "create the JSON blob",
        )?;
        self.setup(
            Call::blob(PUT, "/l1?comp=tags").body(TAGS.as_bytes()),
            204,
            "tag a blob",
        )?;
        for auth in EVERY {
            let call = Call::blob(PUT, "/l1?comp=lease")
                .header("x-ms-lease-action", "acquire")
                .header("x-ms-lease-duration", "15");
            let call = self.on_blob(auth, call, "l1")?;
            let reply = self.step(
                &format!("Lease Blob with {}", auth.label()),
                call,
                Show::empty_body(&["etag", "x-ms-lease-id"], &[]),
            )?;
            if reply.status == 201 {
                let id = reply
                    .field("x-ms-lease-id")
                    .context("no lease id")?
                    .to_owned();
                self.setup(
                    Call::blob(PUT, "/l1?comp=lease")
                        .header("x-ms-lease-action", "release")
                        .header("x-ms-lease-id", &id),
                    200,
                    "release the blob lease",
                )?;
            }
        }
        for auth in EVERY {
            let call = Call::blob(PUT, "/t1?comp=tier").header("x-ms-access-tier", "Cool");
            let call = self.on_blob(auth, call, "t1")?;
            self.step(&format!("Set Blob Tier with {}", auth.label()), call, PLAIN)?;
        }
        let request = format!(
            "<QueryRequest><QueryType>SQL</QueryType><Expression>SELECT id, name FROM BlobStorage</Expression><InputSerialization>{JSON_FORMAT}</InputSerialization><OutputSerialization>{JSON_FORMAT}</OutputSerialization></QueryRequest>"
        );
        for auth in EVERY {
            let call = Call::blob(POST, "/data?comp=query")
                .header("content-type", "application/xml; charset=UTF-8")
                .body(request.as_bytes());
            let call = self.on_blob(auth, call, "data")?;
            self.step(
                &format!("Query Blob Contents with {}", auth.label()),
                call,
                Show {
                    body: super::Expect::Query,
                    exact: &["content-type"],
                    ..Show::default()
                },
            )?;
        }
        let find = "?comp=blobs&where=%22grid%22%3D%27absent%27";
        for auth in [Auth::Key, Auth::Lite, Auth::Account] {
            let call = self.blob_grid_call(auth, Call::blob(GET, find).account(), "", "")?;
            self.step(
                &format!("Find Blobs by Tags with {}", auth.label()),
                call,
                Show::XML_LEAVES,
            )?;
        }
        Ok(())
    }
}
