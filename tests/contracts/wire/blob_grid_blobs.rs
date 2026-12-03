//! The Blob authorization grid for blobs (recording-plan rows B-64 and B-65): each blob
//! operation once with every key-backed credential the manifest advertises for it that no
//! earlier journey recorded.

use super::{
    Expect, Show,
    blob_grid::{ALL, Auth},
    probe::{Call, Probe},
};
use anyhow::Result;
use reqwest::Method;

const PUT: Method = Method::PUT;
const GET: Method = Method::GET;
const HEAD: Method = Method::HEAD;
const DELETE: Method = Method::DELETE;
const DATA: &[u8] = b"AZUIFER-";
pub(super) const TAGS: &str = "<?xml version=\"1.0\" encoding=\"utf-8\"?><Tags><TagSet><Tag><Key>grid</Key><Value>one</Value></Tag></TagSet></Tags>";
/// Every permission a blob service SAS may carry here, so the credential is never the reason
/// an operation is refused.
const PERMISSIONS: &str = "racwdxyt";

impl Probe<'_> {
    /// A block blob `name` with metadata, left for the journey to use (unrecorded setup).
    pub(super) fn seed_blob(&self, name: &str) -> Result<()> {
        self.setup(
            Call::blob(PUT, &format!("/{name}"))
                .header("x-ms-blob-type", "BlockBlob")
                .header("x-ms-meta-grid", "one")
                .body(DATA),
            201,
            "seed a blob",
        )
    }

    pub(super) fn on_blob(&self, auth: Auth, call: Call, name: &str) -> Result<Call> {
        let resource = format!("{}/{name}", self.share());
        self.blob_grid_call(auth, call, &resource, PERMISSIONS)
    }

    /// Row B-64: reading a blob.
    pub(super) fn blob_grid_blob_read(&mut self) -> Result<()> {
        self.seed_blob("r1")?;
        self.setup(
            Call::blob(PUT, "/r1?comp=tags").body(TAGS.as_bytes()),
            204,
            "tag a blob",
        )?;
        let bytes = Show {
            present: &["etag"],
            exact: &["content-length"],
            body: Expect::Bytes(DATA),
        };
        for auth in ALL {
            let call = self.on_blob(auth, Call::blob(GET, "/r1"), "r1")?;
            self.step(&format!("Get Blob with {}", auth.label()), call, bytes)?;
        }
        let properties = Show::empty_body(
            &["etag", "last-modified"],
            &["content-length", "x-ms-blob-type", "x-ms-meta-grid"],
        );
        for auth in ALL {
            let call = self.on_blob(auth, Call::blob(HEAD, "/r1"), "r1")?;
            self.step(
                &format!("Get Blob Properties with {}", auth.label()),
                call,
                properties,
            )?;
        }
        let metadata = Show::empty_body(&["etag", "last-modified"], &["x-ms-meta-grid"]);
        for auth in ALL {
            let call = self.on_blob(auth, Call::blob(GET, "/r1?comp=metadata"), "r1")?;
            self.step(
                &format!("Get Blob Metadata with {}", auth.label()),
                call,
                metadata,
            )?;
        }
        for auth in ALL {
            let call = self.on_blob(auth, Call::blob(GET, "/r1?comp=tags"), "r1")?;
            self.step(
                &format!("Get Blob Tags with {}", auth.label()),
                call,
                Show::XML_LEAVES,
            )?;
        }
        for auth in ALL {
            let path = "/r1?comp=blocklist&blocklisttype=all";
            let call = self.on_blob(auth, Call::blob(GET, path), "r1")?;
            self.step(
                &format!("Get Block List with {}", auth.label()),
                call,
                Show::XML_LEAVES,
            )?;
        }
        Ok(())
    }

    /// Row B-65: creating, changing and deleting a blob.
    pub(super) fn blob_grid_blob_write(&mut self) -> Result<()> {
        let written = Show::empty_body(
            &["etag", "last-modified"],
            &["x-ms-request-server-encrypted"],
        );
        for (index, auth) in ALL.into_iter().enumerate() {
            let name = format!("p{index}");
            let call = Call::blob(PUT, &format!("/{name}"))
                .header("x-ms-blob-type", "BlockBlob")
                .body(DATA);
            let call = self.on_blob(auth, call, &name)?;
            self.step(&format!("Put Blob with {}", auth.label()), call, written)?;
        }
        self.seed_blob("w1")?;
        for auth in ALL {
            let call = Call::blob(PUT, "/w1?comp=metadata").header("x-ms-meta-grid", "two");
            let call = self.on_blob(auth, call, "w1")?;
            self.step(
                &format!("Set Blob Metadata with {}", auth.label()),
                call,
                written,
            )?;
        }
        let changed = Show::empty_body(&["etag", "last-modified"], &[]);
        for auth in ALL {
            let call = Call::blob(PUT, "/w1?comp=properties")
                .header("x-ms-blob-content-type", "text/plain");
            let call = self.on_blob(auth, call, "w1")?;
            self.step(
                &format!("Set Blob Properties with {}", auth.label()),
                call,
                changed,
            )?;
        }
        let snapshot = Show::empty_body(
            &["etag", "last-modified", "x-ms-snapshot"],
            &["x-ms-request-server-encrypted"],
        );
        for auth in ALL {
            let call = self.on_blob(auth, Call::blob(PUT, "/w1?comp=snapshot"), "w1")?;
            self.step(
                &format!("Snapshot Blob with {}", auth.label()),
                call,
                snapshot,
            )?;
        }
        for auth in ALL {
            let call = Call::blob(PUT, "/w1?comp=tags").body(TAGS.as_bytes());
            let call = self.on_blob(auth, call, "w1")?;
            self.step(
                &format!("Set Blob Tags with {}", auth.label()),
                call,
                Show::default(),
            )?;
        }
        for (index, auth) in ALL.into_iter().enumerate() {
            let name = format!("d{index}");
            self.seed_blob(&name)?;
            let call = self.on_blob(auth, Call::blob(DELETE, &format!("/{name}")), &name)?;
            self.step(
                &format!("Delete Blob with {}", auth.label()),
                call,
                Show::default(),
            )?;
        }
        Ok(())
    }
}
