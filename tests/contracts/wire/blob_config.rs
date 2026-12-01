//! The Blob journeys behind recording-plan rows B-35 (anonymous public access) and B-59
//! (encryption scopes and customer-provided keys). Both need an account the recorder may
//! configure: public access allowed, and an encryption scope created through the control plane.

use super::{
    Expect, Show,
    probe::{Call, Probe},
};
use anyhow::Result;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use reqwest::Method;
use sha2::{Digest as _, Sha256};
use std::{thread::sleep, time::Duration};

const PUT: Method = Method::PUT;
const GET: Method = Method::GET;
const HEAD: Method = Method::HEAD;
const DELETE: Method = Method::DELETE;

/// The encryption scopes the account provides; the second differs so a request can name another.
pub(in crate::contracts) const SCOPE: &str = "testscope";
pub(in crate::contracts) const OTHER_SCOPE: &str = "otherscope";
/// A synthetic 256-bit key and a different one, as base64.
const KEY: [u8; 32] = [7; 32];
const OTHER_KEY: [u8; 32] = [9; 32];
const DATA: &[u8] = b"AZUIFER-";

const SCOPED_WRITE: Show<'static> = Show {
    present: &["etag", "last-modified"],
    exact: &["x-ms-request-server-encrypted", "x-ms-encryption-scope"],
    body: Expect::Empty,
};
const CPK_WRITE: Show<'static> = Show {
    present: &["etag", "last-modified", "x-ms-encryption-key-sha256"],
    exact: &["x-ms-request-server-encrypted"],
    body: Expect::Empty,
};
const LISTING: Show<'static> = Show {
    present: &[],
    exact: &["content-type"],
    body: Expect::Leaves,
};

fn cpk(call: Call, key: &[u8; 32]) -> Call {
    call.header("x-ms-encryption-key", &STANDARD.encode(key))
        .header(
            "x-ms-encryption-key-sha256",
            &STANDARD.encode(Sha256::digest(key)),
        )
        .header("x-ms-encryption-algorithm", "AES256")
}

impl Probe<'_> {
    fn seed(&self, path: &str, phase: &'static str) -> Result<()> {
        self.setup(
            Call::blob(PUT, path)
                .header("x-ms-blob-type", "BlockBlob")
                .body(DATA),
            201,
            phase,
        )
    }

    /// Public access can take a moment to apply; every anonymous step waits for it.
    fn settle() {
        sleep(Duration::from_secs(5));
    }

    /// Row B-35: a container's public access level, as an anonymous client sees it.
    pub(super) fn public_access(&mut self) -> Result<()> {
        self.seed("/public", "create the test blob")?;
        let access = |level: Option<&str>| {
            let call = Call::blob(PUT, "?restype=container&comp=acl");
            match level {
                Some(level) => call.header("x-ms-blob-public-access", level),
                None => call,
            }
        };
        self.step(
            "Set Container ACL with blob-level public access",
            access(Some("blob")),
            Show {
                present: &["etag", "last-modified"],
                ..Show::default()
            },
        )?;
        self.step(
            "Get Container ACL reports blob-level public access",
            Call::blob(GET, "?restype=container&comp=acl"),
            Show {
                present: &["etag", "last-modified"],
                exact: &["x-ms-blob-public-access", "content-type"],
                body: Expect::Leaves,
            },
        )?;
        Self::settle();
        self.step(
            "Get Blob anonymously",
            Call::blob(GET, "/public").anonymous(),
            Show {
                present: &["etag", "last-modified"],
                exact: &["x-ms-blob-type", "content-length"],
                body: Expect::Bytes(DATA),
            },
        )?;
        self.step(
            "List Blobs anonymously at blob-level access",
            Call::blob(GET, "?restype=container&comp=list").anonymous(),
            Show::default(),
        )?;
        self.step(
            "Set Container ACL with container-level public access",
            access(Some("container")),
            Show {
                present: &["etag", "last-modified"],
                ..Show::default()
            },
        )?;
        Self::settle();
        self.step(
            "List Blobs anonymously at container-level access",
            Call::blob(GET, "?restype=container&comp=list").anonymous(),
            LISTING,
        )?;
        self.step(
            "Set Container ACL back to private",
            access(None),
            Show {
                present: &["etag", "last-modified"],
                ..Show::default()
            },
        )?;
        Self::settle();
        self.step(
            "Get Blob anonymously after reverting to private",
            Call::blob(GET, "/public").anonymous(),
            Show::default(),
        )?;
        Ok(())
    }

    /// Row B-59: a default encryption scope with overrides denied, then customer-provided keys.
    pub(super) fn encryption(&mut self) -> Result<()> {
        let scoped = format!("{}-s", self.share());
        let container = |path: &str| Call::blob(PUT, &format!("{scoped}{path}")).account();
        self.step(
            "Create Container with a default scope and overrides denied",
            container("?restype=container")
                .header("x-ms-default-encryption-scope", SCOPE)
                .header("x-ms-deny-encryption-scope-override", "true"),
            Show {
                present: &["etag", "last-modified"],
                ..Show::default()
            },
        )?;
        self.step(
            "Get Container Properties reports the scope policy",
            Call::blob(HEAD, &format!("{scoped}?restype=container")).account(),
            Show {
                present: &["etag", "last-modified"],
                exact: &[
                    "x-ms-default-encryption-scope",
                    "x-ms-deny-encryption-scope-override",
                ],
                body: Expect::Empty,
            },
        )?;
        self.step(
            "List Containers reports the scope policy",
            Call::blob(GET, &format!("?comp=list&prefix={scoped}")).account(),
            LISTING,
        )?;
        self.step(
            "Put Blob inherits the default scope",
            container("/inherited")
                .header("x-ms-blob-type", "BlockBlob")
                .body(DATA),
            SCOPED_WRITE,
        )?;
        self.step(
            "Get Blob reports the inherited scope",
            Call::blob(GET, &format!("{scoped}/inherited")).account(),
            Show {
                present: &["etag", "last-modified"],
                exact: &["x-ms-encryption-scope", "x-ms-server-encrypted"],
                body: Expect::Bytes(DATA),
            },
        )?;
        self.step(
            "Put Blob with a different scope on the deny-override container",
            container("/other")
                .header("x-ms-blob-type", "BlockBlob")
                .header("x-ms-encryption-scope", OTHER_SCOPE)
                .body(DATA),
            Show::default(),
        )?;
        self.step(
            "Put Blob with CPK headers on the deny-override container",
            cpk(
                container("/key")
                    .header("x-ms-blob-type", "BlockBlob")
                    .body(DATA),
                &KEY,
            ),
            Show::default(),
        )?;
        self.step(
            "Put Blob with CPK headers and metadata",
            cpk(
                Call::blob(PUT, "/keyed")
                    .header("x-ms-blob-type", "BlockBlob")
                    .header("x-ms-meta-purpose", "contract")
                    .body(DATA),
                &KEY,
            ),
            CPK_WRITE,
        )?;
        self.step(
            "Get Blob without CPK headers",
            Call::blob(GET, "/keyed"),
            Show::default(),
        )?;
        self.step(
            "Get Blob with a mismatched key",
            cpk(Call::blob(GET, "/keyed"), &OTHER_KEY),
            Show::default(),
        )?;
        self.step(
            "Set Blob Metadata without CPK headers",
            Call::blob(PUT, "/keyed?comp=metadata").header("x-ms-meta-purpose", "changed"),
            Show::default(),
        )?;
        self.step(
            "Set Blob Metadata with the matching key",
            cpk(
                Call::blob(PUT, "/keyed?comp=metadata").header("x-ms-meta-purpose", "changed"),
                &KEY,
            ),
            CPK_WRITE,
        )?;
        self.step(
            "Get Blob with the matching key",
            cpk(Call::blob(GET, "/keyed"), &KEY),
            Show {
                present: &["etag", "last-modified", "x-ms-encryption-key-sha256"],
                exact: &["x-ms-meta-purpose"],
                body: Expect::Bytes(DATA),
            },
        )?;
        self.step(
            "List Blobs with metadata shows the key hash",
            Call::blob(
                GET,
                "?restype=container&comp=list&include=metadata&prefix=keyed",
            ),
            LISTING,
        )?;
        self.seed("/plain", "create the plain blob")?;
        self.step(
            "Get Blob with CPK headers on a blob without CPK",
            cpk(Call::blob(GET, "/plain"), &KEY),
            Show::default(),
        )?;
        self.step(
            "Put Block with CPK headers",
            cpk(
                Call::blob(PUT, "/staged?comp=block&blockid=MDAwMQ%3D%3D").body(DATA),
                &KEY,
            ),
            CPK_WRITE,
        )?;
        self.step(
            "Put Block List with a mismatched key",
            cpk(
                Call::blob(PUT, "/staged?comp=blocklist").body(BLOCK_LIST.as_bytes()),
                &OTHER_KEY,
            ),
            Show::default(),
        )?;
        self.step(
            "Put Block List with the matching key",
            cpk(
                Call::blob(PUT, "/staged?comp=blocklist").body(BLOCK_LIST.as_bytes()),
                &KEY,
            ),
            CPK_WRITE,
        )?;
        self.setup(
            Call::blob(DELETE, &format!("{scoped}?restype=container")).account(),
            202,
            "delete the scoped container",
        )
    }
}

const BLOCK_LIST: &str =
    "<?xml version=\"1.0\" encoding=\"utf-8\"?><BlockList><Latest>MDAwMQ==</Latest></BlockList>";
