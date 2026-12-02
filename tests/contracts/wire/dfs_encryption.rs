//! Data Lake encryption scopes and customer-provided keys (recording-plan row D-20): a
//! filesystem with a default scope and overrides denied, then paths written and read with keys.

use super::{
    Expect, Show,
    blob_config::{OTHER_SCOPE, SCOPE},
    probe::{Call, Probe, cpk},
};
use anyhow::Result;
use reqwest::Method;

const PUT: Method = Method::PUT;
const GET: Method = Method::GET;
const HEAD: Method = Method::HEAD;
const PATCH: Method = Method::PATCH;
const DELETE: Method = Method::DELETE;

/// A synthetic 256-bit key and a different one.
const KEY: [u8; 32] = [7; 32];
const OTHER_KEY: [u8; 32] = [9; 32];
const DATA: &[u8] = b"AZUIFER-";

impl Probe<'_> {
    /// Row D-20: a default scope with overrides denied, then customer-provided keys.
    pub(super) fn path_encryption(&mut self) -> Result<()> {
        let scoped = format!("{}-s", self.share());
        let on_scoped = |method: Method, path: &str| {
            Call::blob(method, &format!("{scoped}{path}"))
                .account()
                .dfs()
        };
        self.step(
            "Create File System with a default scope and overrides denied",
            on_scoped(PUT, "?resource=filesystem")
                .header("x-ms-default-encryption-scope", SCOPE)
                .header("x-ms-deny-encryption-scope-override", "true"),
            Show {
                present: &["etag", "last-modified"],
                ..Show::default()
            },
        )?;
        self.step(
            "Get File System Properties reports the scope policy",
            on_scoped(HEAD, "?resource=filesystem"),
            Show::empty_body(
                &["etag", "last-modified"],
                &[
                    "x-ms-default-encryption-scope",
                    "x-ms-deny-encryption-scope-override",
                ],
            ),
        )?;
        self.step(
            "Create Path of a file inherits the default scope",
            on_scoped(PUT, "/inherited?resource=file"),
            Show::SCOPED_WRITE,
        )?;
        self.step(
            "Create Path of a directory inherits the default scope",
            on_scoped(PUT, "/dir?resource=directory"),
            Show::SCOPED_WRITE,
        )?;
        self.step(
            "Get Path Properties reports the inherited scope",
            on_scoped(HEAD, "/inherited"),
            Show::empty_body(
                &["etag", "last-modified"],
                &["x-ms-encryption-scope", "x-ms-server-encrypted"],
            ),
        )?;
        self.step(
            "Create Path with a different scope on the deny-override filesystem",
            on_scoped(PUT, "/other?resource=file").header("x-ms-encryption-scope", OTHER_SCOPE),
            Show::default(),
        )?;
        self.step(
            "Create Path with CPK headers on the deny-override filesystem",
            cpk(on_scoped(PUT, "/key?resource=file"), &KEY),
            Show::default(),
        )?;
        self.step(
            "Create Path with CPK headers",
            cpk(Call::blob(PUT, "/keyed?resource=file").dfs(), &KEY),
            Show::CPK_WRITE,
        )?;
        self.step(
            "Append Data without CPK headers",
            Call::blob(PATCH, "/keyed?action=append&position=0")
                .dfs()
                .body(DATA),
            Show::default(),
        )?;
        self.step(
            "Append Data with the matching key",
            cpk(
                Call::blob(PATCH, "/keyed?action=append&position=0")
                    .dfs()
                    .body(DATA),
                &KEY,
            ),
            Show::CPK_WRITE,
        )?;
        self.step(
            "Flush Data with the matching key",
            cpk(
                Call::blob(PATCH, "/keyed?action=flush&position=8").dfs(),
                &KEY,
            ),
            Show::CPK_WRITE,
        )?;
        self.step(
            "Read File without CPK headers",
            Call::blob(GET, "/keyed").dfs(),
            Show::default(),
        )?;
        self.step(
            "Read File with a mismatched key",
            cpk(Call::blob(GET, "/keyed").dfs(), &OTHER_KEY),
            Show::default(),
        )?;
        self.step(
            "Read File with the matching key",
            cpk(Call::blob(GET, "/keyed").dfs(), &KEY),
            Show {
                present: &["etag", "last-modified", "x-ms-encryption-key-sha256"],
                exact: &[],
                body: Expect::Bytes(DATA),
            },
        )?;
        self.step(
            "Get Path Properties without CPK headers",
            Call::blob(HEAD, "/keyed").dfs(),
            Show::default(),
        )?;
        self.setup(
            on_scoped(DELETE, "?resource=filesystem"),
            202,
            "delete the scoped filesystem",
        )
    }
}
