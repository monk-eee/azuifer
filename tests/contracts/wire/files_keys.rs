//! FileREST journeys that sign with the account key (recording-plan row F-35).

use super::{
    Expect, Show,
    probe::{Call, Probe},
};
use crate::contracts::{cassette::Source, live};
use anyhow::{Context as _, Result};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use reqwest::Method;

const PUT: Method = Method::PUT;
const HEAD: Method = Method::HEAD;

/// The public emulator key every local Azuifer account accepts.
const LOCAL_KEY: &str =
    "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==";

/// The account key for `source`: the disposable account's own key, read once and kept in memory.
pub(super) fn key_for(source: Source) -> Result<Vec<u8>> {
    if source == Source::Azure {
        return live::account_key();
    }
    STANDARD.decode(LOCAL_KEY).context("local key")
}

const PROPERTIES: Show<'static> = Show {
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
    exact: &["content-length", "x-ms-type", "x-ms-file-attributes"],
    body: Expect::Empty,
};

impl Probe<'_> {
    /// Row F-35: how the `x-ms-file-request-intent` header behaves when the request is signed
    /// with Shared Key, which needs no intent.
    pub(super) fn shared_key_intent(&mut self) -> Result<()> {
        self.setup(
            Call::new(PUT, "/keyed")
                .intent(None)
                .shared_key()
                .header("x-ms-type", "file")
                .header("x-ms-content-length", "8"),
            201,
            "create the test file",
        )?;
        for (step, intent) in [
            (
                "Get File Properties with Shared Key and intent bogus",
                "bogus",
            ),
            (
                "Get File Properties with Shared Key and intent backup",
                "backup",
            ),
            (
                "Get File Properties with Shared Key and an empty intent",
                "",
            ),
        ] {
            self.step(
                step,
                Call::new(HEAD, "/keyed").intent(Some(intent)).shared_key(),
                PROPERTIES,
            )?;
        }
        Ok(())
    }
}
