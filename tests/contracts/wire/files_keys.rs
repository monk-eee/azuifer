//! FileREST journeys that sign with the account key (recording-plan row F-35).

use super::{
    Expect, Show,
    probe::{Call, Probe},
};
use crate::contracts::{cassette::Source, live};
use anyhow::{Context as _, Result};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use hmac::{Hmac, KeyInit as _, Mac as _};
use reqwest::Method;
use sha2::Sha256;

const PUT: Method = Method::PUT;
const HEAD: Method = Method::HEAD;
const GET: Method = Method::GET;

/// The public emulator key every local Azuifer account accepts.
pub(super) const LOCAL_KEY: &str =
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

const ACL: &str = "<?xml version=\"1.0\" encoding=\"utf-8\"?><SignedIdentifiers><SignedIdentifier><Id>reader</Id><AccessPolicy><Start>2020-01-01T00:00:00.0000000Z</Start><Expiry>2099-01-01T00:00:00.0000000Z</Expiry><Permission>r</Permission></AccessPolicy></SignedIdentifier></SignedIdentifiers>";
const NO_ACL: &str = "<?xml version=\"1.0\" encoding=\"utf-8\"?><SignedIdentifiers />";
const DATA: &[u8] = b"AZUIFER-";

fn escape(text: &str) -> String {
    text.replace('+', "%2B")
        .replace('/', "%2F")
        .replace('=', "%3D")
}

impl Probe<'_> {
    /// The query of a service SAS for a file that takes everything from stored policy `policy`.
    fn policy_sas(&self, path: &str, policy: &str) -> Result<String> {
        let key = self.account_key().context("no account key to sign a SAS")?;
        let account = super::probe::signing_account(self.endpoint());
        let version = super::probe::BASELINE;
        let resource = format!("/file/{account}/{}/{path}", self.share());
        let to_sign = format!("\n\n\n{resource}\n{policy}\n\n\n{version}\n\n\n\n\n");
        let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| anyhow::anyhow!("key"))?;
        mac.update(to_sign.as_bytes());
        let sig = STANDARD.encode(mac.finalize().into_bytes());
        Ok(format!(
            "sv={version}&sr=f&si={policy}&sig={}",
            escape(&sig)
        ))
    }

    fn keyed(&self, call: Call) -> Call {
        call.intent(None).shared_key()
    }

    /// Row F-02: a share's stored access policy, and the SAS that borrows its limits.
    pub(super) fn share_acl(&mut self) -> Result<()> {
        self.setup(
            self.keyed(
                Call::new(PUT, "/policy.txt")
                    .header("x-ms-type", "file")
                    .header("x-ms-content-length", "8"),
            ),
            201,
            "create the test file",
        )?;
        self.setup(
            self.keyed(
                Call::new(PUT, "/policy.txt?comp=range")
                    .header("x-ms-write", "update")
                    .header("x-ms-range", "bytes=0-7")
                    .body(DATA),
            ),
            201,
            "write the test file",
        )?;
        self.step(
            "Set Share ACL with one read policy",
            self.keyed(Call::new(PUT, "?restype=share&comp=acl").body(ACL.as_bytes())),
            Show {
                present: &["etag", "last-modified"],
                ..Show::default()
            },
        )?;
        self.step(
            "Get Share ACL",
            self.keyed(Call::new(GET, "?restype=share&comp=acl")),
            Show {
                present: &["etag", "last-modified"],
                exact: &["content-type"],
                body: Expect::Leaves,
            },
        )?;
        let sas = self.policy_sas("policy.txt", "reader")?;
        self.step(
            "Get File with the policy SAS",
            Call::new(GET, &format!("/policy.txt?{sas}"))
                .intent(None)
                .anonymous(),
            Show {
                present: &["etag", "last-modified"],
                exact: &["content-length", "x-ms-type"],
                body: Expect::Bytes(DATA),
            },
        )?;
        self.step(
            "Put Range with the read-only policy SAS",
            Call::new(PUT, &format!("/policy.txt?comp=range&{sas}"))
                .intent(None)
                .anonymous()
                .header("x-ms-write", "update")
                .header("x-ms-range", "bytes=0-7")
                .body(DATA),
            Show::default(),
        )?;
        self.step(
            "Set Share ACL with no policies",
            self.keyed(Call::new(PUT, "?restype=share&comp=acl").body(NO_ACL.as_bytes())),
            Show {
                present: &["etag", "last-modified"],
                ..Show::default()
            },
        )?;
        self.step(
            "Get File with the revoked policy SAS",
            Call::new(GET, &format!("/policy.txt?{sas}"))
                .intent(None)
                .anonymous(),
            Show::default(),
        )?;
        Ok(())
    }
}
