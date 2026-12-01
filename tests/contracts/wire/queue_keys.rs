//! Queue journeys that sign with the account key or a service SAS (recording-plan row Q-05).

use super::{
    Expect, Show,
    probe::{Call, Probe},
};
use anyhow::{Context as _, Result};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use hmac::{Hmac, KeyInit as _, Mac as _};
use reqwest::Method;
use sha2::Sha256;

const PUT: Method = Method::PUT;
const GET: Method = Method::GET;
const POST: Method = Method::POST;

const ACL: &str = "<?xml version=\"1.0\" encoding=\"utf-8\"?><SignedIdentifiers><SignedIdentifier><Id>reader</Id><AccessPolicy><Start>2020-01-01T00:00:00.0000000Z</Start><Expiry>2099-01-01T00:00:00.0000000Z</Expiry><Permission>r</Permission></AccessPolicy></SignedIdentifier></SignedIdentifiers>";
const NO_ACL: &str = "<?xml version=\"1.0\" encoding=\"utf-8\"?><SignedIdentifiers />";
const MESSAGE: &str = "<QueueMessage><MessageText>AZUIFER-</MessageText></QueueMessage>";
const LISTING: Show<'static> = Show {
    present: &[],
    exact: &["content-type"],
    body: Expect::Leaves,
};

fn escape(text: &str) -> String {
    text.replace('+', "%2B")
        .replace('/', "%2F")
        .replace('=', "%3D")
}

impl Probe<'_> {
    /// A service SAS for the queue: `permission` and a far expiry, or a stored policy `si`.
    fn queue_sas(&self, permission: Option<&str>, policy: Option<&str>) -> Result<String> {
        let key = self.account_key().context("no account key to sign a SAS")?;
        let account = super::probe::signing_account(self.endpoint());
        let version = super::probe::BASELINE;
        let (sp, se) = match permission {
            Some(permission) => (permission, "2099-01-01T00:00:00Z"),
            None => ("", ""),
        };
        let si = policy.unwrap_or_default();
        let resource = format!("/queue/{account}/{}", self.share());
        let to_sign = format!("{sp}\n\n{se}\n{resource}\n{si}\n\n\n{version}");
        let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| anyhow::anyhow!("key"))?;
        mac.update(to_sign.as_bytes());
        let sig = escape(&STANDARD.encode(mac.finalize().into_bytes()));
        let mut query = format!("sv={version}");
        if permission.is_some() {
            query.push_str(&format!("&sp={sp}&se={}", escape(se)));
        }
        if policy.is_some() {
            query.push_str(&format!("&si={si}"));
        }
        Ok(format!("{query}&sig={sig}"))
    }

    fn signed(call: Call) -> Call {
        call.shared_key()
    }

    /// Row Q-05: Shared Key queue ACLs and the service SAS that follows them.
    pub(super) fn queue_acl_and_sas(&mut self) -> Result<()> {
        self.step(
            "Set Queue ACL with one read policy",
            Self::signed(Call::blob(PUT, "?comp=acl").body(ACL.as_bytes())),
            Show::default(),
        )?;
        self.step(
            "Get Queue ACL",
            Self::signed(Call::blob(GET, "?comp=acl")),
            LISTING,
        )?;
        let add = self.queue_sas(Some("a"), None)?;
        let read = self.queue_sas(Some("r"), None)?;
        let by_policy = self.queue_sas(None, Some("reader"))?;
        self.step(
            "Put Message with an add-scope SAS",
            Call::blob(POST, &format!("/messages?{add}"))
                .anonymous()
                .body(MESSAGE.as_bytes()),
            LISTING,
        )?;
        self.step(
            "Peek Messages with a read-scope SAS",
            Call::blob(GET, &format!("/messages?peekonly=true&{read}")).anonymous(),
            LISTING,
        )?;
        self.step(
            "Get Messages with a read-only SAS",
            Call::blob(GET, &format!("/messages?{read}")).anonymous(),
            Show::default(),
        )?;
        self.step(
            "Set Queue ACL with no policies",
            Self::signed(Call::blob(PUT, "?comp=acl").body(NO_ACL.as_bytes())),
            Show::default(),
        )?;
        self.step(
            "Peek Messages with the deleted policy SAS",
            Call::blob(GET, &format!("/messages?peekonly=true&{by_policy}")).anonymous(),
            Show::default(),
        )?;
        Ok(())
    }
}
