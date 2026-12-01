//! Table journeys that sign with the account key or a service SAS (recording-plan row T-06).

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
const FORMAT: &str = "application/json;odata=nometadata";

const ACL: &str = "<?xml version=\"1.0\" encoding=\"utf-8\"?><SignedIdentifiers><SignedIdentifier><Id>reader</Id><AccessPolicy><Start>2020-01-01T00:00:00.0000000Z</Start><Expiry>2099-01-01T00:00:00.0000000Z</Expiry><Permission>r</Permission></AccessPolicy></SignedIdentifier></SignedIdentifiers>";
const NO_ACL: &str = "<?xml version=\"1.0\" encoding=\"utf-8\"?><SignedIdentifiers />";
const LISTING: Show<'static> = Show {
    present: &[],
    exact: &["content-type"],
    body: Expect::Leaves,
};
const JSON: Show<'static> = Show {
    present: &[],
    exact: &[],
    body: Expect::Rows("value"),
};

fn escape(text: &str) -> String {
    text.replace('+', "%2B")
        .replace('/', "%2F")
        .replace('=', "%3D")
}

impl Probe<'_> {
    /// A service SAS for the table. `range` limits it to one partition; `policy` borrows a
    /// stored access policy instead of naming permissions.
    fn table_sas(&self, range: Option<&str>, policy: Option<&str>) -> Result<String> {
        let key = self.account_key().context("no account key to sign a SAS")?;
        let account = super::probe::signing_account(self.endpoint());
        let version = super::probe::BASELINE;
        let table = self.share();
        let (sp, se) = if policy.is_some() {
            ("", "")
        } else {
            ("r", "2099-01-01T00:00:00Z")
        };
        let si = policy.unwrap_or_default();
        let (pk, _) = range.map_or(("", ""), |pk| (pk, pk));
        let to_sign =
            format!("{sp}\n\n{se}\n/table/{account}/{table}\n{si}\n\n\n{version}\n{pk}\n\n{pk}\n");
        let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| anyhow::anyhow!("key"))?;
        mac.update(to_sign.as_bytes());
        let sig = escape(&STANDARD.encode(mac.finalize().into_bytes()));
        let mut query = format!("sv={version}&tn={table}");
        if policy.is_none() {
            query.push_str(&format!("&sp={sp}&se={}", escape(se)));
        }
        if let Some(policy) = policy {
            query.push_str(&format!("&si={policy}"));
        }
        if range.is_some() {
            query.push_str(&format!("&spk={pk}&epk={pk}"));
        }
        Ok(format!("{query}&sig={sig}"))
    }

    fn insert(&self, partition: &str) -> Result<()> {
        self.setup(
            Call::blob(POST, "")
                .header("accept", FORMAT)
                .header("dataserviceversion", "3.0")
                .header("prefer", "return-no-content")
                .header("content-type", "application/json")
                .body(format!("{{\"PartitionKey\":\"{partition}\",\"RowKey\":\"r1\"}}").as_bytes()),
            204,
            "insert a test entity",
        )
    }

    fn query(&self, partition: &str, sas: &str) -> Call {
        Call::blob(
            GET,
            &format!("()?%24filter=PartitionKey%20eq%20%27{partition}%27&{sas}"),
        )
        .anonymous()
        .header("accept", FORMAT)
        .header("dataserviceversion", "3.0")
    }

    /// Row T-06: Shared Key table ACLs and the service SAS that follows them.
    pub(super) fn table_acl_and_sas(&mut self) -> Result<()> {
        self.insert("a")?;
        self.insert("b")?;
        self.step(
            "Set Table ACL with one read policy",
            Call::blob(PUT, "?comp=acl")
                .table_key()
                .header("accept", "application/xml")
                .header("content-type", "application/xml")
                .body(ACL.as_bytes()),
            Show::default(),
        )?;
        self.step(
            "Get Table ACL",
            Call::blob(GET, "?comp=acl")
                .table_key()
                .header("accept", "application/xml"),
            LISTING,
        )?;
        let ranged = self.table_sas(Some("a"), None)?;
        self.step(
            "Query Entities with a SAS limited to partition a",
            self.query("a", &ranged),
            JSON,
        )?;
        self.step(
            "Query Entities outside the SAS partition range",
            self.query("b", &ranged),
            Show::default(),
        )?;
        let by_policy = self.table_sas(None, Some("reader"))?;
        self.step(
            "Set Table ACL with no policies",
            Call::blob(PUT, "?comp=acl")
                .table_key()
                .header("accept", "application/xml")
                .header("content-type", "application/xml")
                .body(NO_ACL.as_bytes()),
            Show::default(),
        )?;
        self.step(
            "Query Entities with the deleted policy SAS",
            self.query("a", &by_policy),
            Show::default(),
        )?;
        Ok(())
    }
}
