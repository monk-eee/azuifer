//! Blob service SAS journeys that sign with the account key (recording-plan row B-51) and the
//! Table key-order journey (T-16).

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
const DATA: &[u8] = b"AZUIFER-";
const FORMAT: &str = "application/json;odata=nometadata";

fn escape(text: &str) -> String {
    text.replace('+', "%2B")
        .replace('/', "%2F")
        .replace('=', "%3D")
        .replace(':', "%3A")
}

impl Probe<'_> {
    /// A blob service SAS for `blob` with `permission` and a far expiry.
    fn blob_sas(&self, blob: &str, permission: &str) -> Result<String> {
        let key = self.account_key().context("no account key to sign a SAS")?;
        let account = super::probe::signing_account(self.endpoint());
        let version = super::probe::BASELINE;
        let expiry = "2099-01-01T00:00:00Z";
        let canonical = format!("/blob/{account}/{}/{blob}", self.share());
        let to_sign =
            format!("{permission}\n\n{expiry}\n{canonical}\n\n\n\n{version}\nb\n\n\n\n\n\n\n");
        let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| anyhow::anyhow!("key"))?;
        mac.update(to_sign.as_bytes());
        let sig = escape(&STANDARD.encode(mac.finalize().into_bytes()));
        Ok(format!(
            "sv={version}&sr=b&sp={permission}&se={}&sig={sig}",
            escape(expiry)
        ))
    }

    /// Row B-51: what a create-only SAS may do to a blob that already exists.
    pub(super) fn create_only_sas(&mut self) -> Result<()> {
        let create = self.blob_sas("b1", "c")?;
        let put = |sas: &str| {
            Call::blob(PUT, &format!("/b1?{sas}"))
                .anonymous()
                .header("x-ms-blob-type", "BlockBlob")
                .body(DATA)
        };
        self.step(
            "Put Blob with a create-only SAS on a new blob",
            put(&create),
            Show {
                present: &["etag"],
                exact: &["x-ms-request-server-encrypted"],
                body: Expect::Empty,
            },
        )?;
        self.step(
            "Put Blob with the same SAS on the existing blob",
            put(&create),
            Show::default(),
        )?;
        self.step(
            "Get Blob shows the original bytes",
            Call::blob(GET, "/b1"),
            Show {
                present: &["etag"],
                exact: &["content-length"],
                body: Expect::Bytes(DATA),
            },
        )?;
        self.step(
            "Snapshot Blob with the create-only SAS",
            Call::blob(PUT, &format!("/b1?comp=snapshot&{create}")).anonymous(),
            Show::default(),
        )?;
        self.step(
            "Put Block with the create-only SAS on the existing blob",
            Call::blob(
                PUT,
                &format!("/b1?comp=block&blockid=MDAwMQ%3D%3D&{create}"),
            )
            .anonymous()
            .body(DATA),
            Show::default(),
        )?;
        self.step(
            "Put Block List with the create-only SAS on the existing blob",
            Call::blob(PUT, &format!("/b1?comp=blocklist&{create}"))
                .anonymous()
                .body(b"<BlockList><Latest>MDAwMQ==</Latest></BlockList>"),
            Show::default(),
        )?;
        let write = self.blob_sas("b1", "w")?;
        self.step(
            "Put Blob with a write SAS overwrites the blob",
            put(&write),
            Show {
                present: &["etag"],
                exact: &["x-ms-request-server-encrypted"],
                body: Expect::Empty,
            },
        )?;
        Ok(())
    }

    fn json(call: Call) -> Call {
        call.header("accept", FORMAT)
            .header("dataserviceversion", "3.0")
    }

    /// Row T-16: partition keys outside the Basic Multilingual Plane sort as UTF-16.
    pub(super) fn table_key_order(&mut self) -> Result<()> {
        for (key, value) in [
            ("\\ud7ff", "x1"),
            ("\\ud83d\\ude00", "x2"),
            ("\\ue000", "x3"),
        ] {
            self.setup(
                Self::json(Call::blob(POST, ""))
                    .header("prefer", "return-no-content")
                    .header("content-type", "application/json")
                    .body(
                        format!(
                            "{{\"PartitionKey\":\"{key}\",\"RowKey\":\"r1\",\"Value\":\"{value}\"}}"
                        )
                        .as_bytes(),
                    ),
                204,
                "insert a test entity",
            )?;
        }
        let keys = Show {
            present: &[],
            exact: &[],
            body: Expect::Keys,
        };
        self.step(
            "Query Entities returns keys in UTF-16 order",
            Self::json(Call::blob(GET, "()")),
            keys,
        )?;
        self.step(
            "Query Entities with top 1 pages with continuation headers",
            Self::json(Call::blob(GET, "()?%24top=1")),
            Show {
                present: &[
                    "x-ms-continuation-nextpartitionkey",
                    "x-ms-continuation-nextrowkey",
                ],
                exact: &[],
                body: Expect::Keys,
            },
        )?;
        self.step(
            "Query Entities with a PartitionKey range across the surrogate pair",
            Self::json(Call::blob(
                GET,
                "()?%24filter=PartitionKey%20ge%20%27%F0%9F%98%80%27%20and%20PartitionKey%20le%20%27%EE%80%80%27",
            )),
            keys,
        )?;
        self.step(
            "Query Entities with a filter on a string property",
            Self::json(Call::blob(GET, "()?%24filter=Value%20eq%20%27x2%27")),
            keys,
        )?;
        Ok(())
    }
}
