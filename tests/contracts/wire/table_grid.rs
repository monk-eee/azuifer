//! The Table authorization grid (recording-plan rows T-19 to T-22): each operation once with
//! every credential the manifest advertises for it that no earlier journey recorded.

use super::{
    Show,
    probe::{BASELINE, Call, Probe},
    queue_keys::escape,
};
use anyhow::{Context as _, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use hmac::{Hmac, KeyInit as _, Mac as _};
use reqwest::Method;
use sha2::Sha256;

const PUT: Method = Method::PUT;
const GET: Method = Method::GET;
const POST: Method = Method::POST;
const PATCH: Method = Method::PATCH;
const DELETE: Method = Method::DELETE;
const FORMAT: &str = "application/json;odata=nometadata";

const NO_PROPERTIES: &str = "<?xml version=\"1.0\" encoding=\"utf-8\"?><StorageServiceProperties><Logging><Version>1.0</Version><Read>false</Read><Write>false</Write><Delete>false</Delete><RetentionPolicy><Enabled>false</Enabled></RetentionPolicy></Logging><HourMetrics><Version>1.0</Version><Enabled>false</Enabled><RetentionPolicy><Enabled>false</Enabled></RetentionPolicy></HourMetrics><MinuteMetrics><Version>1.0</Version><Enabled>false</Enabled><RetentionPolicy><Enabled>false</Enabled></RetentionPolicy></MinuteMetrics><Cors /></StorageServiceProperties>";
const ACL: &str = "<?xml version=\"1.0\" encoding=\"utf-8\"?><SignedIdentifiers><SignedIdentifier><Id>grid</Id><AccessPolicy><Start>2020-01-01T00:00:00.0000000Z</Start><Expiry>2099-01-01T00:00:00.0000000Z</Expiry><Permission>r</Permission></AccessPolicy></SignedIdentifier></SignedIdentifiers>";

#[derive(Clone, Copy)]
enum Auth {
    Key,
    Lite,
    Account,
    Service,
}

impl Auth {
    fn label(self) -> &'static str {
        match self {
            Self::Key => "Shared Key",
            Self::Lite => "Shared Key Lite",
            Self::Account => "Account SAS",
            Self::Service => "Service SAS",
        }
    }
}

const KEYED: [Auth; 3] = [Auth::Key, Auth::Lite, Auth::Account];
const ALL: [Auth; 4] = [Auth::Key, Auth::Lite, Auth::Account, Auth::Service];

/// An OData JSON request for the table of the journey.
pub(super) fn json(call: Call) -> Call {
    call.header("accept", FORMAT)
        .header("dataserviceversion", "3.0")
        .header("content-type", "application/json")
}

fn xml(call: Call) -> Call {
    call.header("accept", "application/xml")
        .header("content-type", "application/xml")
}

pub(super) fn entity(row: &str, value: &str) -> Vec<u8> {
    format!("{{\"PartitionKey\":\"p\",\"RowKey\":\"{row}\",\"Value\":\"{value}\"}}").into_bytes()
}

pub(super) fn row_path(row: &str) -> String {
    format!("(PartitionKey='p',RowKey='{row}')")
}

impl Probe<'_> {
    /// An Account SAS for the Table service with every permission and resource type.
    fn table_account_sas(&self) -> Result<String> {
        let key = self.account_key().context("no account key to sign a SAS")?;
        let account = super::probe::signing_account(self.endpoint());
        let (sp, se) = ("rwdlacup", "2099-01-01T00:00:00Z");
        let to_sign = format!("{account}\n{sp}\nt\nsco\n\n{se}\n\n\n{BASELINE}\n\n");
        let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| anyhow::anyhow!("key"))?;
        mac.update(to_sign.as_bytes());
        let sig = escape(&STANDARD.encode(mac.finalize().into_bytes()));
        Ok(format!(
            "sv={BASELINE}&ss=t&srt=sco&sp={sp}&se={}&sig={sig}",
            escape(se)
        ))
    }

    /// A service SAS for the table of the journey that permits query, add, update and delete.
    fn table_service_sas(&self) -> Result<String> {
        let key = self.account_key().context("no account key to sign a SAS")?;
        let account = super::probe::signing_account(self.endpoint());
        let table = self.share();
        let (sp, se) = ("raud", "2099-01-01T00:00:00Z");
        let to_sign = format!("{sp}\n\n{se}\n/table/{account}/{table}\n\n\n\n{BASELINE}\n\n\n\n");
        let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| anyhow::anyhow!("key"))?;
        mac.update(to_sign.as_bytes());
        let sig = escape(&STANDARD.encode(mac.finalize().into_bytes()));
        Ok(format!(
            "sv={BASELINE}&tn={table}&sp={sp}&se={}&sig={sig}",
            escape(se)
        ))
    }

    fn table_grid_call(&self, auth: Auth, call: Call) -> Result<Call> {
        Ok(match auth {
            Auth::Key => call.table_key(),
            Auth::Lite => call.table_key_lite(),
            Auth::Account => call.with_sas(&self.table_account_sas()?),
            Auth::Service => call.with_sas(&self.table_service_sas()?),
        })
    }

    /// An entity the journey did not record, written with the bearer token.
    fn seed_row(&self, row: &str) -> Result<()> {
        self.setup(
            json(Call::blob(POST, "").header("prefer", "return-no-content"))
                .body(&entity(row, "seed")),
            204,
            "seed an entity",
        )
    }

    /// Row T-19: the service-level operations, and Create and Delete Table.
    pub(super) fn table_grid_service(&mut self) -> Result<()> {
        let plain = Show::default();
        let properties = "?restype=service&comp=properties";
        for auth in KEYED {
            let call = xml(Call::blob(PUT, properties).account()).body(NO_PROPERTIES.as_bytes());
            let call = self.table_grid_call(auth, call)?;
            self.step(
                &format!("Set Table Service Properties with {}", auth.label()),
                call,
                plain,
            )?;
        }
        for auth in KEYED {
            let call = self.table_grid_call(auth, xml(Call::blob(GET, properties).account()))?;
            self.step(
                &format!("Get Table Service Properties with {}", auth.label()),
                call,
                Show::XML_LEAVES,
            )?;
        }
        let query = format!("Tables?%24filter=TableName%20eq%20%27{}%27", self.share());
        for auth in KEYED {
            let call = self.table_grid_call(auth, json(Call::blob(GET, &query).account()))?;
            self.step(
                &format!("Query Tables with {}", auth.label()),
                call,
                Show::TABLE_ROWS,
            )?;
        }
        for (suffix, auth) in [("a", Auth::Key), ("b", Auth::Lite), ("c", Auth::Account)] {
            let name = format!("{}{suffix}", self.share());
            let create = json(
                Call::blob(POST, "Tables")
                    .account()
                    .header("prefer", "return-no-content"),
            )
            .body(format!("{{\"TableName\":\"{name}\"}}").as_bytes());
            let create = self.table_grid_call(auth, create)?;
            self.step(
                &format!("Create Table with {}", auth.label()),
                create,
                plain,
            )?;
            let delete = json(Call::blob(DELETE, &format!("Tables('{name}')")).account());
            let delete = self.table_grid_call(auth, delete)?;
            self.step(
                &format!("Delete Table with {}", auth.label()),
                delete,
                plain,
            )?;
        }
        Ok(())
    }

    /// Row T-20: Insert Entity, Insert Or Replace Entity and Insert Or Merge Entity.
    pub(super) fn table_grid_upsert(&mut self) -> Result<()> {
        let written = Show::empty_body(&["etag"], &[]);
        let ret = |call: Call| call.header("prefer", "return-no-content");
        for (auth, row) in ALL.into_iter().zip(["i1", "i2", "i3", "i4"]) {
            let call = ret(json(Call::blob(POST, ""))).body(&entity(row, "one"));
            let call = self.table_grid_call(auth, call)?;
            self.step(
                &format!("Insert Entity with {}", auth.label()),
                call,
                written,
            )?;
        }
        for (auth, row) in ALL.into_iter().zip(["r1", "r2", "r3", "r4"]) {
            let call = ret(json(Call::blob(PUT, &row_path(row)))).body(&entity(row, "one"));
            let call = self.table_grid_call(auth, call)?;
            self.step(
                &format!("Insert Or Replace Entity with {}", auth.label()),
                call,
                written,
            )?;
        }
        for (auth, row) in ALL.into_iter().zip(["m1", "m2", "m3", "m4"]) {
            let call = ret(json(Call::blob(PATCH, &row_path(row)))).body(&entity(row, "one"));
            let call = self.table_grid_call(auth, call)?;
            self.step(
                &format!("Insert Or Merge Entity with {}", auth.label()),
                call,
                written,
            )?;
        }
        Ok(())
    }

    /// Row T-21: Merge, Update and Delete Entity on entities the journey seeded.
    pub(super) fn table_grid_modify(&mut self) -> Result<()> {
        let written = Show::empty_body(&["etag"], &[]);
        let unconditional = |call: Call| json(call).header("if-match", "*");
        for (auth, row) in ALL.into_iter().zip(["a1", "a2", "a3", "a4"]) {
            self.seed_row(row)?;
            let call =
                unconditional(Call::blob(PATCH, &row_path(row))).body(&entity(row, "merged"));
            let call = self.table_grid_call(auth, call)?;
            self.step(
                &format!("Merge Entity with {}", auth.label()),
                call,
                written,
            )?;
        }
        for (auth, row) in ALL.into_iter().zip(["b1", "b2", "b3", "b4"]) {
            self.seed_row(row)?;
            let call = unconditional(Call::blob(PUT, &row_path(row))).body(&entity(row, "updated"));
            let call = self.table_grid_call(auth, call)?;
            self.step(
                &format!("Update Entity with {}", auth.label()),
                call,
                written,
            )?;
        }
        for (auth, row) in ALL.into_iter().zip(["c1", "c2", "c3", "c4"]) {
            self.seed_row(row)?;
            let call =
                self.table_grid_call(auth, unconditional(Call::blob(DELETE, &row_path(row))))?;
            self.step(
                &format!("Delete Entity with {}", auth.label()),
                call,
                Show::default(),
            )?;
        }
        Ok(())
    }

    /// Row T-22: Query Entities, Entity Group Transactions and the access policy operations.
    pub(super) fn table_grid_read(&mut self) -> Result<()> {
        let plain = Show::default();
        self.seed_row("q1")?;
        let query = "()?%24filter=PartitionKey%20eq%20%27p%27";
        for auth in KEYED {
            let call = self.table_grid_call(auth, json(Call::blob(GET, query)))?;
            self.step(
                &format!("Query Entities with {}", auth.label()),
                call,
                Show::TABLE_ROWS,
            )?;
        }
        let table = self.endpoint().join(self.share())?;
        for (auth, row) in ALL.into_iter().zip(["t1", "t2", "t3", "t4"]) {
            let payload = String::from_utf8(entity(row, "batch"))?;
            let body = format!(
                "--batch_grid\r\nContent-Type: multipart/mixed; boundary=changeset_grid\r\n\r\n\
                 --changeset_grid\r\nContent-Type: application/http\r\nContent-Transfer-Encoding: binary\r\nContent-ID: 1\r\n\r\n\
                 POST {table} HTTP/1.1\r\nContent-Type: application/json\r\nAccept: application/json;odata=nometadata\r\nPrefer: return-no-content\r\nContent-Length: {}\r\n\r\n{payload}\r\n\
                 --changeset_grid--\r\n--batch_grid--\r\n",
                payload.len()
            );
            let call = Call::blob(POST, "$batch")
                .account()
                .header("accept", "application/json;odata=nometadata")
                .header("dataserviceversion", "3.0")
                .header("content-type", "multipart/mixed; boundary=batch_grid")
                .body(body.as_bytes());
            let call = self.table_grid_call(auth, call)?;
            let reply = self.step(
                &format!("Entity Group Transactions with {}", auth.label()),
                call,
                plain,
            )?;
            ensure!(
                reply.status != 202
                    || String::from_utf8_lossy(&reply.bytes).contains("HTTP/1.1 204"),
                "the batch was accepted but its insert did not succeed"
            );
        }
        let acl = "?comp=acl";
        let policies = |call: Call| xml(call);
        let call = self.table_grid_call(Auth::Lite, policies(Call::blob(GET, acl)))?;
        self.step("Get Table ACL with Shared Key Lite", call, Show::XML_LEAVES)?;
        let call = self.table_grid_call(
            Auth::Lite,
            policies(Call::blob(PUT, acl)).body(ACL.as_bytes()),
        )?;
        self.step("Set Table ACL with Shared Key Lite", call, plain)?;
        self.step(
            "Set Table ACL with a bearer token",
            policies(Call::blob(PUT, acl)).body(ACL.as_bytes()),
            plain,
        )?;
        Ok(())
    }
}
