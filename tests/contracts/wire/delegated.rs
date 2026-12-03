//! User-delegation SAS journeys for Queue, Table and Files (recording-plan rows Q-12, T-18 and
//! F-40, ADR-0066). The delegation key is read once per journey, held in memory and never
//! recorded; the cassette keeps only what each request answered.

use super::{
    Expect, Reply, Show,
    probe::{Call, Probe},
};
use crate::contracts::cassette::flat_xml;
use anyhow::{Context as _, Result};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use hmac::{Hmac, KeyInit as _, Mac as _};
use reqwest::Method;
use sha2::Sha256;

const PUT: Method = Method::PUT;
const GET: Method = Method::GET;
const POST: Method = Method::POST;
const DELETE: Method = Method::DELETE;
pub(super) const VERSION: &str = "2025-07-05";
const FORMAT: &str = "application/json;odata=nometadata";
const MESSAGE: &str = "<QueueMessage><MessageText>AZUIFER-</MessageText></QueueMessage>";

/// The parts of a user delegation key a SAS needs.
pub(super) struct Key {
    oid: String,
    tid: String,
    start: String,
    expiry: String,
    version: String,
    value: Vec<u8>,
}

fn parse_key(reply: &Reply) -> Result<Key> {
    let text = std::str::from_utf8(&reply.bytes).context("key response is not text")?;
    let fields = flat_xml(text, "UserDelegationKey").context("no UserDelegationKey")?;
    let field = |name: &str| {
        fields
            .get(name)
            .cloned()
            .with_context(|| format!("key response has no {name}"))
    };
    Ok(Key {
        oid: field("SignedOid")?,
        tid: field("SignedTid")?,
        start: field("SignedStart")?,
        expiry: field("SignedExpiry")?,
        version: field("SignedVersion")?,
        value: STANDARD.decode(field("Value")?).context("key value")?,
    })
}

fn escape(text: &str) -> String {
    text.replace('+', "%2B")
        .replace('/', "%2F")
        .replace('=', "%3D")
        .replace(':', "%3A")
}

/// What differs between the services' signatures.
pub(super) enum Scope {
    Queue {
        canonical: String,
    },
    Table {
        canonical: String,
        table: String,
        partition: Option<String>,
    },
    File {
        canonical: String,
        resource: &'static str,
        content_type: Option<String>,
    },
}

/// Signs a user-delegation SAS with `key`. `service` is the `sks` the token claims, which a
/// mismatch journey sets to another service.
pub(super) fn sas(key: &Key, scope: &Scope, permission: &str, service: &str) -> Result<String> {
    let mut fields = vec![permission.to_owned(), String::new(), key.expiry.clone()];
    let canonical = match scope {
        Scope::Queue { canonical }
        | Scope::Table { canonical, .. }
        | Scope::File { canonical, .. } => canonical,
    };
    fields.push(canonical.clone());
    for value in [&key.oid, &key.tid, &key.start, &key.expiry] {
        fields.push(value.clone());
    }
    fields.extend([
        service.to_owned(),
        key.version.clone(),
        String::new(),
        String::new(),
    ]);
    fields.extend([String::new(), String::new(), VERSION.to_owned()]);
    if let Scope::Table { partition, .. } = scope {
        let pk = partition.clone().unwrap_or_default();
        fields.extend([pk.clone(), String::new(), pk, String::new()]);
    }
    if let Scope::File { content_type, .. } = scope {
        fields.extend([
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            content_type.clone().unwrap_or_default(),
        ]);
    }
    let mut mac = Hmac::<Sha256>::new_from_slice(&key.value).map_err(|_| anyhow::anyhow!("key"))?;
    mac.update(fields.join("\n").as_bytes());
    let signature = escape(&STANDARD.encode(mac.finalize().into_bytes()));
    let mut query = format!(
        "sv={VERSION}&sp={permission}&se={}&skoid={}&sktid={}&skt={}&ske={}&sks={service}&skv={}",
        escape(&key.expiry),
        key.oid,
        key.tid,
        escape(&key.start),
        escape(&key.expiry),
        key.version,
    );
    match scope {
        Scope::Table {
            table, partition, ..
        } => {
            query.push_str(&format!("&tn={table}"));
            if let Some(pk) = partition {
                query.push_str(&format!("&spk={pk}&epk={pk}"));
            }
        }
        Scope::File {
            resource,
            content_type,
            ..
        } => {
            query.push_str(&format!("&sr={resource}"));
            if let Some(content_type) = content_type {
                query.push_str(&format!("&rsct={}", escape(content_type)));
            }
        }
        Scope::Queue { .. } => {}
    }
    Ok(format!("{query}&sig={signature}"))
}

/// Signs a Blob user-delegation SAS over `canonical` (`/blob/account/container[/blob]`) for
/// the resource type `resource` (`b` or `c`).
pub(super) fn blob_sas(
    key: &Key,
    canonical: &str,
    resource: &str,
    permission: &str,
) -> Result<String> {
    let to_sign = format!(
        "{permission}\n\n{}\n{canonical}\n{}\n{}\n{}\n{}\nb\n{}\n\n\n\n\n\n\nhttps\n{VERSION}\n{resource}\n\n\n\n\n\n\n",
        key.expiry, key.oid, key.tid, key.start, key.expiry, key.version
    );
    let mut mac = Hmac::<Sha256>::new_from_slice(&key.value).map_err(|_| anyhow::anyhow!("key"))?;
    mac.update(to_sign.as_bytes());
    let signature = escape(&STANDARD.encode(mac.finalize().into_bytes()));
    Ok(format!(
        "sv={VERSION}&sr={resource}&sp={permission}&spr=https&se={}&skoid={}&sktid={}&skt={}&ske={}&sks=b&skv={}&sig={signature}",
        escape(&key.expiry),
        key.oid,
        key.tid,
        escape(&key.start),
        escape(&key.expiry),
        key.version,
    ))
}

impl Probe<'_> {
    fn key_request() -> Call {
        Call::blob(POST, "?restype=service&comp=userdelegationkey")
            .account()
            .version(VERSION)
            .header("content-type", "application/xml")
            .body(
                format!(
                    "<KeyInfo><Start>{}</Start><Expiry>{}</Expiry></KeyInfo>",
                    crate::iso(-120),
                    crate::iso(1800)
                )
                .as_bytes(),
            )
    }

    /// Reads a delegation key for the service this probe's endpoint serves.
    fn delegation_key(&mut self, step: &str) -> Result<Key> {
        let reply = self.step(step, Self::key_request(), Show::XML_LEAVES)?;
        parse_key(&reply)
    }

    /// Reads a delegation key without recording the request, for a grid that signs many SAS.
    pub(super) fn quiet_delegation_key(&self) -> Result<Key> {
        let reply = self.fetch(Self::key_request())?;
        anyhow::ensure!(reply.status == 200, "delegation key: HTTP {}", reply.status);
        parse_key(&reply)
    }

    fn anon(method: Method, path: &str) -> Call {
        Call::blob(method, path).version(VERSION).anonymous()
    }

    /// Row Q-12: Queue operations under user-delegation SAS scopes.
    pub(super) fn queue_delegation(&mut self) -> Result<()> {
        let key = self.delegation_key("Get User Delegation Key for the Queue service")?;
        let account = super::probe::signing_account(self.endpoint());
        let scope = Scope::Queue {
            canonical: format!("/queue/{account}/{}", self.share()),
        };
        let sign = |permission: &str, service: &str| sas(&key, &scope, permission, service);
        let add = sign("a", "q")?;
        self.step(
            "Put Message with an add-scope SAS",
            Self::anon(POST, &format!("/messages?{add}")).body(MESSAGE.as_bytes()),
            Show::XML_LEAVES,
        )?;
        let read = sign("r", "q")?;
        self.step(
            "Peek Messages with a read-scope SAS",
            Self::anon(GET, &format!("/messages?peekonly=true&{read}")),
            Show::XML_LEAVES,
        )?;
        self.step(
            "Get Queue Metadata with a read-scope SAS",
            Self::anon(GET, &format!("?comp=metadata&{read}")),
            Show::default(),
        )?;
        let process = sign("p", "q")?;
        let got = self.step(
            "Get Messages with a process-scope SAS",
            Self::anon(GET, &format!("/messages?{process}")),
            Show::XML_LEAVES,
        )?;
        let id = got.element("MessageId").context("no message ID")?;
        let receipt = got.element("PopReceipt").context("no pop receipt")?;
        let update = sign("u", "q")?;
        let updated = self.step(
            "Update Message with an update-scope SAS",
            Self::anon(
                PUT,
                &format!(
                    "/messages/{id}?popreceipt={}&visibilitytimeout=0&{update}",
                    escape(&receipt)
                ),
            )
            .body(MESSAGE.as_bytes()),
            Show {
                present: &["x-ms-popreceipt", "x-ms-time-next-visible"],
                ..Show::default()
            },
        )?;
        let receipt = updated
            .headers
            .get("x-ms-popreceipt")
            .and_then(|value| value.to_str().ok())
            .context("no new pop receipt")?
            .to_owned();
        self.step(
            "Delete Message with a process-scope SAS",
            Self::anon(
                DELETE,
                &format!("/messages/{id}?popreceipt={}&{process}", escape(&receipt)),
            ),
            Show::default(),
        )?;
        let forged = sign("a", "b")?;
        self.step(
            "Put Message with a SAS that names the Blob service",
            Self::anon(POST, &format!("/messages?{forged}")).body(MESSAGE.as_bytes()),
            Show::default(),
        )?;
        Ok(())
    }

    /// Row T-18: Table entity operations under user-delegation SAS scopes.
    pub(super) fn table_delegation(&mut self) -> Result<()> {
        let key = self.delegation_key("Get User Delegation Key for the Table service")?;
        let account = super::probe::signing_account(self.endpoint());
        let table = self.share().to_owned();
        let scope = |partition: Option<&str>| Scope::Table {
            canonical: format!("/table/{account}/{table}"),
            table: table.clone(),
            partition: partition.map(str::to_owned),
        };
        let entity = |pk: &str, rk: &str| {
            format!("{{\"PartitionKey\":\"{pk}\",\"RowKey\":\"{rk}\",\"Value\":\"one\"}}")
        };
        let json = |call: Call| {
            call.header("accept", FORMAT)
                .header("dataserviceversion", "3.0")
        };
        let in_range = scope(Some("a"));
        let add = sas(&key, &in_range, "a", "t")?;
        self.step(
            "Insert Entity within the SAS partition range",
            json(Self::anon(POST, &format!("?{add}")))
                .header("prefer", "return-no-content")
                .header("content-type", "application/json")
                .body(entity("a", "r1").as_bytes()),
            Show::default(),
        )?;
        let read = sas(&key, &in_range, "r", "t")?;
        self.step(
            "Query Entities within the SAS partition range",
            json(Self::anon(
                GET,
                &format!("()?%24filter=PartitionKey%20eq%20%27a%27&{read}"),
            )),
            Show::TABLE_ROWS,
        )?;
        let update = sas(&key, &in_range, "u", "t")?;
        let entity_path = |query: &str| format!("(PartitionKey='a',RowKey='r1')?{query}");
        for (step, method) in [
            ("Merge Entity with an update-scope SAS", "PATCH"),
            ("Update Entity with an update-scope SAS", "PUT"),
        ] {
            self.step(
                step,
                json(Self::anon(
                    Method::from_bytes(method.as_bytes())?,
                    &entity_path(&update),
                ))
                .header("if-match", "*")
                .header("content-type", "application/json")
                .body(entity("a", "r1").as_bytes()),
                Show::default(),
            )?;
        }
        let upsert = sas(&key, &in_range, "au", "t")?;
        self.step(
            "Insert Or Replace Entity with an add and update SAS",
            json(Self::anon(PUT, &entity_path(&upsert)))
                .header("content-type", "application/json")
                .body(entity("a", "r1").as_bytes()),
            Show::default(),
        )?;
        let delete = sas(&key, &in_range, "d", "t")?;
        self.step(
            "Delete Entity with a delete-scope SAS",
            json(Self::anon(DELETE, &entity_path(&delete))).header("if-match", "*"),
            Show::default(),
        )?;
        self.step(
            "Insert Entity outside the SAS partition range",
            json(Self::anon(POST, &format!("?{add}")))
                .header("prefer", "return-no-content")
                .header("content-type", "application/json")
                .body(entity("b", "r1").as_bytes()),
            Show::default(),
        )?;
        let forged = sas(&key, &in_range, "a", "q")?;
        self.step(
            "Insert Entity with a SAS that names the Queue service",
            json(Self::anon(POST, &format!("?{forged}")))
                .header("prefer", "return-no-content")
                .header("content-type", "application/json")
                .body(entity("a", "r2").as_bytes()),
            Show::default(),
        )?;
        Ok(())
    }

    /// Row F-40: FileREST operations under share- and file-scoped user-delegation SAS.
    pub(super) fn files_delegation(&mut self) -> Result<()> {
        let key = self.delegation_key("Get User Delegation Key for the File service")?;
        let account = super::probe::signing_account(self.endpoint());
        let share = self.share().to_owned();
        let on_share = Scope::File {
            canonical: format!("/file/{account}/{share}"),
            resource: "s",
            content_type: None,
        };
        let on_file = |content_type: Option<&str>| Scope::File {
            canonical: format!("/file/{account}/{share}/doc.txt"),
            resource: "f",
            content_type: content_type.map(str::to_owned),
        };
        let call = |method: Method, path: &str| Self::anon(method, path).intent(Some("backup"));
        let create = sas(&key, &on_share, "cw", "f")?;
        self.step(
            "Create Directory with a share-scoped SAS",
            call(PUT, &format!("/dir?restype=directory&{create}")),
            Show {
                present: &["etag"],
                ..Show::default()
            },
        )?;
        self.step(
            "Create File with a share-scoped SAS",
            call(PUT, &format!("/doc.txt?{create}"))
                .header("x-ms-type", "file")
                .header("x-ms-content-length", "8"),
            Show {
                present: &["etag"],
                ..Show::default()
            },
        )?;
        let write = sas(&key, &on_share, "w", "f")?;
        self.step(
            "Put Range with a share-scoped SAS",
            call(PUT, &format!("/doc.txt?comp=range&{write}"))
                .header("x-ms-write", "update")
                .header("x-ms-range", "bytes=0-7")
                .body(b"AZUIFER-"),
            Show {
                present: &["etag"],
                ..Show::default()
            },
        )?;
        let list = sas(&key, &on_share, "l", "f")?;
        self.step(
            "List Directories and Files with a share-scoped SAS",
            call(GET, &format!("?restype=directory&comp=list&{list}")),
            Show::XML_LEAVES,
        )?;
        let read = sas(&key, &on_file(Some("text/plain")), "r", "f")?;
        self.step(
            "Get File with a file-scoped SAS and a content type override",
            call(GET, &format!("/doc.txt?{read}")),
            Show {
                present: &["etag"],
                exact: &["content-type"],
                body: Expect::Bytes(b"AZUIFER-"),
            },
        )?;
        let delete = sas(&key, &on_share, "d", "f")?;
        self.step(
            "Delete File with a share-scoped SAS",
            call(DELETE, &format!("/doc.txt?{delete}")),
            Show::default(),
        )?;
        self.step(
            "Delete Directory with a share-scoped SAS",
            call(DELETE, &format!("/dir?restype=directory&{delete}")),
            Show::default(),
        )?;
        let properties = sas(&key, &on_share, "r", "f")?;
        self.step(
            "Get Share Properties with a share-scoped SAS",
            call(GET, &format!("?restype=share&{properties}")),
            Show::default(),
        )?;
        let forged = sas(&key, &on_share, "l", "b")?;
        self.step(
            "List Directories and Files with a SAS that names the Blob service",
            call(GET, &format!("?restype=directory&comp=list&{forged}")),
            Show::default(),
        )?;
        Ok(())
    }
}
