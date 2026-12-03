//! Single-identity DFS authorization cells not covered by the earlier HNS journeys.

use super::{
    Case, Cassette, Expect, Show, files_keys,
    probe::{self, BASELINE, Call, Probe, Store},
    queue_keys::escape,
};
use crate::contracts::{cassette::Source, delegation_key_document, sign_sas};
use anyhow::{Context as _, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use hmac::{Hmac, KeyInit as _, Mac as _};
use reqwest::{Method, Url, blocking::Client};
use sha2::Sha256;

const PUT: Method = Method::PUT;
const GET: Method = Method::GET;
const HEAD: Method = Method::HEAD;
const PATCH: Method = Method::PATCH;
const POST: Method = Method::POST;
const DELETE: Method = Method::DELETE;
const DATA: &[u8] = b"AZUIFER-";
const PERMISSIONS: &str = "racwdlmeop";
const RETENTION: &[u8] = b"<StorageServiceProperties><DeleteRetentionPolicy><Enabled>true</Enabled><Days>1</Days></DeleteRetentionPolicy></StorageServiceProperties>";
const WRITTEN: Show<'static> = Show::empty_body(&["etag", "last-modified"], &[]);
const READ: Show<'static> = Show {
    present: &["etag", "last-modified"],
    exact: &["content-length", "x-ms-resource-type"],
    body: Expect::Bytes(DATA),
};

#[derive(Clone, Copy)]
enum Auth {
    Key,
    Lite,
    Account,
    Service,
    Delegated,
}

const ALL: [Auth; 5] = [
    Auth::Key,
    Auth::Lite,
    Auth::Account,
    Auth::Service,
    Auth::Delegated,
];
const KEYED: [Auth; 3] = [Auth::Key, Auth::Lite, Auth::Account];
const READERS: [Auth; 4] = [Auth::Key, Auth::Lite, Auth::Account, Auth::Service];

impl Auth {
    fn label(self) -> &'static str {
        match self {
            Self::Key => "Shared Key",
            Self::Lite => "Shared Key Lite",
            Self::Account => "Account SAS",
            Self::Service => "Service SAS",
            Self::Delegated => "User Delegation SAS",
        }
    }

    fn call(self, call: Call, sas: &Tokens) -> Call {
        match self {
            Self::Key => call.shared_key(),
            Self::Lite => call.shared_key_lite(),
            Self::Account => call.with_sas(&sas.account),
            Self::Service => call.with_sas(&sas.service),
            Self::Delegated => call.with_sas(&sas.delegated),
        }
    }

    fn rename_source(self, path: &str, sas: &Tokens) -> String {
        match self {
            Self::Key | Self::Lite => path.to_owned(),
            Self::Account => format!("{path}?{}", sas.account),
            Self::Service => format!("{path}?{}", sas.service),
            Self::Delegated => format!("{path}?{}", sas.delegated),
        }
    }
}

struct Tokens {
    account: String,
    service: String,
    delegated: String,
}

impl Tokens {
    fn new(p: &Probe<'_>, filesystem: &str, document: &str, expiry: &str) -> Result<Self> {
        let account = probe::signing_account(p.endpoint());
        let key = p.account_key().context("missing grid account key")?;
        let sign = |text: String| -> Result<String> {
            let mut mac = Hmac::<Sha256>::new_from_slice(key)?;
            mac.update(text.as_bytes());
            Ok(escape(&STANDARD.encode(mac.finalize().into_bytes())))
        };
        let end = "2099-01-01T00:00:00Z";
        let signature = sign(format!(
            "{account}\nrwdlacup\nb\nsco\n\n{end}\n\n\n{BASELINE}\n\n"
        ))?;
        let account_sas = format!(
            "sv={BASELINE}&ss=b&srt=sco&sp=rwdlacup&se={}&sig={signature}",
            escape(end)
        );
        let signature = sign(format!(
            "{PERMISSIONS}\n\n{end}\n/blob/{account}/{filesystem}\n\n\n\n{BASELINE}\nc\n\n\n\n\n\n\n"
        ))?;
        Ok(Self {
            account: account_sas,
            service: format!(
                "sv={BASELINE}&sr=c&sp={PERMISSIONS}&se={}&sig={signature}",
                escape(end)
            ),
            delegated: sign_sas(document, (&account, filesystem, None), PERMISSIONS, expiry)?,
        })
    }
}

impl Probe<'_> {
    fn grid_seed(&self, path: &str, data: bool) -> Result<()> {
        self.setup(
            Call::blob(PUT, &format!("{path}?resource=file"))
                .dfs()
                .shared_key()
                .header("x-ms-permissions", "0640"),
            201,
            "seed a grid file",
        )?;
        if data {
            self.setup(
                Call::blob(PATCH, &format!("{path}?action=append&position=0"))
                    .dfs()
                    .shared_key()
                    .body(DATA),
                202,
                "seed grid bytes",
            )?;
            self.setup(
                Call::blob(PATCH, &format!("{path}?action=flush&position=8"))
                    .dfs()
                    .shared_key(),
                200,
                "publish grid bytes",
            )?;
        }
        Ok(())
    }

    fn dfs_grid_filesystems(&mut self, document: &str, expiry: &str) -> Result<()> {
        let sas = Tokens::new(self, self.share(), document, expiry)?;
        for auth in KEYED {
            let query = format!("?resource=account&prefix={}", self.share());
            self.step(
                &format!("List File Systems with {}", auth.label()),
                auth.call(Call::blob(GET, &query).dfs().account(), &sas),
                Show {
                    body: Expect::Rows("filesystems"),
                    ..Show::default()
                },
            )?;
        }
        for auth in ALL {
            self.step(
                &format!("Set File System Properties with {}", auth.label()),
                auth.call(
                    Call::blob(PATCH, "?resource=filesystem")
                        .dfs()
                        .header("x-ms-properties", "grid=b25l"),
                    &sas,
                ),
                WRITTEN,
            )?;
            self.step(
                &format!("Get File System Properties with {}", auth.label()),
                auth.call(Call::blob(HEAD, "?resource=filesystem").dfs(), &sas),
                Show::empty_body(&["etag", "last-modified"], &["x-ms-properties"]),
            )?;
        }
        for (index, auth) in ALL.into_iter().enumerate() {
            let filesystem = format!("{}-{index}", self.share());
            let sas = Tokens::new(self, &filesystem, document, expiry)?;
            let path = format!("{filesystem}?resource=filesystem");
            let reply = self.step(
                &format!("Create File System with {}", auth.label()),
                auth.call(Call::blob(PUT, &path).dfs().account(), &sas),
                WRITTEN,
            )?;
            if reply.status != 201 {
                self.setup(
                    Call::blob(PUT, &path).dfs().account().shared_key(),
                    201,
                    "seed filesystem for deletion",
                )?;
            }
            self.step(
                &format!("Delete File System with {}", auth.label()),
                auth.call(Call::blob(DELETE, &path).dfs().account(), &sas),
                Show::default(),
            )?;
        }
        self.step(
            "Get File System Properties anonymously",
            Call::blob(HEAD, "?resource=filesystem").dfs().anonymous(),
            Show::default(),
        )?;
        Ok(())
    }

    fn dfs_grid_writes(&mut self, sas: &Tokens) -> Result<()> {
        for (index, auth) in ALL.into_iter().enumerate() {
            let path = format!("/write{index}");
            self.step(
                &format!("Create Path with {}", auth.label()),
                auth.call(Call::blob(PUT, &format!("{path}?resource=file")).dfs(), sas),
                WRITTEN,
            )?;
            // Each authorization is measured on a valid, independent input state.
            self.grid_seed(&path, false)?;
            self.step(
                &format!("Append Data with {}", auth.label()),
                auth.call(
                    Call::blob(PATCH, &format!("{path}?action=append&position=0"))
                        .dfs()
                        .body(DATA),
                    sas,
                ),
                Show::default(),
            )?;
            self.setup(
                Call::blob(PATCH, &format!("{path}?action=append&position=0"))
                    .dfs()
                    .shared_key()
                    .body(DATA),
                202,
                "seed a staged append for flush",
            )?;
            self.step(
                &format!("Flush Data with {}", auth.label()),
                auth.call(
                    Call::blob(PATCH, &format!("{path}?action=flush&position=8")).dfs(),
                    sas,
                ),
                WRITTEN,
            )?;
            let source = auth.rename_source(&format!("/{}{path}", self.share()), sas);
            self.step(
                &format!("Rename Path with {}", auth.label()),
                auth.call(
                    Call::blob(PUT, &format!("/renamed{index}"))
                        .dfs()
                        .header("x-ms-rename-source", &source),
                    sas,
                ),
                WRITTEN,
            )?;
            self.grid_seed(&format!("/delete{index}"), false)?;
            self.step(
                &format!("Delete Path with {}", auth.label()),
                auth.call(Call::blob(DELETE, &format!("/delete{index}")).dfs(), sas),
                Show::default(),
            )?;
        }
        self.step(
            "Create Path anonymously",
            Call::blob(PUT, "/anonymous?resource=file")
                .dfs()
                .anonymous(),
            Show::default(),
        )?;
        Ok(())
    }

    fn dfs_grid_reads(&mut self, sas: &Tokens) -> Result<()> {
        self.grid_seed("/f.txt", true)?;
        for auth in READERS {
            self.step(
                &format!("List Paths with {}", auth.label()),
                auth.call(
                    Call::blob(GET, "?resource=filesystem&recursive=true").dfs(),
                    sas,
                ),
                Show {
                    body: Expect::Rows("paths"),
                    ..Show::default()
                },
            )?;
            self.step(
                &format!("Read File with {}", auth.label()),
                auth.call(Call::blob(GET, "/f.txt").dfs(), sas),
                READ,
            )?;
        }
        for auth in ALL {
            self.step(
                &format!("Set Path Properties with {}", auth.label()),
                auth.call(
                    Call::blob(PATCH, "/f.txt?action=setProperties")
                        .dfs()
                        .header("x-ms-properties", "grid=b25l"),
                    sas,
                ),
                WRITTEN,
            )?;
            self.step(
                &format!("Get Path Properties with {}", auth.label()),
                auth.call(Call::blob(HEAD, "/f.txt").dfs(), sas),
                Show::empty_body(
                    &["etag", "last-modified"],
                    &["content-length", "x-ms-resource-type", "x-ms-properties"],
                ),
            )?;
            self.step(
                &format!("Set Path Expiry with {}", auth.label()),
                auth.call(
                    Call::blob(PUT, "/f.txt?comp=expiry")
                        .header("x-ms-expiry-option", "NeverExpire"),
                    sas,
                ),
                WRITTEN,
            )?;
        }
        self.step(
            "Read File anonymously",
            Call::blob(GET, "/f.txt").dfs().anonymous(),
            Show::default(),
        )?;
        Ok(())
    }

    fn dfs_grid_acl(&mut self, sas: &Tokens) -> Result<()> {
        self.grid_seed("/f.txt", true)?;
        self.grid_seed("/tree/f.txt", false)?;
        for (index, auth) in ALL.into_iter().enumerate() {
            self.step(
                &format!("Get Access Control with {}", auth.label()),
                auth.call(
                    Call::blob(HEAD, "/f.txt?action=getAccessControl").dfs(),
                    sas,
                ),
                Show::empty_body(
                    &["x-ms-owner", "x-ms-group", "x-ms-acl"],
                    &["x-ms-permissions"],
                ),
            )?;
            self.step(
                &format!("Set Access Control with {}", auth.label()),
                auth.call(
                    Call::blob(PATCH, "/f.txt?action=setAccessControl")
                        .dfs()
                        .header("x-ms-permissions", "0640"),
                    sas,
                ),
                WRITTEN,
            )?;
            self.step(
                &format!("Set Access Control Recursive with {}", auth.label()),
                auth.call(
                    Call::blob(PATCH, "/tree?action=setAccessControlRecursive&mode=set")
                        .dfs()
                        .header("x-ms-acl", "user::rwx,group::r-x,other::---"),
                    sas,
                ),
                Show {
                    body: Expect::Rows("failedEntries"),
                    ..Show::default()
                },
            )?;
            let leased = format!("/leased{index}");
            self.grid_seed(&leased, false)?;
            self.step(
                &format!("Lease Path with {}", auth.label()),
                auth.call(
                    Call::blob(POST, &leased)
                        .dfs()
                        .header("x-ms-lease-action", "acquire")
                        .header("x-ms-lease-duration", "15")
                        .header("x-ms-proposed-lease-id", &uuid::Uuid::new_v4().to_string()),
                    sas,
                ),
                Show::empty_body(&["x-ms-lease-id"], &[]),
            )?;
        }
        for (index, auth) in ALL.into_iter().map(Some).chain([None]).enumerate() {
            let path = format!("/deleted{index}");
            self.grid_seed(&path, false)?;
            let deleted = self.fetch(Call::blob(DELETE, &path).dfs().shared_key())?;
            ensure!(
                deleted.status == 200,
                "delete a grid file: HTTP {}",
                deleted.status
            );
            let id = deleted
                .field("x-ms-deletion-id")
                .context("grid deletion omitted its ID")?;
            let call = Call::blob(PUT, &format!("{path}?comp=undelete"))
                .header("x-ms-undelete-source", &format!("?deletionid={id}"));
            let label = auth.map_or("Bearer", Auth::label);
            let call = match auth {
                Some(auth) => auth.call(call, sas),
                None => call,
            };
            self.step(
                &format!("Undelete Path with {label}"),
                call,
                Show::empty_body(&[], &["x-ms-resource-type"]),
            )?;
        }
        self.step(
            "Get Access Control anonymously",
            Call::blob(HEAD, "/f.txt?action=getAccessControl")
                .dfs()
                .anonymous(),
            Show::default(),
        )?;
        Ok(())
    }
}

pub(super) fn observe(
    client: &Client,
    blob: &Url,
    dfs: &Url,
    bearer: &str,
    source: Source,
    case: Case,
) -> Result<Cassette> {
    let expiry = crate::iso(1800);
    let document = delegation_key_document(client, blob, bearer, &expiry)?;
    probe::with_share(
        client,
        blob,
        bearer,
        source,
        Store::Container,
        |filesystem| {
            let mut p = Probe::new(client, blob, bearer, filesystem)
                .with_dfs(dfs.clone())
                .with_key(files_keys::key_for(source)?);
            let sas = Tokens::new(&p, filesystem, &document, &expiry)?;
            match case {
                Case::DfsGridFilesystems => p.dfs_grid_filesystems(&document, &expiry)?,
                Case::DfsGridWrites => p.dfs_grid_writes(&sas)?,
                Case::DfsGridReads => p.dfs_grid_reads(&sas)?,
                Case::DfsGridAcl => {
                    if source == Source::Synthetic {
                        p.setup(
                            Call::blob(PUT, "?restype=service&comp=properties")
                                .account()
                                .shared_key()
                                .body(RETENTION),
                            202,
                            "enable local path retention",
                        )?;
                    }
                    p.dfs_grid_acl(&sas)?
                }
                _ => anyhow::bail!("not a DFS authorization grid case"),
            }
            Ok(Cassette::from_probe(source, case, p))
        },
    )
}

#[test]
fn user_bound_delegation_does_not_inherit_the_issuers_acl_bypass() -> Result<()> {
    crate::contracts::with_local_hns(|client, blob, dfs, owner| {
        probe::with_share(
            client,
            blob,
            owner,
            Source::Synthetic,
            Store::Container,
            |filesystem| {
                let p = Probe::new(client, blob, owner, filesystem)
                    .with_dfs(dfs.clone())
                    .with_key(files_keys::key_for(Source::Synthetic)?);
                p.setup(
                    Call::blob(PATCH, "?action=setAccessControl")
                        .dfs()
                        .shared_key()
                        .header("x-ms-permissions", "0755"),
                    200,
                    "allow traversal to the private file",
                )?;
                p.grid_seed("/private", true)?;
                let document = delegation_key_document(client, blob, owner, &crate::iso(1800))?;
                let mut identity = crate::claims(crate::ISSUER_V1, crate::STORAGE, 3600);
                identity["oid"] = serde_json::json!("grid-bound-user");
                let end_user = crate::signed(&identity);
                let bound = crate::contracts::history_live::Udk::parse(&document)?.sign_sas(
                    &probe::signing_account(blob),
                    "2025-07-05",
                    "b",
                    "r",
                    filesystem,
                    "private",
                    "",
                    "grid-bound-user",
                    &[],
                    &[],
                )?;
                let read_bound = || {
                    Call::blob(GET, "/private")
                        .dfs()
                        .version("2025-07-05")
                        .with_sas(&bound)
                        .header("authorization", &format!("Bearer {end_user}"))
                };
                let denied = p.fetch(read_bound())?;
                ensure!(
                    denied.status == 403
                        && denied.field("x-ms-error-code")
                            == Some("AuthorizationPermissionMismatch"),
                    "user-bound SAS must check end-user ACLs"
                );
                p.setup(
                    Call::blob(PATCH, "/private?action=setAccessControl")
                        .dfs()
                        .shared_key()
                        .header("x-ms-owner", "grid-bound-user"),
                    200,
                    "grant the bound end user access",
                )?;
                let allowed = p.fetch(read_bound())?;
                ensure!(allowed.status == 200 && allowed.bytes == DATA);
                Ok(())
            },
        )
    })
}

#[test]
fn delegation_sas_preserves_data_roles_without_granting_extra_permissions() -> Result<()> {
    use crate::{STORAGE, claims, signed, with_roles};

    crate::contracts::with_local_hns(|client, blob, dfs, owner| {
        probe::with_share(
            client,
            blob,
            owner,
            Source::Synthetic,
            Store::Container,
            |filesystem| {
                let p = Probe::new(client, blob, owner, filesystem)
                    .with_dfs(dfs.clone())
                    .with_key(files_keys::key_for(Source::Synthetic)?);
                for (index, role) in [
                    Some("Storage Blob Data Owner"),
                    Some("Storage Blob Data Reader"),
                    None,
                ]
                .into_iter()
                .enumerate()
                {
                    p.grid_seed("/private", true)?;
                    let mut identity = claims(crate::ISSUER_V1, STORAGE, 3600);
                    identity["oid"] = serde_json::json!(format!("grid-delegator-{index}"));
                    let identity = match role {
                        Some(role) => with_roles(identity, &[role]),
                        None => identity,
                    };
                    let bearer = signed(&identity);
                    let expiry = crate::iso(1800);
                    let document = delegation_key_document(client, blob, &bearer, &expiry)?;
                    let account = probe::signing_account(blob);
                    let sas = sign_sas(&document, (&account, filesystem, None), "rw", &expiry)?;
                    let read = p.fetch(Call::blob(GET, "/private").dfs().with_sas(&sas))?;
                    ensure!(
                        read.status == if role.is_some() { 200 } else { 403 },
                        "{role:?}: delegation read returned HTTP {}",
                        read.status
                    );
                    if read.status == 200 {
                        ensure!(read.bytes == DATA, "delegated read changed stored bytes");
                    }
                    let write = p.fetch(
                        Call::blob(PATCH, "/private?action=append&position=8")
                            .dfs()
                            .with_sas(&sas)
                            .body(DATA),
                    )?;
                    let writable = index == 0;
                    ensure!(
                        write.status == if writable { 202 } else { 403 },
                        "{role:?}: delegation append returned HTTP {}",
                        write.status
                    );
                    let flush = p.fetch(
                        Call::blob(PATCH, "/private?action=flush&position=16")
                            .dfs()
                            .shared_key(),
                    )?;
                    ensure!(
                        flush.status == if writable { 200 } else { 400 },
                        "rejected append must not leave staged bytes"
                    );
                    let stored = p.fetch(Call::blob(GET, "/private").dfs().shared_key())?;
                    let expected = if writable {
                        DATA.repeat(2)
                    } else {
                        DATA.to_vec()
                    };
                    ensure!(stored.status == 200 && stored.bytes == expected);
                    if writable {
                        let read_only =
                            sign_sas(&document, (&account, filesystem, None), "r", &expiry)?;
                        let denied = p.fetch(
                            Call::blob(PATCH, "/private?action=append&position=16")
                                .dfs()
                                .with_sas(&read_only)
                                .body(DATA),
                        )?;
                        ensure!(denied.status == 403, "issuer role must not override sp=r");
                    }
                }
                Ok(())
            },
        )
    })
}
