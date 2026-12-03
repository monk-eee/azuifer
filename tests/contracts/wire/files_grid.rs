//! The FileREST authorization grid (recording-plan rows F-46 to F-55): each operation once with
//! every credential the manifest advertises for it that no earlier journey recorded. This
//! module holds the shared machinery and the account- and share-level operations; the
//! directory, file and link operations are in `files_grid_paths`.

use super::{
    Expect, Reply, Show,
    delegated::{Key, Scope, VERSION as DELEGATION, sas as delegation_sas},
    probe::{BASELINE, Call, Probe, signing_account},
};
use anyhow::{Context as _, Result};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use hmac::{Hmac, KeyInit as _, Mac as _};
use reqwest::Method;
use sha2::Sha256;
use std::{thread, time::Duration};

pub(super) const PUT: Method = Method::PUT;
pub(super) const GET: Method = Method::GET;
pub(super) const HEAD: Method = Method::HEAD;
pub(super) const DELETE: Method = Method::DELETE;
const FAR: &str = "2099-01-01T00:00:00Z";
const LEASE: &str = "11111111-1111-4111-8111-111111111111";
const PROPERTIES: &str = "?restype=service&comp=properties";
const NO_CORS: &str = "<?xml version=\"1.0\" encoding=\"utf-8\"?><StorageServiceProperties><Cors /></StorageServiceProperties>";
const ACL: &str = "<?xml version=\"1.0\" encoding=\"utf-8\"?><SignedIdentifiers><SignedIdentifier><Id>grid</Id><AccessPolicy><Start>2020-01-01T00:00:00.0000000Z</Start><Expiry>2099-01-01T00:00:00.0000000Z</Expiry><Permission>r</Permission></AccessPolicy></SignedIdentifier></SignedIdentifiers>";
const SDDL: &str = "O:S-1-5-21-2127521184-1604012920-1887927527-72713G:S-1-5-21-2127521184-1604012920-1887927527-72713D:(A;;0x1301bf;;;S-1-5-21-2127521184-1604012920-1887927527-72713)";

pub(super) const MADE: Show<'static> = Show::empty_body(&["etag", "last-modified"], &[]);
pub(super) const PLAIN: Show<'static> = Show::empty_body(&[], &[]);
pub(super) const BODY: Show<'static> = Show {
    present: &[],
    exact: &[],
    body: Expect::Opaque,
};
const LISTED: Show<'static> = Show {
    present: &["etag", "last-modified"],
    exact: &[],
    body: Expect::Opaque,
};

/// A credential of the grid, in the order the manifest lists them.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Auth {
    Key,
    Lite,
    Account,
    Service,
    Delegation,
    Bearer,
}

pub(super) const KEYED: [Auth; 3] = [Auth::Key, Auth::Lite, Auth::Account];
pub(super) const SHARED: [Auth; 4] = [Auth::Key, Auth::Lite, Auth::Account, Auth::Service];
pub(super) const EVERY: [Auth; 5] = [
    Auth::Key,
    Auth::Lite,
    Auth::Account,
    Auth::Service,
    Auth::Delegation,
];

impl Auth {
    fn label(self) -> &'static str {
        match self {
            Self::Key => "Shared Key",
            Self::Lite => "Shared Key Lite",
            Self::Account => "Account SAS",
            Self::Service => "Service SAS",
            Self::Delegation => "User Delegation SAS",
            Self::Bearer => "a bearer token",
        }
    }

    /// A letter that keeps the names one credential's step makes apart from another's.
    pub(super) fn tag(self) -> &'static str {
        match self {
            Self::Key => "k",
            Self::Lite => "l",
            Self::Account => "a",
            Self::Service => "s",
            Self::Delegation => "u",
            Self::Bearer => "b",
        }
    }
}

/// What a case reads once and holds in memory for every SAS it signs.
pub(super) struct Grid {
    delegation: Option<Key>,
}

type Build<'a> = &'a dyn Fn(&Probe<'_>, Auth) -> Result<Call>;
type Settle<'a> = &'a dyn Fn(&Probe<'_>, Auth, &Reply) -> Result<()>;

pub(super) fn nothing(_: &Probe<'_>, _: Auth, _: &Reply) -> Result<()> {
    Ok(())
}

fn escape(text: &str) -> String {
    text.replace('+', "%2B")
        .replace('/', "%2F")
        .replace('=', "%3D")
        .replace(':', "%3A")
}

/// Properties a request leaves as they are.
pub(super) fn preserved(call: Call) -> Call {
    call.header("x-ms-file-attributes", "preserve")
        .header("x-ms-file-creation-time", "preserve")
        .header("x-ms-file-last-write-time", "preserve")
        .header("x-ms-file-permission", "preserve")
}

impl Probe<'_> {
    pub(super) fn sign(&self, to_sign: &str) -> Result<String> {
        let key = self.account_key().context("no account key to sign a SAS")?;
        let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| anyhow::anyhow!("key"))?;
        mac.update(to_sign.as_bytes());
        Ok(escape(&STANDARD.encode(mac.finalize().into_bytes())))
    }

    /// An Account SAS for the File service with every permission and resource type.
    fn files_account_sas(&self) -> Result<String> {
        let account = signing_account(self.endpoint());
        let sp = "rwdlc";
        let sig = self.sign(&format!(
            "{account}\n{sp}\nf\nsco\n\n{FAR}\n\n\n{BASELINE}\n\n"
        ))?;
        Ok(format!(
            "sv={BASELINE}&ss=f&srt=sco&sp={sp}&se={}&sig={sig}",
            escape(FAR)
        ))
    }

    /// A service SAS for the whole share of the journey.
    fn share_service_sas(&self) -> Result<String> {
        let account = signing_account(self.endpoint());
        let (sp, share) = ("rcwdl", self.share());
        let canonical = format!("/file/{account}/{share}");
        let sig = self.sign(&format!(
            "{sp}\n\n{FAR}\n{canonical}\n\n\n\n{BASELINE}\n\n\n\n\n"
        ))?;
        Ok(format!(
            "sv={BASELINE}&sr=s&sp={sp}&se={}&sig={sig}",
            escape(FAR)
        ))
    }

    pub(super) fn with_credential(&self, grid: &Grid, auth: Auth, call: Call) -> Result<Call> {
        Ok(match auth {
            Auth::Bearer => call,
            Auth::Key => Self::sk(call),
            Auth::Lite => call.intent(None).shared_key_lite(),
            Auth::Account => call.intent(None).with_sas(&self.files_account_sas()?),
            Auth::Service => call.intent(None).with_sas(&self.share_service_sas()?),
            Auth::Delegation => {
                let key = grid.delegation.as_ref().context("no delegation key")?;
                let account = signing_account(self.endpoint());
                let scope = Scope::File {
                    canonical: format!("/file/{account}/{}", self.share()),
                    resource: "s",
                    content_type: None,
                };
                call.version(DELEGATION)
                    .with_sas(&delegation_sas(key, &scope, "rcwdl", "f")?)
            }
        })
    }

    /// The SAS a rename names on its source, since Azure authorizes the source on its own:
    /// the credential's own SAS for a key-signed SAS, and nothing for the others.
    pub(super) fn source_sas(&self, auth: Auth) -> Result<String> {
        Ok(match auth {
            Auth::Account => format!("?{}", self.files_account_sas()?),
            Auth::Service => format!("?{}", self.share_service_sas()?),
            _ => String::new(),
        })
    }

    pub(super) fn grid_state(&self, delegation: bool) -> Result<Grid> {
        Ok(Grid {
            delegation: if delegation {
                Some(self.quiet_delegation_key()?)
            } else {
                None
            },
        })
    }

    /// Records one step per credential: `build` makes the request (and any setup it needs),
    /// `settle` puts the state right again afterwards.
    pub(super) fn grid(
        &mut self,
        grid: &Grid,
        op: &str,
        auths: &[Auth],
        show: Show<'_>,
        build: Build<'_>,
        settle: Settle<'_>,
    ) -> Result<()> {
        for &auth in auths {
            let call = build(self, auth)?;
            let call = self.with_credential(grid, auth, call)?;
            let reply = self.step(&format!("{op} with {}", auth.label()), call, show)?;
            settle(self, auth, &reply)?;
        }
        Ok(())
    }

    /// Unrecorded setup, signed with the account key.
    pub(super) fn keyed_setup(&self, call: Call, status: u16, phase: &'static str) -> Result<()> {
        self.setup(Self::sk(call), status, phase)
    }

    fn share_named(&self, suffix: &str) -> String {
        format!("{}-{suffix}", self.share())
    }

    /// Creates a share of its own, which the journey deletes again.
    fn extra_share(&self, name: &str) -> Result<()> {
        self.keyed_setup(
            Call::new(PUT, &format!("{name}?restype=share")).account(),
            201,
            "create a share",
        )
    }

    fn drop_share(&self, name: &str) -> Result<()> {
        self.keyed_setup(
            Call::new(DELETE, &format!("{name}?restype=share")).account(),
            202,
            "delete a share",
        )
    }

    /// Row F-46: the File service, and the creation, listing and restoring of shares.
    pub(super) fn files_grid_service(&mut self) -> Result<()> {
        let grid = self.grid_state(false)?;
        let prefix = self.share().to_owned();
        let service = |method: Method| Call::new(method, PROPERTIES).account();
        self.grid(
            &grid,
            "Get File Service Properties",
            &[Auth::Account, Auth::Lite, Auth::Bearer],
            BODY,
            &|_, _| Ok(service(GET)),
            &nothing,
        )?;
        self.grid(
            &grid,
            "Set File Service Properties",
            &[Auth::Account, Auth::Lite],
            PLAIN,
            &|_, _| {
                Ok(service(PUT)
                    .header("content-type", "application/xml")
                    .body(NO_CORS.as_bytes()))
            },
            &nothing,
        )?;
        self.grid(
            &grid,
            "List Shares",
            &KEYED,
            BODY,
            &|_, _| Ok(Call::new(GET, &format!("?comp=list&prefix={prefix}")).account()),
            &nothing,
        )?;
        let created = |p: &Probe<'_>, auth: Auth| p.share_named(&format!("c{}", auth.tag()));
        self.grid(
            &grid,
            "Create Share",
            &KEYED,
            MADE,
            &|p, auth| {
                let name = created(p, auth);
                Ok(Call::new(PUT, &format!("{name}?restype=share")).account())
            },
            &|p, auth, _| p.drop_share(&created(p, auth)),
        )?;
        let doomed = |p: &Probe<'_>, auth: Auth| p.share_named(&format!("d{}", auth.tag()));
        self.grid(
            &grid,
            "Delete Share",
            &KEYED,
            PLAIN,
            &|p, auth| {
                let name = doomed(p, auth);
                p.extra_share(&name)?;
                Ok(Call::new(DELETE, &format!("{name}?restype=share")).account())
            },
            &nothing,
        )?;
        for auth in KEYED {
            let name = self.share_named(&format!("r{}", auth.tag()));
            self.extra_share(&name)?;
            self.drop_share(&name)?;
            let version = self.deleted_version(&name)?;
            // Azure restores only under the deleted share's own name, and refuses with
            // `ShareBeingDeleted` for about half a minute after the delete.
            let reply = self.step_until(
                &format!("Restore Share with {}", auth.label()),
                &|p| {
                    let call = Call::new(PUT, &format!("{name}?restype=share&comp=undelete"))
                        .account()
                        .header("x-ms-deleted-share-name", &name)
                        .header("x-ms-deleted-share-version", &version);
                    p.with_credential(&grid, auth, call)
                },
                MADE,
                &|reply| {
                    reply.status == 409
                        && reply.field("x-ms-error-code") == Some("ShareBeingDeleted")
                },
            )?;
            if reply.status == 201 {
                self.drop_share(&name)?;
            }
        }
        Ok(())
    }
    /// The version of a soft-deleted share, once the listing shows it.
    fn deleted_version(&self, name: &str) -> Result<String> {
        for _ in 0..30 {
            let reply = self.fetch(Self::sk(
                Call::new(GET, &format!("?comp=list&prefix={name}&include=deleted")).account(),
            ))?;
            if let Some(version) = reply.element("Version") {
                return Ok(version);
            }
            thread::sleep(Duration::from_secs(2));
        }
        anyhow::bail!("the soft-deleted share {name} never appeared in a listing")
    }

    /// Row F-47: reading a share, its metadata, statistics and access policy, and permissions.
    pub(super) fn files_grid_share_read(&mut self) -> Result<()> {
        let grid = self.grid_state(false)?;
        let share = |query: &'static str| move |_: &Probe<'_>, _: Auth| Ok(Call::new(GET, query));
        self.grid(
            &grid,
            "Get Share Properties",
            &KEYED,
            MADE,
            &share("?restype=share"),
            &nothing,
        )?;
        self.grid(
            &grid,
            "Get Share Metadata",
            &KEYED,
            MADE,
            &share("?restype=share&comp=metadata"),
            &nothing,
        )?;
        self.grid(
            &grid,
            "Get Share Stats",
            &KEYED,
            BODY,
            &share("?restype=share&comp=stats"),
            &nothing,
        )?;
        self.grid(
            &grid,
            "Get Share ACL",
            &[Auth::Account, Auth::Bearer, Auth::Lite],
            LISTED,
            &share("?restype=share&comp=acl"),
            &nothing,
        )?;
        let json = format!("{{\"permission\":\"{SDDL}\"}}");
        let create = || {
            Call::new(PUT, "?restype=share&comp=filepermission")
                .header("content-type", "application/json")
                .body(json.as_bytes())
        };
        self.grid(
            &grid,
            "Create Permission",
            &KEYED,
            Show::empty_body(&["x-ms-file-permission-key"], &[]),
            &|_, _| Ok(create()),
            &nothing,
        )?;
        self.grid(
            &grid,
            "Get Permission",
            &KEYED,
            BODY,
            &|p, _| {
                let made = p.fetch(Self::sk(create()))?;
                let key = made
                    .field("x-ms-file-permission-key")
                    .context("the permission key")?;
                Ok(Call::new(GET, "?restype=share&comp=filepermission")
                    .header("x-ms-file-permission-key", key))
            },
            &nothing,
        )
    }

    /// Row F-48: changing a share, its snapshots and leases, and its access policy.
    pub(super) fn files_grid_share_write(&mut self) -> Result<()> {
        let grid = self.grid_state(false)?;
        self.grid(
            &grid,
            "Set Share Metadata",
            &KEYED,
            MADE,
            &|_, auth| {
                Ok(Call::new(PUT, "?restype=share&comp=metadata")
                    .header("x-ms-meta-grid", auth.tag()))
            },
            &nothing,
        )?;
        self.grid(
            &grid,
            "Set Share Properties",
            &KEYED,
            MADE,
            &|_, _| {
                Ok(
                    Call::new(PUT, "?restype=share&comp=properties")
                        .header("x-ms-share-quota", "5"),
                )
            },
            &nothing,
        )?;
        self.grid(
            &grid,
            "Snapshot Share",
            &KEYED,
            Show::empty_body(&["etag", "last-modified", "x-ms-snapshot"], &[]),
            &|_, _| Ok(Call::new(PUT, "?restype=share&comp=snapshot")),
            &nothing,
        )?;
        self.grid(
            &grid,
            "Lease Share",
            &KEYED,
            Show::empty_body(&["etag", "last-modified", "x-ms-lease-id"], &[]),
            &|_, _| {
                Ok(Call::new(PUT, "?restype=share&comp=lease")
                    .header("x-ms-lease-action", "acquire")
                    .header("x-ms-lease-duration", "-1")
                    .header("x-ms-proposed-lease-id", LEASE))
            },
            &|p, _, reply| {
                if reply.status == 201 {
                    p.keyed_setup(
                        Call::new(PUT, "?restype=share&comp=lease")
                            .header("x-ms-lease-action", "release")
                            .header("x-ms-lease-id", LEASE),
                        200,
                        "release the share lease",
                    )?;
                }
                Ok(())
            },
        )?;
        self.grid(
            &grid,
            "Set Share ACL",
            &[Auth::Account, Auth::Bearer, Auth::Lite],
            MADE,
            &|_, _| {
                Ok(Call::new(PUT, "?restype=share&comp=acl")
                    .header("content-type", "application/xml")
                    .body(ACL.as_bytes()))
            },
            &nothing,
        )
    }
}
