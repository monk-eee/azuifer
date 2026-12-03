//! The Blob authorization grid for the service and the container (recording-plan rows
//! B-61 to B-63): each operation once with every key-backed credential the manifest advertises
//! for it that no earlier journey recorded.

use super::{
    Show,
    delegated::{VERSION as DELEGATION, blob_sas as delegation_blob_sas},
    probe::{BASELINE, Call, Probe},
    queue_keys::escape,
};
use anyhow::{Context as _, Result, ensure};
use reqwest::Method;

const PUT: Method = Method::PUT;
const GET: Method = Method::GET;
const DELETE: Method = Method::DELETE;

const NO_PROPERTIES: &str = "<?xml version=\"1.0\" encoding=\"utf-8\"?><StorageServiceProperties><Logging><Version>1.0</Version><Read>false</Read><Write>false</Write><Delete>false</Delete><RetentionPolicy><Enabled>false</Enabled></RetentionPolicy></Logging><HourMetrics><Version>1.0</Version><Enabled>false</Enabled><RetentionPolicy><Enabled>false</Enabled></RetentionPolicy></HourMetrics><MinuteMetrics><Version>1.0</Version><Enabled>false</Enabled><RetentionPolicy><Enabled>false</Enabled></RetentionPolicy></MinuteMetrics><Cors /></StorageServiceProperties>";
const ACL: &str = "<?xml version=\"1.0\" encoding=\"utf-8\"?><SignedIdentifiers><SignedIdentifier><Id>grid</Id><AccessPolicy><Start>2020-01-01T00:00:00.0000000Z</Start><Expiry>2099-01-01T00:00:00.0000000Z</Expiry><Permission>r</Permission></AccessPolicy></SignedIdentifier></SignedIdentifiers>";
const EXPIRY: &str = "2099-01-01T00:00:00Z";

/// The credentials of the grid. Bearer is the default of a `Call`.
#[derive(Clone, Copy)]
pub(super) enum Auth {
    Key,
    Lite,
    Account,
    Service,
    Delegation,
    Anonymous,
}

impl Auth {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Key => "Shared Key",
            Self::Lite => "Shared Key Lite",
            Self::Account => "Account SAS",
            Self::Service => "Service SAS",
            Self::Delegation => "User Delegation SAS",
            Self::Anonymous => "Anonymous",
        }
    }
}

pub(super) const KEYED: [Auth; 3] = [Auth::Key, Auth::Lite, Auth::Account];
pub(super) const ALL: [Auth; 4] = [Auth::Key, Auth::Lite, Auth::Account, Auth::Service];
/// Every credential a blob operation can take: the four of `ALL` and a user delegation SAS.
pub(super) const EVERY: [Auth; 5] = [
    Auth::Key,
    Auth::Lite,
    Auth::Account,
    Auth::Service,
    Auth::Delegation,
];

impl Probe<'_> {
    /// An Account SAS for `services` with every permission and resource type, so the credential
    /// itself is never what an operation is refused for.
    pub(super) fn account_sas(&self, services: &str) -> Result<String> {
        let account = super::probe::signing_account(self.endpoint());
        let sp = "rwdxylacuptf";
        let sig = self.sign(&format!(
            "{account}\n{sp}\n{services}\nsco\n\n{EXPIRY}\n\n\n{BASELINE}\n\n"
        ))?;
        Ok(format!(
            "sv={BASELINE}&ss={services}&srt=sco&sp={sp}&se={}&sig={sig}",
            escape(EXPIRY)
        ))
    }

    /// A service SAS with `permission` for `resource`: a container, or `container/blob`.
    pub(super) fn service_sas(&self, resource: &str, permission: &str) -> Result<String> {
        let account = super::probe::signing_account(self.endpoint());
        let sr = if resource.contains('/') { "b" } else { "c" };
        let sig = self.sign(&format!(
            "{permission}\n\n{EXPIRY}\n/blob/{account}/{resource}\n\n\n\n{BASELINE}\n{sr}\n\n\n\n\n\n\n"
        ))?;
        Ok(format!(
            "sv={BASELINE}&sr={sr}&sp={permission}&se={}&sig={sig}",
            escape(EXPIRY)
        ))
    }

    /// `call` signed, or carrying a SAS, as `auth`; a service SAS names `resource`.
    pub(super) fn blob_grid_call(
        &self,
        auth: Auth,
        call: Call,
        resource: &str,
        permission: &str,
    ) -> Result<Call> {
        Ok(match auth {
            Auth::Key => call.shared_key(),
            Auth::Lite => call.shared_key_lite(),
            Auth::Account => call.with_sas(&self.account_sas("b")?),
            Auth::Service => call.with_sas(&self.service_sas(resource, permission)?),
            Auth::Delegation => {
                let key = self.delegation().context("no delegation key")?;
                let account = super::probe::signing_account(self.endpoint());
                let sr = if resource.contains('/') { "b" } else { "c" };
                call.version(DELEGATION).with_sas(&delegation_blob_sas(
                    key,
                    &format!("/blob/{account}/{resource}"),
                    sr,
                    permission,
                )?)
            }
            Auth::Anonymous => call.anonymous(),
        })
    }

    /// The call as `auth` on the container of the journey.
    fn on_container(&self, auth: Auth, call: Call, permission: &str) -> Result<Call> {
        let container = self.share().to_owned();
        self.blob_grid_call(auth, call, &container, permission)
    }

    /// Row B-61: the service-level operations.
    pub(super) fn blob_grid_service(&mut self) -> Result<()> {
        let plain = Show::default();
        let properties = "?restype=service&comp=properties";
        for auth in KEYED {
            let call = Call::blob(PUT, properties)
                .account()
                .body(NO_PROPERTIES.as_bytes());
            let call = self.blob_grid_call(auth, call, "", "")?;
            self.step(
                &format!("Set Blob Service Properties with {}", auth.label()),
                call,
                plain,
            )?;
        }
        for auth in KEYED {
            let call = self.blob_grid_call(auth, Call::blob(GET, properties).account(), "", "")?;
            self.step(
                &format!("Get Blob Service Properties with {}", auth.label()),
                call,
                Show::XML_LEAVES,
            )?;
        }
        let list = format!("?comp=list&prefix={}", self.share());
        for auth in KEYED {
            let call = self.blob_grid_call(auth, Call::blob(GET, &list).account(), "", "")?;
            self.step(
                &format!("List Containers with {}", auth.label()),
                call,
                Show::XML_LEAVES,
            )?;
        }
        let info = Show::empty_body(&["x-ms-sku-name", "x-ms-account-kind"], &[]);
        for auth in ALL {
            let call = Call::blob(GET, "?restype=account&comp=properties").account();
            let call = if matches!(auth, Auth::Service) {
                call.with_sas(&self.service_sas(self.share(), "r")?)
            } else {
                self.blob_grid_call(auth, call, "", "")?
            };
            self.step(
                &format!("Get Account Information with {}", auth.label()),
                call,
                info,
            )?;
        }
        Ok(())
    }

    /// Row B-62: reading a container.
    pub(super) fn blob_grid_container_read(&mut self) -> Result<()> {
        let props = Show::empty_body(
            &["etag", "last-modified"],
            &["x-ms-lease-state", "x-ms-lease-status"],
        );
        for auth in ALL {
            let call = self.on_container(auth, Call::blob(GET, "?restype=container"), "rl")?;
            self.step(
                &format!("Get Container Properties with {}", auth.label()),
                call,
                props,
            )?;
        }
        let meta = Show::empty_body(&["etag", "last-modified"], &[]);
        for auth in ALL {
            let call = Call::blob(GET, "?restype=container&comp=metadata");
            let call = self.on_container(auth, call, "rl")?;
            self.step(
                &format!("Get Container Metadata with {}", auth.label()),
                call,
                meta,
            )?;
        }
        for auth in ALL {
            let call = Call::blob(GET, "?restype=container&comp=acl");
            let call = self.on_container(auth, call, "rl")?;
            self.step(
                &format!("Get Container ACL with {}", auth.label()),
                call,
                Show::XML_LEAVES,
            )?;
        }
        for auth in ALL {
            let call = Call::blob(GET, "?restype=container&comp=list");
            let call = self.on_container(auth, call, "l")?;
            self.step(
                &format!("List Blobs with {}", auth.label()),
                call,
                Show::XML_LEAVES,
            )?;
        }
        Ok(())
    }

    /// Row B-63: creating, changing and deleting a container.
    pub(super) fn blob_grid_container_write(&mut self) -> Result<()> {
        let plain = Show::default();
        let created = Show::empty_body(&["etag", "last-modified"], &[]);
        let share = self.share().to_owned();
        let spare = |suffix: &str| format!("{share}{suffix}");
        for (suffix, auth) in [("-a", Auth::Key), ("-b", Auth::Lite), ("-c", Auth::Account)] {
            let call = Call::blob(PUT, &format!("{suffix}?restype=container"));
            let call = self.blob_grid_call(auth, call, &spare(suffix), "c")?;
            self.step(
                &format!("Create Container with {}", auth.label()),
                call,
                created,
            )?;
        }
        self.setup(
            Call::blob(PUT, "-d?restype=container"),
            201,
            "create a container",
        )?;
        for (suffix, auth) in [
            ("-a", Auth::Key),
            ("-b", Auth::Lite),
            ("-c", Auth::Account),
            ("-d", Auth::Service),
        ] {
            let call = Call::blob(DELETE, &format!("{suffix}?restype=container"));
            let call = self.blob_grid_call(auth, call, &spare(suffix), "d")?;
            self.step(
                &format!("Delete Container with {}", auth.label()),
                call,
                plain,
            )?;
        }
        for auth in ALL {
            let call =
                Call::blob(PUT, "?restype=container&comp=metadata").header("x-ms-meta-grid", "one");
            let call = self.on_container(auth, call, "w")?;
            self.step(
                &format!("Set Container Metadata with {}", auth.label()),
                call,
                created,
            )?;
        }
        for auth in ALL {
            let call = Call::blob(PUT, "?restype=container&comp=acl").body(ACL.as_bytes());
            let call = self.on_container(auth, call, "w")?;
            self.step(
                &format!("Set Container ACL with {}", auth.label()),
                call,
                created,
            )?;
        }
        for auth in ALL {
            let call = Call::blob(PUT, "?restype=container&comp=lease")
                .header("x-ms-lease-action", "acquire")
                .header("x-ms-lease-duration", "15");
            let call = self.on_container(auth, call, "w")?;
            let reply = self.step(
                &format!("Lease Container with {}", auth.label()),
                call,
                Show::empty_body(&["x-ms-lease-id"], &[]),
            )?;
            if reply.status == 201 {
                let id = reply.field("x-ms-lease-id").context("no lease id")?;
                ensure!(!id.is_empty(), "empty lease id");
                self.setup(
                    Call::blob(PUT, "?restype=container&comp=lease")
                        .header("x-ms-lease-action", "release")
                        .header("x-ms-lease-id", id),
                    200,
                    "release the container lease",
                )?;
            }
        }
        Ok(())
    }
}
