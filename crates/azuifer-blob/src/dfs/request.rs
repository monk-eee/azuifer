//! Parses an authenticated DFS request into a typed operation, the SAS permission it
//! needs, and the POSIX rights it needs on the paths it touches.

mod path;

use super::{
    auth::Authenticated,
    error::DfsError,
    headers::{acl_entries, boolean, posix_mode, principal_name, properties},
    params::directory_parameter,
    token::Continuation,
};
use crate::{
    blob::auth::Target,
    blob::encryption::{CONTAINER_HEADERS, ContainerEncryption, CustomerKey, EncryptionRequest},
    blob::sas::{Need as SasNeed, Public, ScopePolicy},
    config::BlobConfig as Config,
    domain::BlobRead,
    protocol::{self, UploadOptions},
    store::{
        AccessUpdate, AclMode, Caller, CreatePath, Flush, LeaseUse, Need, PropertyUpdate,
        RecursiveAcl, Rename,
    },
};
use axum::http::{HeaderMap, Method, request::Parts};
use azuifer_core::compat::Relax;
use azuifer_core::{
    auth::{Query, header},
    conditions::{Conditions, Guard},
};
use azuifer_core::{
    domain::{AccountName, BlobKey, BlobPath, ContainerKey, Error, Metadata, PageRequest, Result},
    lease::LeaseAction,
    posix::Form,
};

/// The largest body of one Append Data request.
/// Append Data takes what Put Block does. The REST reference names only the `413`; the .NET
/// reference for `DataLakeFileClient.Append` gives the size, 4000 MB per request.
pub(super) const MAX_APPEND_BYTES: u64 = 4000 * 1024 * 1024;
const MAX_RECORDS: usize = 2000;
pub(super) const DELETE_BATCH: usize = 1000;

const CONDITIONS: &[&str] = &[
    "if-match",
    "if-none-match",
    "if-modified-since",
    "if-unmodified-since",
];
const LEASE: &[&str] = &["x-ms-lease-id"];
const DATES: &[&str] = &["if-modified-since", "if-unmodified-since"];
const LEASE_ACTION: &[&str] = &[
    "x-ms-lease-action",
    "x-ms-lease-duration",
    "x-ms-proposed-lease-id",
    "x-ms-lease-break-period",
];
const CONTENT: &[&str] = &[
    "x-ms-cache-control",
    "x-ms-content-type",
    "x-ms-content-encoding",
    "x-ms-content-language",
    "x-ms-content-disposition",
    "cache-control",
    "content-encoding",
    "content-language",
    "content-disposition",
];
const POSIX: &[&str] = &[
    "x-ms-permissions",
    "x-ms-umask",
    "x-ms-owner",
    "x-ms-group",
    "x-ms-acl",
];
const PROPERTIES: &[&str] = &["x-ms-properties"];
const SOURCE: &[&str] = &[
    "x-ms-rename-source",
    "x-ms-source-lease-id",
    "x-ms-source-if-match",
    "x-ms-source-if-none-match",
    "x-ms-source-if-modified-since",
    "x-ms-source-if-unmodified-since",
];

pub(super) struct ListPaths {
    pub(super) key: ContainerKey,
    pub(super) directory: Option<BlobPath>,
    pub(super) recursive: bool,
    pub(super) page: PageRequest,
}

pub(super) struct AppendRequest {
    pub(super) key: BlobKey,
    pub(super) position: u64,
    pub(super) upload: UploadOptions,
    pub(super) guard: Guard,
    pub(super) lease: LeaseUse,
    /// `flush=true`: publish the data with the append, in one transaction.
    pub(super) flush: bool,
    pub(super) encryption: EncryptionRequest,
}

/// Which attributes a HEAD returns besides the common properties.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum View {
    Properties,
    AccessControl,
}

pub(super) enum Operation {
    ListFilesystems(AccountName, PageRequest),
    CreateFilesystem(ContainerKey, Metadata, ContainerEncryption),
    SetFilesystemProperties(ContainerKey, Metadata, Guard),
    FilesystemProperties(ContainerKey),
    DeleteFilesystem(ContainerKey, Guard),
    ListPaths(ListPaths),
    CreatePath(Box<CreatePath>),
    RenamePath(Box<Rename>),
    Append(Box<AppendRequest>),
    /// A flush, and whether `close=true` asked to report it (ADR-0090).
    Flush(Box<Flush>, bool),
    SetProperties(BlobKey, Guard, PropertyUpdate, EncryptionRequest),
    SetAccess(ContainerKey, Option<BlobPath>, AccessUpdate, Guard),
    SetAccessRecursive(Box<RecursiveAcl>),
    ReadPath(BlobKey, BlobRead),
    PathProperties(
        ContainerKey,
        Option<BlobPath>,
        Guard,
        View,
        Option<CustomerKey>,
    ),
    DeletePath {
        key: BlobKey,
        guard: Guard,
        recursive: bool,
        continuation: Option<Continuation>,
    },
    LeasePath(BlobKey, LeaseAction, Conditions),
}

/// A POSIX check on one path; `path` is `None` for the filesystem root.
pub(super) struct Access {
    pub(super) key: ContainerKey,
    pub(super) path: Option<BlobPath>,
    pub(super) need: Need,
}

pub(super) struct Parsed {
    pub(super) operation: Operation,
    pub(super) sas: SasNeed,
    pub(super) access: Vec<Access>,
}

const fn sas(service: Option<&'static str>, account: (char, &'static str)) -> SasNeed {
    SasNeed {
        service,
        account: Some(account),
        public: Public::Never,
        scope: ScopePolicy::Standard,
    }
}

struct Input<'a> {
    method: &'a Method,
    query: &'a Query,
    headers: &'a HeaderMap,
    config: &'a Config,
    caller: &'a Caller,
    creator: Option<String>,
    relax: Relax<'a>,
}

pub(super) fn parse(
    parts: &Parts,
    auth: &Authenticated,
    config: &Config,
    caller: &Caller,
    request_id: &str,
) -> std::result::Result<Parsed, DfsError> {
    if !config.hns_accounts.contains(auth.target.account()) {
        return Err(Error::Ext(crate::blob::lifecycle::LifecycleError::HnsRequired).into());
    }
    // The SDKs send empty lease headers when no lease is involved.
    let mut headers = parts.headers.clone();
    for name in [
        "x-ms-lease-id",
        "x-ms-source-lease-id",
        "x-ms-proposed-lease-id",
    ] {
        if headers.get(name).is_some_and(|value| value.is_empty()) {
            headers.remove(name);
        }
    }
    let input = Input {
        method: &parts.method,
        query: &auth.query,
        headers: &headers,
        config,
        caller,
        creator: auth.credentials.creator_oid(),
        relax: Relax::new(&config.compat, "dfs", request_id),
    };
    match &auth.target {
        Target::Account(account) => input.account(account.clone()),
        Target::Container(key) => input.container(key.clone()),
        Target::Blob(key) => input.path(key.clone()),
    }
}

impl Input<'_> {
    fn param(&self, name: &str) -> Option<&str> {
        self.query.get(name).map(String::as_str)
    }

    fn check(&self, params: &[&str], headers: &[&[&str]]) -> Result<()> {
        protocol::check(
            self.query,
            self.headers,
            params,
            headers,
            false,
            &self.relax,
        )
    }

    /// Most operations carry no body.
    fn bodiless(&self) -> Result<()> {
        if header(self.headers, "content-length")?
            .is_some_and(|length| length.parse::<u64>() != Ok(0))
            || self.headers.contains_key("transfer-encoding")
        {
            return Err(Error::InvalidLength);
        }
        Ok(())
    }

    fn account(&self, account: AccountName) -> std::result::Result<Parsed, DfsError> {
        match (self.method, self.param("resource")) {
            (&Method::GET, Some("account")) => {
                self.bodiless()?;
                self.check(&["resource", "prefix", "continuation", "maxresults"], &[])?;
                let page = PageRequest::parse(
                    self.param("prefix"),
                    self.param("continuation"),
                    self.param("maxresults"),
                )?;
                Ok(Parsed {
                    operation: Operation::ListFilesystems(account, page),
                    sas: sas(None, ('s', "l")),
                    access: Vec::new(),
                })
            }
            _ => Err(Error::Unsupported.into()),
        }
    }

    fn filesystem_parsed(&self, operation: Operation, need: SasNeed) -> Parsed {
        Parsed {
            operation,
            sas: need,
            access: Vec::new(),
        }
    }

    fn container(&self, key: ContainerKey) -> std::result::Result<Parsed, DfsError> {
        self.bodiless()?;
        if let Some(action) = self.param("action") {
            return self.root_action(key, action);
        }
        match (self.method, self.param("resource")) {
            (&Method::GET, Some("filesystem")) => {
                self.check(
                    &[
                        "resource",
                        "directory",
                        "recursive",
                        "continuation",
                        "maxresults",
                        "upn",
                        "showdeleted",
                    ],
                    &[],
                )?;
                let recursive =
                    boolean(self.param("recursive"))?.ok_or(DfsError::MissingRecursive)?;
                boolean(self.param("upn"))?;
                let directory = directory_parameter(self.query)?;
                let page =
                    PageRequest::parse(None, self.param("continuation"), self.param("maxresults"))?;
                Ok(Parsed {
                    access: vec![Access {
                        key: key.clone(),
                        path: directory.clone(),
                        need: Need::LIST,
                    }],
                    operation: Operation::ListPaths(ListPaths {
                        key,
                        directory,
                        recursive,
                        page,
                    }),
                    sas: sas(Some("l"), ('c', "l")),
                })
            }
            (&Method::PUT, Some("filesystem")) => {
                self.check(&["resource"], &[PROPERTIES, CONTAINER_HEADERS])?;
                let metadata = properties(self.headers)?.unwrap_or_default();
                let encryption = ContainerEncryption::parse(self.headers)?;
                Ok(self.filesystem_parsed(
                    Operation::CreateFilesystem(key, metadata, encryption),
                    sas(None, ('c', "wc")),
                ))
            }
            (&Method::PATCH, Some("filesystem")) => {
                self.check(&["resource"], &[PROPERTIES, DATES])?;
                let metadata = properties(self.headers)?.unwrap_or_default();
                let guard = Guard::parse(self.headers)?;
                Ok(self.filesystem_parsed(
                    Operation::SetFilesystemProperties(key, metadata, guard),
                    sas(None, ('c', "w")),
                ))
            }
            (&Method::HEAD, Some("filesystem")) => {
                self.check(&["resource"], &[])?;
                Ok(self
                    .filesystem_parsed(Operation::FilesystemProperties(key), sas(None, ('c', "r"))))
            }
            (&Method::DELETE, Some("filesystem")) => {
                self.check(&["resource"], &[DATES])?;
                let guard = Guard::parse(self.headers)?;
                Ok(self.filesystem_parsed(
                    Operation::DeleteFilesystem(key, guard),
                    sas(None, ('c', "d")),
                ))
            }
            _ => Err(Error::Unsupported.into()),
        }
    }

    /// ACL operations on the filesystem's root directory.
    fn root_action(
        &self,
        key: ContainerKey,
        action: &str,
    ) -> std::result::Result<Parsed, DfsError> {
        match (self.method, action) {
            (&Method::HEAD, "getAccessControl" | "getStatus" | "getProperties") => {
                self.check(&["action", "upn"], &[CONDITIONS, LEASE])?;
                boolean(self.param("upn"))?;
                Ok(Parsed {
                    access: vec![Access {
                        key: key.clone(),
                        path: None,
                        need: Need::TRAVERSE,
                    }],
                    operation: Operation::PathProperties(
                        key,
                        None,
                        Guard::parse(self.headers)?,
                        View::AccessControl,
                        None,
                    ),
                    sas: sas(Some("er"), ('c', "r")),
                })
            }
            (&Method::PATCH, "setAccessControl") => {
                let (update, guard) = self.access_update()?;
                Ok(Parsed {
                    access: vec![Access {
                        key: key.clone(),
                        path: None,
                        need: Need::TRAVERSE,
                    }],
                    operation: Operation::SetAccess(key, None, update, guard),
                    sas: acl_sas("op"),
                })
            }
            (&Method::PATCH, "setAccessControlRecursive") => self.recursive_acl(key, None),
            _ => Err(Error::Unsupported.into()),
        }
    }

    fn access_update(&self) -> std::result::Result<(AccessUpdate, Guard), DfsError> {
        self.check(&["action", "upn"], &[CONDITIONS, LEASE, POSIX])?;
        let permissions = posix_mode(self.headers, "x-ms-permissions")?;
        let acl = acl_entries(self.headers, Form::Full)?;
        if permissions.is_some() && acl.is_some() {
            return Err(Error::InvalidHeader.into());
        }
        Ok((
            AccessUpdate {
                owner: principal_name(self.headers, "x-ms-owner")?,
                group: principal_name(self.headers, "x-ms-group")?,
                permissions,
                acl,
            },
            Guard::parse(self.headers)?,
        ))
    }

    fn recursive_acl(
        &self,
        key: ContainerKey,
        path: Option<BlobPath>,
    ) -> std::result::Result<Parsed, DfsError> {
        self.check(
            &[
                "action",
                "mode",
                "forceflag",
                "maxrecords",
                "continuation",
                "upn",
            ],
            &[POSIX],
        )?;
        let (mode, form) = match self.param("mode") {
            Some("set") => (AclMode::Set, Form::Full),
            Some("modify") => (AclMode::Modify, Form::Full),
            Some("remove") => (AclMode::Remove, Form::Removal),
            Some(_) => return Err(Error::InvalidQuery.into()),
            None => return Err(DfsError::MissingParameter("mode")),
        };
        let entries = acl_entries(self.headers, form)?.ok_or(Error::MissingHeader)?;
        let max_records = match self.param("maxrecords") {
            None => MAX_RECORDS,
            Some(value) => match value.parse::<usize>() {
                Ok(count @ 1..=MAX_RECORDS) => count,
                _ => return Err(Error::InvalidQuery.into()),
            },
        };
        let after = self
            .param("continuation")
            .filter(|value| !value.is_empty())
            .map(|value| {
                let token = Continuation::parse(value)?;
                if token.deletion_id().is_some() {
                    return Err(Error::InvalidQuery);
                }
                Ok(token.path().to_owned())
            })
            .transpose()?;
        Ok(Parsed {
            access: vec![Access {
                key: key.clone(),
                path: path.clone(),
                need: Need::TRAVERSE,
            }],
            operation: Operation::SetAccessRecursive(Box::new(RecursiveAcl {
                key,
                path,
                mode,
                entries,
                after,
                max_records,
                force: boolean(self.param("forceflag"))?.unwrap_or(false),
                caller: self.caller.clone(),
            })),
            sas: acl_sas("p"),
        })
    }
}

fn acl_sas(permission: &'static str) -> SasNeed {
    SasNeed {
        service: Some(permission),
        account: None,
        public: Public::Never,
        scope: Default::default(),
    }
}
