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
    auth::{Query, header},
    blob_auth::Target,
    blob_encryption::{CONTAINER_HEADERS, ContainerEncryption, CustomerKey, EncryptionRequest},
    blob_sas::{Need as SasNeed, Public, ScopePolicy},
    compat::Relax,
    conditions::{Conditions, Guard},
    config::Config,
    domain::{
        AccountName, BlobKey, BlobPath, BlobRead, ContainerKey, Error, Metadata, PageRequest,
        Result,
    },
    lease::LeaseAction,
    posix::Form,
    protocol::{self, UploadOptions},
    store::{
        AccessUpdate, AclMode, Caller, CreatePath, Flush, LeaseUse, Need, PropertyUpdate,
        RecursiveAcl, Rename, parse_deleted_cursor,
    },
};
use axum::http::{HeaderMap, Method, request::Parts};

/// The largest body of one Append Data request.
pub(super) const MAX_APPEND_BYTES: u64 = 100 * 1024 * 1024;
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

pub(super) enum DeletedListFormat {
    Json,
    Xml {
        marker: Option<String>,
        limit_given: bool,
    },
}

pub(super) struct ListDeletedPaths {
    pub(super) key: ContainerKey,
    pub(super) prefix: String,
    pub(super) recursive: bool,
    pub(super) after: Option<(String, String)>,
    pub(super) limit: u32,
    pub(super) format: DeletedListFormat,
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
    ListDeletedPaths(ListDeletedPaths),
    CreatePath(Box<CreatePath>),
    RenamePath(Box<Rename>),
    Append(Box<AppendRequest>),
    Flush(Box<Flush>),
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
    UndeletePath(BlobKey, String),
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
        return Err(DfsError::NamespaceDisabled);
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
            (&Method::GET, None)
                if self.param("restype") == Some("container")
                    && self.param("comp") == Some("list") =>
            {
                self.check(
                    &[
                        "restype",
                        "comp",
                        "showonly",
                        "prefix",
                        "marker",
                        "maxresults",
                    ],
                    &[],
                )?;
                if self.param("showonly") != Some("deleted") {
                    return Err(Error::InvalidQuery.into());
                }
                let prefix = self.param("prefix").unwrap_or_default().to_owned();
                let limit = PageRequest::parse(None, None, self.param("maxresults"))?.limit;
                let marker = self
                    .param("marker")
                    .filter(|value| !value.is_empty())
                    .map(str::to_owned);
                let after = marker.as_deref().map(parse_deleted_cursor).transpose()?;
                Ok(Parsed {
                    access: vec![Access {
                        key: key.clone(),
                        path: None,
                        need: Need::LIST,
                    }],
                    operation: Operation::ListDeletedPaths(ListDeletedPaths {
                        key,
                        prefix,
                        recursive: true,
                        after,
                        limit,
                        format: DeletedListFormat::Xml {
                            marker,
                            limit_given: self.param("maxresults").is_some(),
                        },
                    }),
                    sas: sas(Some("l"), ('c', "l")),
                })
            }
            (&Method::GET, Some("filesystem")) => {
                if boolean(self.param("showdeleted"))? == Some(true) {
                    self.check(
                        &[
                            "resource",
                            "showdeleted",
                            "directory",
                            "prefix",
                            "recursive",
                            "continuation",
                            "maxresults",
                            "upn",
                        ],
                        &[],
                    )?;
                    let recursive = boolean(self.param("recursive"))?.unwrap_or(true);
                    boolean(self.param("upn"))?;
                    let directory = directory_parameter(self.query)?;
                    let raw_prefix = self.param("prefix").unwrap_or_default();
                    let prefix = match directory {
                        Some(dir) if raw_prefix.is_empty() => format!("{}/", dir.as_str()),
                        Some(dir) => {
                            let dir_prefix = format!("{}/", dir.as_str());
                            if raw_prefix.starts_with(&dir_prefix) {
                                raw_prefix.to_owned()
                            } else {
                                format!("{dir_prefix}{}", raw_prefix.trim_start_matches('/'))
                            }
                        }
                        None => raw_prefix.to_owned(),
                    };
                    let limit = PageRequest::parse(None, None, self.param("maxresults"))?.limit;
                    let after = self
                        .param("continuation")
                        .filter(|value| !value.is_empty())
                        .map(parse_deleted_cursor)
                        .transpose()?;
                    return Ok(Parsed {
                        access: vec![Access {
                            key: key.clone(),
                            path: None,
                            need: Need::LIST,
                        }],
                        operation: Operation::ListDeletedPaths(ListDeletedPaths {
                            key,
                            prefix,
                            recursive,
                            after,
                            limit,
                            format: DeletedListFormat::Json,
                        }),
                        sas: sas(Some("l"), ('c', "l")),
                    });
                }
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
                    sas(Some("w"), ('c', "w")),
                ))
            }
            (&Method::HEAD, Some("filesystem")) => {
                self.check(&["resource"], &[])?;
                Ok(self.filesystem_parsed(
                    Operation::FilesystemProperties(key),
                    sas(Some("r"), ('c', "r")),
                ))
            }
            (&Method::DELETE, Some("filesystem")) => {
                self.check(&["resource"], &[DATES])?;
                let guard = Guard::parse(self.headers)?;
                Ok(self.filesystem_parsed(
                    Operation::DeleteFilesystem(key, guard),
                    sas(Some("d"), ('c', "d")),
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
                    sas: sas(Some("op"), ('c', "w")),
                })
            }
            (&Method::PATCH, "setAccessControlRecursive") => self.recursive_acl(key, None),
            _ => Err(Error::Unsupported.into()),
        }
    }

    fn access_update(&self) -> Result<(AccessUpdate, Guard)> {
        self.check(&["action", "upn"], &[CONDITIONS, LEASE, POSIX])?;
        let permissions = posix_mode(self.headers, "x-ms-permissions")?;
        let acl = acl_entries(self.headers, Form::Full)?;
        if permissions.is_some() && acl.is_some() {
            return Err(Error::InvalidHeader);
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
            sas: sas(Some("p"), ('c', "w")),
        })
    }
}
