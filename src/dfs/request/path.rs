//! Path-level DFS request parsing: create, rename, append, flush, properties, ACLs,
//! read, delete, undelete, and lease operations.

use super::{
    Access, AppendRequest, CONDITIONS, CONTENT, Input, LEASE, LEASE_ACTION, MAX_APPEND_BYTES,
    Operation, POSIX, PROPERTIES, Parsed, SOURCE, View, sas,
};
use crate::{
    auth::header,
    blob_encryption::{BLOB_WRITE_HEADERS, CPK_HEADERS, CustomerKey, EncryptionRequest},
    conditions::{self, Conditions, Guard, STANDARD as CONDITION_HEADERS},
    dfs::{
        error::DfsError,
        headers::{boolean, content_update, creation, expiry, lease_use, properties, read_range},
        params::{position, rename_source, undelete_source},
        token::Continuation,
    },
    domain::{BlobKey, BlobRead, ContentHeaders, Error},
    lease::{LeaseDuration, LeaseId},
    posix::{PathKind, Perms},
    protocol,
    store::{CreatePath, Flush, LeaseUse, Need, Rename},
};
use axum::http::Method;
use base64::{Engine as _, engine::general_purpose::STANDARD};

impl Input<'_> {
    pub(super) fn path(&self, key: BlobKey) -> std::result::Result<Parsed, DfsError> {
        let container = key.container.clone();
        let path = Some(key.path.clone());
        let access = |need| {
            vec![Access {
                key: container.clone(),
                path: path.clone(),
                need,
            }]
        };
        let parsed = |operation, sas, access| Parsed {
            operation,
            sas,
            access,
        };
        match (self.method, self.param("resource"), self.param("action")) {
            (&Method::PUT, None, Some("undelete")) => self.undelete(key, "action"),
            (&Method::PUT, None, None) if self.param("comp") == Some("undelete") => {
                self.undelete(key, "comp")
            }
            (&Method::PUT, resource, None) => {
                self.bodiless()?;
                if self.headers.contains_key("x-ms-rename-source") {
                    return self.rename(key);
                }
                let kind = match resource {
                    Some("file") => PathKind::File,
                    Some("directory") => PathKind::Directory,
                    Some(_) => return Err(Error::InvalidQuery.into()),
                    None => return Err(DfsError::MissingParameter("resource")),
                };
                self.create(key, kind)
            }
            (&Method::PATCH, None, Some("append")) => {
                let flush = boolean(self.param("flush"))?.unwrap_or(false);
                if self.param("close").is_some() {
                    if !flush {
                        return Err(Error::Unsupported.into());
                    }
                    boolean(self.param("close"))?;
                }
                for name in [
                    "x-ms-cache-control",
                    "x-ms-content-type",
                    "x-ms-content-encoding",
                    "x-ms-content-language",
                    "x-ms-content-disposition",
                    "x-ms-content-md5",
                ] {
                    if self.headers.contains_key(name) {
                        return Err(Error::InvalidInput.into());
                    }
                }
                self.check(
                    &["action", "position", "flush", "close"],
                    &[
                        CONDITIONS,
                        LEASE,
                        LEASE_ACTION,
                        BLOB_WRITE_HEADERS,
                        &["content-md5", "x-ms-content-crc64"],
                    ],
                )?;
                let upload = protocol::upload_options(self.headers, MAX_APPEND_BYTES)?;
                let lease = lease_use(self.headers)?;
                // Releasing the lease belongs to a flush (Learn, and the SDK's documentation).
                if matches!(lease, LeaseUse::Release) && !flush {
                    return Err(Error::InvalidHeader.into());
                }
                Ok(parsed(
                    Operation::Append(Box::new(AppendRequest {
                        position: position(self.query)?,
                        upload,
                        guard: Guard::parse(self.headers)?,
                        lease,
                        flush,
                        encryption: EncryptionRequest::parse(self.headers)?,
                        key,
                    })),
                    sas(Some("w"), ('o', "w")),
                    access(Need::WRITE),
                ))
            }
            (&Method::PATCH, None, Some("flush")) => {
                self.bodiless()?;
                self.check(
                    &["action", "position", "close", "retainuncommitteddata"],
                    &[
                        CONDITIONS,
                        LEASE,
                        LEASE_ACTION,
                        CONTENT,
                        BLOB_WRITE_HEADERS,
                        &["x-ms-content-md5"],
                    ],
                )?;
                boolean(self.param("close"))?;
                // AzCopy sends an empty x-ms-content-md5 when it has no hash to offer.
                let md5 = header(self.headers, "x-ms-content-md5")?
                    .filter(|value| !value.is_empty())
                    .map(|value| {
                        STANDARD
                            .decode(value)
                            .ok()
                            .and_then(|bytes| <[u8; 16]>::try_from(bytes).ok())
                            .ok_or(Error::InvalidHeader)
                    })
                    .transpose()?;
                let mut headers = content_update(self.headers)?;
                headers.properties = None;
                Ok(parsed(
                    Operation::Flush(Box::new(Flush {
                        position: position(self.query)?,
                        retain: boolean(self.param("retainuncommitteddata"))?.unwrap_or(false),
                        headers,
                        md5,
                        guard: Guard::parse(self.headers)?,
                        lease: lease_use(self.headers)?,
                        limit: self.config.max_assembled_blob_bytes,
                        encryption: EncryptionRequest::parse(self.headers)?,
                        key,
                    })),
                    sas(Some("w"), ('o', "w")),
                    access(Need::WRITE),
                ))
            }
            (&Method::PATCH, None, Some("setProperties")) => {
                self.bodiless()?;
                self.check(
                    &["action"],
                    &[
                        CONDITIONS,
                        LEASE,
                        CONTENT,
                        PROPERTIES,
                        BLOB_WRITE_HEADERS,
                        &["x-ms-content-md5"],
                    ],
                )?;
                Ok(parsed(
                    Operation::SetProperties(
                        key,
                        Guard::parse(self.headers)?,
                        content_update(self.headers)?,
                        EncryptionRequest::parse(self.headers)?,
                    ),
                    sas(Some("w"), ('o', "w")),
                    access(Need::WRITE),
                ))
            }
            (&Method::PATCH, None, Some("setAccessControl")) => {
                self.bodiless()?;
                let (update, guard) = self.access_update()?;
                let permission = if update.owner.is_some() || update.group.is_some() {
                    "o"
                } else {
                    "p"
                };
                let need = match permission {
                    "o" => sas(Some("o"), ('o', "w")),
                    _ => sas(Some("p"), ('o', "w")),
                };
                Ok(parsed(
                    Operation::SetAccess(container.clone(), path.clone(), update, guard),
                    need,
                    access(Need::TRAVERSE),
                ))
            }
            (&Method::PATCH, None, Some("setAccessControlRecursive")) => {
                self.bodiless()?;
                let mut parsed = self.recursive_acl(container.clone(), path.clone())?;
                parsed.sas = sas(Some("p"), ('o', "w"));
                Ok(parsed)
            }
            (&Method::HEAD, None, action) => {
                self.bodiless()?;
                self.check(&["action", "upn"], &[CONDITIONS, LEASE, CPK_HEADERS])?;
                boolean(self.param("upn"))?;
                let view = match action {
                    None | Some("getStatus" | "getProperties") => View::Properties,
                    Some("getAccessControl") => View::AccessControl,
                    Some(_) => return Err(Error::InvalidQuery.into()),
                };
                Ok(parsed(
                    Operation::PathProperties(
                        container.clone(),
                        path.clone(),
                        Guard::parse(self.headers)?,
                        view,
                        CustomerKey::parse(self.headers)?,
                    ),
                    sas(Some("er"), ('o', "r")),
                    access(Need::TRAVERSE),
                ))
            }
            (&Method::GET, None, None) => {
                self.bodiless()?;
                self.check(
                    &[],
                    &[
                        CONDITIONS,
                        LEASE,
                        CPK_HEADERS,
                        &[
                            "range",
                            "x-ms-range",
                            "x-ms-range-get-content-md5",
                            "x-ms-range-get-content-crc64",
                        ],
                    ],
                )?;
                let (range, range_checksum) = read_range(self.headers)?;
                Ok(parsed(
                    Operation::ReadPath(
                        key,
                        BlobRead {
                            guard: Guard::parse(self.headers)?,
                            range,
                            with_body: true,
                            range_checksum,
                            customer_key: CustomerKey::parse(self.headers)?,
                        },
                    ),
                    sas(Some("r"), ('o', "r")),
                    access(Need::READ),
                ))
            }
            (&Method::DELETE, None, None) => {
                self.bodiless()?;
                self.check(
                    &["recursive", "continuation", "paginated"],
                    &[CONDITIONS, LEASE],
                )?;
                let recursive = boolean(self.param("recursive"))?.unwrap_or(false);
                boolean(self.param("paginated"))?;
                let continuation = self
                    .param("continuation")
                    .filter(|value| !value.is_empty())
                    .map(Continuation::parse)
                    .transpose()?;
                let need = Need {
                    leaf: if recursive { Perms::ALL } else { Perms::NONE },
                    ..Need::CHANGE_PARENT
                };
                Ok(parsed(
                    Operation::DeletePath {
                        guard: Guard::parse(self.headers)?,
                        key,
                        recursive,
                        continuation,
                    },
                    sas(Some("d"), ('o', "d")),
                    access(need),
                ))
            }
            (&Method::POST, None, None) => {
                self.bodiless()?;
                self.check(&[], &[CONDITIONS, LEASE, LEASE_ACTION])?;
                Ok(parsed(
                    Operation::LeasePath(
                        key,
                        protocol::lease_action(self.headers)?,
                        Conditions::parse(self.headers, &CONDITION_HEADERS)?,
                    ),
                    sas(Some("w"), ('o', "w")),
                    access(Need::WRITE),
                ))
            }
            _ => Err(Error::Unsupported.into()),
        }
    }

    fn undelete(
        &self,
        key: BlobKey,
        param_name: &'static str,
    ) -> std::result::Result<Parsed, DfsError> {
        self.bodiless()?;
        self.check(&[param_name], &[&["x-ms-undelete-source"]])?;
        let deletion_id = undelete_source(self.headers, &key)?;
        let access = vec![Access {
            key: key.container.clone(),
            path: Some(key.path.clone()),
            need: Need::REPLACE,
        }];
        Ok(Parsed {
            operation: Operation::UndeletePath(key, deletion_id),
            sas: sas(Some("w"), ('o', "w")),
            access,
        })
    }

    fn create(&self, key: BlobKey, kind: PathKind) -> std::result::Result<Parsed, DfsError> {
        self.check(
            &["resource"],
            &[
                CONDITIONS,
                LEASE,
                LEASE_ACTION,
                CONTENT,
                PROPERTIES,
                POSIX,
                BLOB_WRITE_HEADERS,
                &["x-ms-expiry-option", "x-ms-expiry-time"],
            ],
        )?;
        let expiry = expiry(self.headers, kind)?;
        let update = content_update(self.headers)?;
        let headers = ContentHeaders {
            content_type: update
                .content_type
                .unwrap_or_else(|| "application/octet-stream".into()),
            encoding: update.encoding.unwrap_or_default(),
            language: update.language.unwrap_or_default(),
            disposition: update.disposition.unwrap_or_default(),
            cache_control: update.cache_control.unwrap_or_default(),
        };
        let lease = match header(self.headers, "x-ms-proposed-lease-id")? {
            Some(proposed) => Some((
                LeaseDuration::parse(
                    header(self.headers, "x-ms-lease-duration")?.ok_or(Error::MissingHeader)?,
                )?,
                Some(LeaseId::parse(proposed)?),
            )),
            None => None,
        };
        let access = vec![Access {
            key: key.container.clone(),
            path: Some(key.path.clone()),
            need: Need::REPLACE,
        }];
        Ok(Parsed {
            operation: Operation::CreatePath(Box::new(CreatePath {
                kind,
                guard: Guard::parse(self.headers)?,
                headers,
                properties: update.properties.unwrap_or_default(),
                creation: creation(self.headers)?,
                default_owner: self.caller.oid().map(str::to_owned),
                lease,
                expiry,
                encryption: EncryptionRequest::parse(self.headers)?,
                key,
            })),
            sas: sas(Some("wc"), ('o', "wc")),
            access,
        })
    }

    fn rename(&self, key: BlobKey) -> std::result::Result<Parsed, DfsError> {
        self.check(
            &["mode", "continuation", "resource"],
            &[
                CONDITIONS,
                LEASE,
                SOURCE,
                PROPERTIES,
                CONTENT,
                POSIX,
                BLOB_WRITE_HEADERS,
            ],
        )?;
        match self.param("mode") {
            None | Some("legacy" | "posix") => (),
            Some(_) => return Err(Error::InvalidQuery.into()),
        }
        let source = rename_source(self.headers, &key.container)?;
        let source_guard = Guard {
            conditions: Conditions::parse(self.headers, &conditions::SOURCE)?,
            lease: conditions::lease_id(self.headers, "x-ms-source-lease-id")?,
        };
        let access = vec![
            Access {
                key: key.container.clone(),
                path: Some(source.path.clone()),
                need: Need::CHANGE_PARENT,
            },
            Access {
                key: key.container.clone(),
                path: Some(key.path.clone()),
                need: Need::REPLACE,
            },
        ];
        Ok(Parsed {
            operation: Operation::RenamePath(Box::new(Rename {
                source,
                destination: key,
                source_guard,
                destination_guard: Guard::parse(self.headers)?,
                properties: properties(self.headers)?,
                encryption: EncryptionRequest::parse(self.headers)?,
            })),
            sas: sas(Some("m"), ('o', "wc")),
            access,
        })
    }
}
