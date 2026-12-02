//! Blob operations: which request each method, query and header selects.

use super::headers::{
    blob_content_md5, blob_write, content_headers, lease_action, metadata, range_checksum,
    seal_blob, source_checksum, upload_options,
};
use super::{
    BLOB_PROPERTIES, CHECKSUMS, CONDITIONS, LEASE, LEASE_HEADERS, MAX_BLOCK_LIST_BYTES,
    MAX_XML_BODY_BYTES, Operation, PLAIN_PROPERTIES, PROTECTION, Request, SOURCE, SOURCE_BEARER,
    SOURCE_CHECKSUMS, SOURCE_MD5, SourceRequest, TAG_CONDITION, TAGS,
};
use crate::blob;
use crate::{
    blob::copy::CopySource,
    blob::encryption::{BLOB_WRITE_HEADERS, CPK_HEADERS, CustomerKey, EncryptionRequest},
    blob::snapshot::Selector,
    domain::BlobRead,
};
use axum::http::{HeaderMap, Method};
use azuifer_core::{
    auth::header,
    conditions::{self, Conditions, Guard, lease_id},
};
use azuifer_core::{
    domain::{AccessTier, BlobKey, BlockId, BlockListKind, ByteRange, Error, Result},
    stamp::Ticks,
};

/// Tag operations address the current blob or a version, never a snapshot.
fn version_only(selector: Option<Selector>) -> Result<Option<Ticks>> {
    match selector {
        None => Ok(None),
        Some(Selector::Version(version)) => Ok(Some(version)),
        Some(Selector::Snapshot(_)) => Err(Error::Unsupported),
    }
}

fn require_block_blob(headers: &HeaderMap) -> Result<()> {
    match header(headers, "x-ms-blob-type")? {
        Some("BlockBlob") => Ok(()),
        Some("AppendBlob" | "PageBlob") => Err(Error::Unsupported),
        _ => Err(Error::InvalidHeader),
    }
}

impl Request<'_> {
    pub(super) fn blob_operation(&self, key: BlobKey) -> Result<Operation> {
        let (restype, comp) = (self.param("restype"), self.param("comp"));
        let reading = matches!(*self.method, Method::GET | Method::HEAD);
        let lease = || lease_id(self.headers, "x-ms-lease-id");
        let guard = || Guard::parse(self.headers);
        if let (Some("account"), Some("properties"), true) = (restype, comp, reading) {
            self.check(&["restype", "comp"], &[], false)?;
            return Ok(Operation::AccountInfo);
        }
        if restype.is_some() {
            return Err(Error::Unsupported);
        }
        if let Some(operation) = self.page_operation(&key)? {
            return Ok(Operation::Page(operation));
        }
        if let Some(operation) = self.lifecycle_operation(&key)? {
            return Ok(Operation::Lifecycle(operation));
        }
        let selector = blob::snapshot::selector(self.query)?;
        Ok(match (self.method, comp) {
            (&Method::PUT, None) if self.headers.contains_key("x-ms-copy-source") => {
                if header(self.headers, "x-ms-blob-type")?.is_some() {
                    self.check(
                        &[],
                        &[
                            &[
                                "x-ms-blob-type",
                                "x-ms-copy-source-blob-properties",
                                "x-ms-copy-source-tag-option",
                                "x-ms-access-tier",
                            ],
                            TAGS,
                            PROTECTION,
                            SOURCE,
                            SOURCE_BEARER,
                            SOURCE_MD5,
                            CONDITIONS,
                            LEASE,
                            BLOB_PROPERTIES,
                            PLAIN_PROPERTIES,
                            BLOB_WRITE_HEADERS,
                        ],
                        true,
                    )?;
                    require_block_blob(self.headers)?;
                    let copy_properties = header(self.headers, "x-ms-copy-source-blob-properties")?
                        .is_none_or(|value| value != "false");
                    Operation::PutBlobFromUrl(
                        key,
                        blob_write(self.headers, true)?,
                        self.source(None, copy_properties)?,
                    )
                } else {
                    self.check(
                        &[],
                        &[
                            &[
                                "x-ms-requires-sync",
                                "x-ms-access-tier",
                                "x-ms-rehydrate-priority",
                                "x-ms-copy-source-tag-option",
                                "x-ms-seal-blob",
                            ],
                            TAGS,
                            PROTECTION,
                            SOURCE,
                            CONDITIONS,
                            LEASE,
                            BLOB_WRITE_HEADERS,
                        ],
                        true,
                    )?;
                    Operation::CopyBlob(
                        key,
                        blob_write(self.headers, false)?,
                        self.source(None, true)?,
                    )
                }
            }
            (&Method::PUT, Some("copy")) => {
                self.check(&["comp", "copyid"], &[&["x-ms-copy-action"], LEASE], false)?;
                if header(self.headers, "x-ms-copy-action")? != Some("abort") {
                    return Err(Error::InvalidHeader);
                }
                Operation::AbortCopy(
                    key,
                    self.param("copyid").ok_or(Error::InvalidQuery)?.to_owned(),
                    lease()?,
                )
            }
            (&Method::PUT, Some("block")) if self.headers.contains_key("x-ms-copy-source") => {
                self.check(
                    &["comp", "blockid"],
                    &[
                        SOURCE,
                        SOURCE_BEARER,
                        SOURCE_CHECKSUMS,
                        LEASE,
                        BLOB_WRITE_HEADERS,
                        &["x-ms-source-range", "content-md5", "x-ms-content-crc64"],
                    ],
                    false,
                )?;
                let range = header(self.headers, "x-ms-source-range")?
                    .map(ByteRange::parse)
                    .transpose()?;
                Operation::PutBlockFromUrl(
                    key,
                    BlockId::parse(self.param("blockid").ok_or(Error::InvalidQuery)?)?,
                    lease()?,
                    self.source(range, true)?,
                    EncryptionRequest::parse(self.headers)?,
                )
            }
            (&Method::PUT, Some("block")) => {
                self.check(
                    &["comp", "blockid"],
                    &[CHECKSUMS, LEASE, BLOB_WRITE_HEADERS],
                    false,
                )?;
                let id = BlockId::parse(self.param("blockid").ok_or(Error::InvalidQuery)?)?;
                Operation::PutBlock(
                    key,
                    id,
                    upload_options(self.headers, self.config.max_block_bytes)?,
                    lease()?,
                    EncryptionRequest::parse(self.headers)?,
                )
            }
            (&Method::PUT, Some("blocklist")) => {
                self.check(
                    &["comp"],
                    &[
                        CONDITIONS,
                        LEASE,
                        BLOB_PROPERTIES,
                        CHECKSUMS,
                        TAGS,
                        PROTECTION,
                        BLOB_WRITE_HEADERS,
                        &["x-ms-access-tier"],
                    ],
                    true,
                )?;
                Operation::PutBlockList(
                    key,
                    upload_options(self.headers, MAX_BLOCK_LIST_BYTES)?,
                    blob_write(self.headers, false)?,
                )
            }
            (&Method::GET, Some("blocklist")) => {
                self.check(
                    &["comp", "blocklisttype", "snapshot", "versionid"],
                    &[CONDITIONS, LEASE],
                    false,
                )?;
                let list = match self.param("blocklisttype") {
                    None | Some("committed") => BlockListKind::Committed,
                    Some("uncommitted") => BlockListKind::Uncommitted,
                    Some("all") => BlockListKind::All,
                    _ => return Err(Error::InvalidQuery),
                };
                match selector {
                    Some(selector) => Operation::BlocksSelected(key, selector, list, guard()?),
                    None => Operation::GetBlockList(key, list, guard()?),
                }
            }
            (&Method::PUT, None) => {
                if selector.is_some() {
                    return Err(Error::InvalidQuery);
                }
                self.check(
                    &[],
                    &[
                        CONDITIONS,
                        LEASE,
                        BLOB_PROPERTIES,
                        PLAIN_PROPERTIES,
                        CHECKSUMS,
                        TAGS,
                        PROTECTION,
                        BLOB_WRITE_HEADERS,
                        &["x-ms-blob-type", "x-ms-access-tier"],
                    ],
                    true,
                )?;
                require_block_blob(self.headers)?;
                Operation::PutBlob(
                    key,
                    upload_options(self.headers, self.config.max_blob_bytes)?,
                    blob_write(self.headers, true)?,
                )
            }
            (method @ (&Method::GET | &Method::HEAD), None | Some("metadata")) => {
                let with_body = method == Method::GET && comp.is_none();
                let ranged: &[&str] = if with_body {
                    &[
                        "range",
                        "x-ms-range",
                        "x-ms-range-get-content-md5",
                        "x-ms-range-get-content-crc64",
                    ]
                } else {
                    &[]
                };
                let params: &[&str] = if comp.is_some() {
                    &["comp", "snapshot", "versionid"]
                } else {
                    &["snapshot", "versionid"]
                };
                self.check(params, &[CONDITIONS, LEASE, CPK_HEADERS, ranged], false)?;
                let customer_key = CustomerKey::parse(self.headers)?;
                if comp.is_some() {
                    let read = BlobRead {
                        guard: guard()?,
                        range: None,
                        with_body: false,
                        range_checksum: None,
                        customer_key,
                    };
                    return Ok(match selector {
                        Some(selector) => Operation::ReadSelected(key, selector, read, true),
                        None => Operation::BlobMetadata(key, read.guard, read.customer_key),
                    });
                }
                let range = header(self.headers, "x-ms-range")?
                    .or(header(self.headers, "range")?)
                    .map(ByteRange::parse)
                    .transpose()?;
                let read = BlobRead {
                    guard: guard()?,
                    range,
                    with_body,
                    range_checksum: range_checksum(self.headers)?,
                    customer_key,
                };
                match selector {
                    Some(selector) => Operation::ReadSelected(key, selector, read, false),
                    None => Operation::ReadBlob(key, read),
                }
            }
            (&Method::DELETE, None) => {
                self.check(
                    &["snapshot", "versionid", "deletetype"],
                    &[CONDITIONS, LEASE, &["x-ms-delete-snapshots"]],
                    false,
                )?;
                let removal = blob::snapshot::removal(self.headers, self.query)?;
                let delete_type = blob::snapshot::delete_type(self.query)?;
                Operation::DeleteBlob(key, guard()?, removal, delete_type)
            }
            (&Method::PUT, Some("properties")) => {
                self.check(
                    &["comp"],
                    &[
                        CONDITIONS,
                        LEASE,
                        BLOB_PROPERTIES,
                        crate::blob::page::PROPERTY_HEADERS,
                    ],
                    false,
                )?;
                let (headers, replace) = content_headers(self.headers, false)?;
                Operation::SetBlobProperties(
                    key,
                    headers,
                    blob_content_md5(self.headers)?,
                    replace,
                    guard()?,
                    crate::blob::page::PropertyChange::parse(self.headers)?,
                )
            }
            (&Method::PUT, Some("metadata")) => {
                self.check(&["comp"], &[CONDITIONS, LEASE, BLOB_WRITE_HEADERS], true)?;
                Operation::SetBlobMetadata(
                    key,
                    metadata(self.headers)?,
                    guard()?,
                    EncryptionRequest::parse(self.headers)?,
                )
            }
            (&Method::PUT, Some("snapshot")) => {
                self.check(&["comp"], &[CONDITIONS, LEASE, BLOB_WRITE_HEADERS], true)?;
                let metadata = metadata(self.headers)?;
                Operation::SnapshotBlob(
                    key,
                    (!metadata.is_empty()).then_some(metadata),
                    guard()?,
                    EncryptionRequest::parse(self.headers)?,
                )
            }
            (&Method::PUT, Some("undelete")) => {
                if self.headers.contains_key("x-ms-undelete-source") {
                    self.check(&["comp"], &[&["x-ms-undelete-source"]], false)?;
                    if !self.config.hns_accounts.contains(&key.container.account) {
                        return Err(Error::Ext(
                            crate::blob::lifecycle::LifecycleError::HnsRequired,
                        ));
                    }
                    let id = crate::blob::hns::undelete_source(self.headers, &key)?;
                    return Ok(Operation::UndeletePath(key, id));
                }
                self.check(&["comp"], &[], false)?;
                Operation::UndeleteBlob(key)
            }
            (&Method::PUT, Some("tags")) => {
                self.check(
                    &["comp", "versionid"],
                    &[LEASE, TAG_CONDITION, CHECKSUMS],
                    false,
                )?;
                Operation::SetBlobTags(
                    key,
                    version_only(selector)?,
                    upload_options(self.headers, MAX_XML_BODY_BYTES)?,
                    guard()?,
                )
            }
            (&Method::GET, Some("tags")) => {
                self.check(&["comp", "versionid"], &[LEASE, TAG_CONDITION], false)?;
                Operation::GetBlobTags(key, version_only(selector)?, guard()?)
            }
            (&Method::POST, Some("query")) => {
                self.check(
                    &["comp", "snapshot", "versionid"],
                    &[CONDITIONS, LEASE, CHECKSUMS],
                    false,
                )?;
                Operation::QueryBlob(
                    key,
                    selector,
                    upload_options(self.headers, MAX_XML_BODY_BYTES)?,
                    guard()?,
                )
            }
            (&Method::PUT, Some("tier")) => {
                self.check(
                    &["comp", "snapshot", "versionid"],
                    &[
                        LEASE,
                        TAG_CONDITION,
                        &["x-ms-access-tier", "x-ms-rehydrate-priority"],
                    ],
                    false,
                )?;
                if let Some(priority) = header(self.headers, "x-ms-rehydrate-priority")?
                    && !matches!(priority, "High" | "Standard")
                {
                    return Err(Error::InvalidHeader);
                }
                let tier = header(self.headers, "x-ms-access-tier")?.ok_or(Error::MissingHeader)?;
                Operation::SetBlobTier(key, selector, AccessTier::parse(tier)?, guard()?)
            }
            (&Method::PUT, Some("lease")) => {
                self.check(&["comp"], &[LEASE_HEADERS, CONDITIONS], false)?;
                Operation::LeaseBlob(
                    key,
                    lease_action(self.headers)?,
                    Conditions::parse(self.headers, &conditions::STANDARD)?,
                )
            }
            _ => return Err(Error::Unsupported),
        })
    }

    pub(super) fn source(
        &self,
        range: Option<ByteRange>,
        copy_properties: bool,
    ) -> Result<SourceRequest> {
        let url = header(self.headers, "x-ms-copy-source")?.ok_or(Error::MissingHeader)?;
        let copy_tags = match header(self.headers, "x-ms-copy-source-tag-option")? {
            None | Some("REPLACE") => false,
            Some("COPY") if self.headers.contains_key("x-ms-tags") => {
                return Err(Error::Ext(
                    crate::blob::lifecycle::LifecycleError::ConflictingTagOptions,
                ));
            }
            Some("COPY") => true,
            Some(_) => return Err(Error::InvalidHeader),
        };
        Ok(SourceRequest {
            url: CopySource::parse(url)?,
            bearer: header(self.headers, "x-ms-copy-source-authorization")?
                .map(crate::blob::copy::SourceBearer::parse)
                .transpose()?,
            guard: Guard {
                conditions: Conditions::parse(self.headers, &conditions::SOURCE)?,
                lease: lease_id(self.headers, "x-ms-source-lease-id")?,
            },
            range,
            checksum: source_checksum(self.headers)?,
            seal: seal_blob(self.headers)?,
            copy_properties,
            replace_metadata: self
                .headers
                .keys()
                .any(|name| name.as_str().starts_with("x-ms-meta-")),
            copy_tags,
            requires_sync: match header(self.headers, "x-ms-requires-sync")? {
                None => false,
                Some(value) if value.eq_ignore_ascii_case("true") => true,
                Some(value) if value.eq_ignore_ascii_case("false") => false,
                Some(_) => return Err(Error::InvalidHeader),
            },
        })
    }
}
