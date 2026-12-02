use crate::{
    blob::encryption::{BlobEncryption, ContainerEncryption, CustomerKey, EncryptionRequest},
    blob::tags::Tags,
};
use azuifer_core::conditions::Guard;
use azuifer_core::{
    domain::{
        AccessTier, ByteRange, ContentHeaders, ContentLength, CopyInfo, CopyRecord, Entity,
        Metadata, PublicAccess, RangeChecksum, SignedIdentifier,
    },
    lease::LeaseView,
};

#[derive(Clone, Default)]
pub(crate) struct BlobWrite {
    pub(crate) headers: ContentHeaders,
    pub(crate) metadata: Metadata,
    pub(crate) guard: Guard,
    pub(crate) tier: Option<AccessTier>,
    pub(crate) copy: Option<CopyRecord>,
    /// The `x-ms-blob-content-md5` property, which replaces the computed digest.
    pub(crate) md5: Option<[u8; 16]>,
    /// The `x-ms-tags` blob index tags; a write replaces the blob's tags with these.
    pub(crate) tags: Tags,
    /// The policy and legal hold the new blob is created with; none for every writer
    /// that does not define the headers.
    pub(crate) protection: crate::blob::immutability::Requested,
    /// When true (create-only SAS `sp=c` without `w`), overwriting an existing live
    /// blob is refused atomically with `403 AuthorizationPermissionMismatch` (ADR-0044).
    pub(crate) create_only: bool,
    /// Requested encryption scope or customer-provided key (ADR-0064).
    pub(crate) encryption: EncryptionRequest,
}

pub(crate) struct BlobInfo {
    pub(crate) entity: Entity,
    pub(crate) created: u64,
    pub(crate) length: ContentLength,
    pub(crate) headers: ContentHeaders,
    pub(crate) md5: Option<String>,
    pub(crate) metadata: Metadata,
    /// The explicitly set tier; `None` means the inferred default, Hot.
    pub(crate) tier: Option<(AccessTier, u64)>,
    pub(crate) lease: LeaseView,
    pub(crate) copy: Option<CopyInfo>,
    /// True for a blob that exists only as uncommitted blocks (listings only).
    pub(crate) uncommitted: bool,
    pub(crate) kind: crate::blob::page::BlobKind,
    /// Blob index tags of a blob read for a single-blob operation; empty in listings.
    pub(crate) tags: Tags,
    /// Expiry, immutability, and incremental copy state; loaded with the blob and by listings.
    pub(crate) lifecycle: crate::blob::lifecycle::Lifecycle,
    /// Effective encryption scope and/or CPK SHA-256 digest (ADR-0064).
    pub(crate) encryption: BlobEncryption,
}

pub(crate) struct ContainerCreate {
    pub(crate) metadata: Metadata,
    pub(crate) public_access: PublicAccess,
    pub(crate) encryption: ContainerEncryption,
}

pub(crate) struct ContainerInfo {
    pub(crate) entity: Entity,
    pub(crate) metadata: Metadata,
    pub(crate) public_access: PublicAccess,
    pub(crate) identifiers: Vec<SignedIdentifier>,
    pub(crate) lease: LeaseView,
    pub(crate) encryption: ContainerEncryption,
    /// Version-level WORM support, which Azure sets when it creates the container (ADR-0068).
    pub(crate) immutable_versioning: bool,
}

pub(crate) struct BlobRead {
    pub(crate) guard: Guard,
    pub(crate) range: Option<ByteRange>,
    pub(crate) with_body: bool,
    pub(crate) range_checksum: Option<RangeChecksum>,
    pub(crate) customer_key: Option<CustomerKey>,
}

pub(crate) enum ListEntry {
    Blob(String, Box<BlobInfo>),
    Prefix(String),
    Directory(String, Entity),
}

pub(crate) struct BlobListing {
    pub(crate) entries: Vec<ListEntry>,
    pub(crate) next: String,
}
