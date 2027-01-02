//! Azure Blob and Data Lake Storage Gen2 (DFS) data planes sharing one object and
//! hierarchical-namespace store (ADR-0003, ADR-0076).

pub mod acl;
pub mod blob;
pub mod config;
pub mod dfs;
pub mod domain;
pub mod events;
pub mod protocol;
pub mod respond;
pub mod store;
mod transport;

pub use blob::app::{App, dispatch};
pub use blob::external::Allowlist;
pub use config::BlobConfig;
pub use store::{
    ContainerImmutabilityPolicy, ContainerPolicyError, HeldCopy, NamespaceReset, Store,
};
