//! Blob service operations, grouped by feature.

pub mod app;
pub mod auth;
pub mod batch;
pub(crate) mod copy;
pub mod encryption;
pub(crate) mod exec;
pub(crate) mod expiry;
pub mod external;
pub(crate) mod hns;
pub(crate) mod immutability;
pub(crate) mod lifecycle;
pub(crate) mod page;
pub mod query;
pub(crate) mod sas;
pub(crate) mod snapshot;
pub(crate) mod tags;
pub(crate) mod web;
