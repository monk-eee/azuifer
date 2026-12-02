//! Shared domain types, primitives, and storage foundations for Azuifer (ADR-0076).

pub mod address;
pub mod checksum;
pub mod copy_state;
pub mod domain;
pub mod extent_readers;
#[cfg(any(test, feature = "test-util"))]
pub mod hostile_sweep;
pub mod jwt;
pub mod lease;
pub mod metrics;
pub mod posix;
pub mod privacy;
#[cfg(any(test, feature = "test-util"))]
pub mod prng;
pub mod ranges;
pub mod redact;
pub mod runtime_metrics;
pub mod sqlite;
pub mod stamp;
pub mod xml_tree;
