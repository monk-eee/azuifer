//! Shared domain types, primitives, protocol/auth layers, and storage foundations for Azuifer (ADR-0076).

pub mod address;
pub mod auth;
pub mod checksum;
pub mod clock;
pub mod compat;
pub mod conditions;
pub mod copy_state;
pub mod cors;
pub mod delegation;
pub mod domain;
pub mod durable;
pub mod exec;
pub mod extent_readers;
pub mod faults;
#[cfg(any(test, feature = "test-util"))]
pub mod hostile_sweep;
pub mod http_client;
pub mod jwt;
pub mod lease;
pub mod memory;
pub mod metrics;
pub mod oauth;
pub mod observability;
pub mod posix;
pub mod privacy;
#[cfg(any(test, feature = "test-util"))]
pub mod prng;
pub mod ranges;
pub mod receive;
pub mod recover;
pub mod redact;
pub mod runtime;
pub mod runtime_metrics;
pub mod sas;
pub mod service;
pub mod service_props;
pub mod sqlite;
pub mod stamp;
pub mod tags;
pub mod tls;
pub mod trace;
pub mod versions;
pub mod wire;
pub mod xml_tree;
