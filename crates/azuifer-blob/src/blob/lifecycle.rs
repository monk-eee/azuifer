//! Lifecycle state of a blob (expiry, immutability, legal hold, incremental copy),
//! the typed operations that change it, and its Azure errors and response fields.

use crate::blob;
use crate::{
    blob::expiry::ExpiryOption,
    blob::immutability::{PolicyRequest, Protection},
    blob::sas::{Need, Public, ScopePolicy},
    blob::snapshot::Selector,
    domain::BlobWrite,
    protocol::SourceRequest,
    respond::set,
};
use axum::http::HeaderMap;
use azuifer_core::{conditions::Guard, wire::Xml};
use azuifer_core::{
    domain::{BlobKey, ContainerKey, Result},
    stamp::Ticks,
};

/// The snapshots an incremental copy blob remembers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Incremental {
    /// The last source snapshot copied into the blob.
    pub(crate) source: Ticks,
    /// The snapshot taken of the blob when that copy finished.
    pub(crate) destination: Ticks,
}

/// What a blob carries beyond its content and properties. Times are Unix milliseconds.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Lifecycle {
    pub(crate) expires: Option<i64>,
    pub(crate) protection: Protection,
    /// Whether the account keeps versions, which lets a protected blob be overwritten.
    pub(crate) versioned: bool,
    pub(crate) incremental: Option<Incremental>,
}

impl Lifecycle {
    /// Whether the blob is past its expiry. One under a legal hold or a running policy stays.
    pub(crate) fn is_overdue(&self, now: i64) -> bool {
        self.expires.is_some_and(|expires| expires <= now)
            && self.protection.check_delete(now).is_ok()
    }

    /// Writes that replace or change a protected blob are refused, except in a
    /// versioned account where the protected state stays behind as a version.
    pub(crate) fn check_write(&self, now: i64) -> Result<()> {
        if self.versioned {
            Ok(())
        } else {
            self.protection.check_delete(now)
        }
    }
}

pub(crate) use azuifer_core::domain::LifecycleError;

pub(crate) enum LifecycleOperation {
    SetExpiry(BlobKey, ExpiryOption, Guard),
    SetImmutabilityPolicy(BlobKey, Option<Selector>, PolicyRequest, Guard),
    DeleteImmutabilityPolicy(BlobKey, Option<Selector>, Guard),
    SetLegalHold(BlobKey, Option<Selector>, bool, Guard),
    /// Restore Container: the destination, then the deleted container's name and version.
    RestoreContainer(ContainerKey, String, String),
    /// Incremental Copy Blob from a same-instance page blob snapshot.
    IncrementalCopy(Box<IncrementalCopy>),
}

/// The destination, its writing options, and the source of an Incremental Copy Blob.
pub(crate) struct IncrementalCopy {
    pub(crate) key: BlobKey,
    pub(crate) options: BlobWrite,
    pub(crate) source: SourceRequest,
}

const fn need(service: &'static str) -> Need {
    Need {
        service: Some(service),
        account: Some(('o', service)),
        public: Public::Never,
        scope: ScopePolicy::Standard,
    }
}

impl LifecycleOperation {
    pub(crate) fn need(&self) -> Need {
        match self {
            Self::SetExpiry(..) => need("w"),
            Self::SetImmutabilityPolicy(_, selector, ..)
            | Self::DeleteImmutabilityPolicy(_, selector, ..) => need("i").for_selector(*selector),
            Self::SetLegalHold(_, selector, ..) => need("il").for_selector(*selector),
            Self::IncrementalCopy(..) => need("wc"),
            Self::RestoreContainer(..) => Need {
                service: None,
                account: Some(('c', "w")),
                public: Public::Never,
                scope: ScopePolicy::Standard,
            },
        }
    }
}

/// The lifecycle response headers of Get Blob and Get Blob Properties.
pub(crate) fn lifecycle_headers(headers: &mut HeaderMap, lifecycle: &Lifecycle) -> Result<()> {
    if let Some(expires) = lifecycle.expires {
        set(
            headers,
            "x-ms-expiry-time",
            &blob::expiry::http_time(expires)?,
        )?;
    }
    let protection = &lifecycle.protection;
    if let (Some(until), Some(mode)) = (protection.until, protection.mode) {
        set(
            headers,
            "x-ms-immutability-policy-until-date",
            &blob::expiry::http_time(until)?,
        )?;
        set(headers, "x-ms-immutability-policy-mode", mode.name())?;
    }
    if protection.has_policy() || protection.legal_hold {
        set(
            headers,
            "x-ms-legal-hold",
            if protection.legal_hold {
                "true"
            } else {
                "false"
            },
        )?;
    }
    if let Some(incremental) = lifecycle.incremental {
        set(headers, "x-ms-incremental-copy", "true")?;
        set(
            headers,
            "x-ms-copy-destination-snapshot",
            &incremental.destination.text(),
        )?;
    }
    Ok(())
}

/// The lifecycle elements of a List Blobs `Properties`.
pub(crate) fn lifecycle_elements(
    xml: &mut Xml,
    lifecycle: &Lifecycle,
    force_legal_hold: bool,
) -> Result<()> {
    if let Some(expires) = lifecycle.expires {
        xml.element("Expiry-Time", &blob::expiry::http_time(expires)?);
    }
    let protection = &lifecycle.protection;
    if let (Some(until), Some(mode)) = (protection.until, protection.mode) {
        xml.element(
            "ImmutabilityPolicyUntilDate",
            &blob::expiry::http_time(until)?,
        );
        xml.element("ImmutabilityPolicyMode", mode.name());
    }
    if protection.has_policy() || protection.legal_hold || force_legal_hold {
        xml.element(
            "LegalHold",
            if protection.legal_hold {
                "true"
            } else {
                "false"
            },
        );
    }
    if let Some(incremental) = lifecycle.incremental {
        xml.element("IncrementalCopy", "true");
        xml.element("DestinationSnapshot", &incremental.destination.text());
    }
    Ok(())
}
