//! The per-service API version policy (ADR-0045).
//!
//! Which `x-ms-version` values each service serves, which behavior the newer ones
//! select, and the version thresholds of version-gated features all live in
//! `specs/versions.json`, embedded at compile time and validated before the first
//! request. Handlers ask this module; none of them holds a version literal of its own.

use crate::config::Service;
use anyhow::{Context as _, Result, bail, ensure};
use azuifer_core::domain::ApiVersion;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    io::{self, Write},
    sync::{LazyLock, Mutex},
};

const MANIFEST: &str = include_str!("../specs/versions.json");

/// How many distinct (service, newer version) pairs are warned about, so a client that
/// invents versions cannot grow the log or the set without bound.
const WARNED_LIMIT: usize = 64;

/// A feature that exists only from some `x-ms-version` on. Each names a key in the
/// manifest's `file.features`.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum Feature {
    RequestIntent,
    BearerShareManagement,
    BinaryPermissionCreate,
    BinaryPermissionHeaders,
    NfsHardLinks,
    NfsSymlinks,
}

impl Feature {
    const ALL: [Self; 6] = [
        Self::RequestIntent,
        Self::BearerShareManagement,
        Self::BinaryPermissionCreate,
        Self::BinaryPermissionHeaders,
        Self::NfsHardLinks,
        Self::NfsSymlinks,
    ];

    fn key(self) -> &'static str {
        match self {
            Self::RequestIntent => "request_intent",
            Self::BearerShareManagement => "bearer_share_management",
            Self::BinaryPermissionCreate => "binary_permission_create",
            Self::BinaryPermissionHeaders => "binary_permission_headers",
            Self::NfsHardLinks => "nfs_hard_links",
            Self::NfsSymlinks => "nfs_symlinks",
        }
    }
}

/// Which version a response's `x-ms-version` names.
#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
enum Reports {
    /// The baseline, whose behavior ran.
    Baseline,
    /// The requested version when it is at or below the baseline, else the baseline.
    Requested,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDocument {
    schema_version: u32,
    source: String,
    published: Vec<String>,
    services: BTreeMap<String, RawService>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawService {
    baseline: String,
    strict_max: String,
    reports: Reports,
    #[serde(default)]
    features: BTreeMap<String, String>,
}

struct ServicePolicy {
    baseline: ApiVersion,
    strict_max: ApiVersion,
    reports: Reports,
    features: BTreeMap<Feature, String>,
}

struct Document {
    source: String,
    published: Vec<String>,
    services: BTreeMap<Service, ServicePolicy>,
}

fn valid(text: &str) -> Result<()> {
    ApiVersion::parse(text)
        .map(drop)
        .map_err(|_| anyhow::anyhow!("`{text}` is not a calendar date"))
}

impl Document {
    fn parse(text: &str) -> Result<Self> {
        let raw: RawDocument = serde_json::from_str(text).context("invalid version manifest")?;
        ensure!(
            raw.schema_version == 2,
            "unsupported version manifest schema"
        );
        ensure!(
            !raw.source.is_empty(),
            "the version manifest names no source"
        );
        for version in &raw.published {
            valid(version)?;
        }
        ensure!(
            raw.published.windows(2).all(|pair| pair[0] < pair[1]),
            "published versions must be sorted and unique"
        );
        let published = raw
            .published
            .iter()
            .map(String::as_str)
            .collect::<HashSet<_>>();
        let mut services = BTreeMap::new();
        for (name, entry) in &raw.services {
            let service = Service::ALL
                .into_iter()
                .find(|service| service.name() == name)
                .with_context(|| format!("the version manifest names unknown service `{name}`"))?;
            ensure!(
                published.contains(entry.baseline.as_str()),
                "{name}: baseline {} is not a published version",
                entry.baseline
            );
            ensure!(
                entry.reports == Reports::Baseline || service == Service::Table,
                "{name}: only Table stamps the requested version, because the other services stamp their baseline"
            );
            let baseline = ApiVersion::parse(&entry.baseline)
                .map_err(|_| anyhow::anyhow!("{name}: invalid baseline"))?;
            ensure!(
                published.contains(entry.strict_max.as_str()),
                "{name}: strict_max {} is not a published version",
                entry.strict_max
            );
            let strict_max = ApiVersion::parse(&entry.strict_max)
                .map_err(|_| anyhow::anyhow!("{name}: invalid strict_max"))?;
            ensure!(
                strict_max >= baseline,
                "{name}: strict_max precedes the baseline"
            );
            let features = features(service, &entry.features, &published)?;
            services.insert(
                service,
                ServicePolicy {
                    baseline,
                    strict_max,
                    reports: entry.reports,
                    features,
                },
            );
        }
        for service in Service::ALL {
            ensure!(
                services.contains_key(&service),
                "the version manifest has no entry for {}",
                service.name()
            );
        }
        Ok(Self {
            source: raw.source,
            published: raw.published,
            services,
        })
    }

    fn is_published(&self, version: &ApiVersion) -> bool {
        self.published
            .binary_search_by(|known| known.as_str().cmp(version.as_str()))
            .is_ok()
    }
}

fn features(
    service: Service,
    raw: &BTreeMap<String, String>,
    published: &HashSet<&str>,
) -> Result<BTreeMap<Feature, String>> {
    let expected: &[Feature] = if service == Service::File {
        &Feature::ALL
    } else {
        &[]
    };
    for key in raw.keys() {
        ensure!(
            expected.iter().any(|feature| feature.key() == key),
            "{}: unknown feature `{key}`",
            service.name()
        );
    }
    let mut out = BTreeMap::new();
    for feature in expected {
        let Some(version) = raw.get(feature.key()) else {
            bail!(
                "{}: feature `{}` has no version",
                service.name(),
                feature.key()
            );
        };
        ensure!(
            published.contains(version.as_str()),
            "{}: feature `{}` starts at unpublished version {version}",
            service.name(),
            feature.key()
        );
        out.insert(*feature, version.clone());
    }
    Ok(out)
}

static DOCUMENT: LazyLock<std::result::Result<Document, String>> =
    LazyLock::new(|| Document::parse(MANIFEST).map_err(|error| format!("{error:#}")));

fn document() -> Result<&'static Document> {
    DOCUMENT
        .as_ref()
        .map_err(|error| anyhow::anyhow!("{error}"))
}

/// Whether `version` (a request's `x-ms-version`) is at or above the version where
/// `feature` starts. False only if the manifest is unreadable, which startup rejects first.
pub(crate) fn feature_enabled(feature: Feature, version: &str) -> bool {
    document()
        .ok()
        .and_then(|document| document.services.get(&Service::File))
        .and_then(|policy| policy.features.get(&feature))
        .is_some_and(|start| version >= start.as_str())
}

/// The baseline the manifest sets for `service`.
pub(crate) fn baseline_of(service: Service) -> Result<&'static str> {
    Ok(document()?.services[&service].baseline.as_str())
}

/// The policy a running process applies: the manifest plus the `--skip-api-version-check`
/// setting.
pub(crate) struct Versions {
    document: &'static Document,
    skip_newer: bool,
    warned: Mutex<BTreeSet<(Service, String)>>,
}

impl Versions {
    pub(crate) fn load(skip_newer: bool) -> Result<Self> {
        Ok(Self {
            document: document()?,
            skip_newer,
            warned: Mutex::new(BTreeSet::new()),
        })
    }

    /// The version whose behavior `service` runs and, for most services, reports.
    pub(crate) fn baseline(&self, service: Service) -> &ApiVersion {
        // Every service is present: `Document::parse` refuses a manifest without one.
        &self.document.services[&service].baseline
    }

    /// Admits a request's version, returning the version to report, or `None` to refuse it.
    ///
    /// Strict admission is separate from the behavior baseline: published versions through
    /// this service's ceiling are admitted, but do not change its response stamp. Only a
    /// well-formed version above the ceiling can take the explicit preview fallback.
    pub(crate) fn admit<'a>(
        &'a self,
        service: Service,
        requested: &'a ApiVersion,
    ) -> Option<&'a str> {
        let policy = &self.document.services[&service];
        if *requested > policy.strict_max {
            if !self.skip_newer {
                return None;
            }
            self.warn_once(service, requested, &policy.baseline);
        } else if !self.document.is_published(requested) {
            return None;
        }
        Some(match policy.reports {
            Reports::Requested if *requested <= policy.baseline => requested.as_str(),
            _ => policy.baseline.as_str(),
        })
    }

    fn warn_once(&self, service: Service, requested: &ApiVersion, effective: &ApiVersion) {
        if self.first_sighting(service, requested.as_str()) {
            tracing::warn!(
                service = service.name(),
                requested_api_version = requested.as_str(),
                effective_api_version = effective.as_str(),
                "serving a newer API version with the baseline's behavior"
            );
        }
    }

    fn first_sighting(&self, service: Service, version: &str) -> bool {
        let Ok(mut warned) = self.warned.lock() else {
            return false;
        };
        warned.len() < WARNED_LIMIT && warned.insert((service, version.to_owned()))
    }
}

/// The policy as `azuifer conformance export` reports it.
#[derive(Serialize)]
pub(crate) struct Description {
    source: &'static str,
    published: &'static [String],
    rules: [&'static str; 3],
    services: BTreeMap<&'static str, ServiceDescription>,
}

#[derive(Serialize)]
struct ServiceDescription {
    baseline: &'static str,
    strict_max: &'static str,
    reports: Reports,
    features: BTreeMap<&'static str, &'static str>,
}

pub(crate) fn describe() -> Result<Description> {
    let document = document()?;
    Ok(Description {
        source: &document.source,
        published: &document.published,
        rules: [
            "Strict mode admits only published versions through each service's strict maximum. Admission does not change the conformance baseline or imply support for newer operations.",
            "A version above the service's strict maximum is refused unless --skip-api-version-check is set. Documented feature gates use the requested version.",
            "Malformed dates and unlisted dates at or below the service's strict maximum are refused in both modes.",
        ],
        services: document
            .services
            .iter()
            .map(|(service, policy)| {
                (
                    service.name(),
                    ServiceDescription {
                        baseline: policy.baseline.as_str(),
                        strict_max: policy.strict_max.as_str(),
                        reports: policy.reports,
                        features: policy
                            .features
                            .iter()
                            .map(|(feature, start)| (feature.key(), start.as_str()))
                            .collect(),
                    },
                )
            })
            .collect(),
    })
}

impl Description {
    pub(crate) fn write_markdown(&self, output: &mut impl Write) -> io::Result<()> {
        writeln!(output, "\n## API versions\n")?;
        writeln!(
            output,
            "Published versions come from [Azure Storage's version list]({}); `specs/versions.json` records them ({} from `{}` to `{}`).\n",
            self.source,
            self.published.len(),
            self.published.first().map_or("-", String::as_str),
            self.published.last().map_or("-", String::as_str),
        )?;
        for rule in self.rules {
            writeln!(output, "- {rule}")?;
        }
        writeln!(
            output,
            "\n| Service | Baseline | Strict maximum | `x-ms-version` reported | Version-gated features |\n| --- | --- | --- | --- | --- |"
        )?;
        for (service, policy) in &self.services {
            let reports = match policy.reports {
                Reports::Baseline => "the baseline",
                Reports::Requested => "the requested version, up to the baseline",
            };
            let features = policy
                .features
                .iter()
                .map(|(feature, start)| format!("`{feature}` from `{start}`"))
                .collect::<Vec<_>>()
                .join(", ");
            writeln!(
                output,
                "| {service} | `{}` | `{}` | {reports} | {} |",
                policy.baseline,
                policy.strict_max,
                if features.is_empty() { "-" } else { &features },
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
