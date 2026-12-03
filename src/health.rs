//! Component health boundary for `/healthz`, `/readyz`, and `/status` (ADR-0078 Phase 2).
//!
//! Models the `process_health` component-aggregation contract locally because `process_health`
//! is not yet published on crates.io (`deny.toml` denies git dependencies). Once published,
//! this module can be backed directly by `process_health` without changing HTTP handlers.

use std::sync::{Arc, PoisonError, RwLock};

/// Health state reported by a component probe or aggregated across components.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum HealthStatus {
    Healthy,
    Degraded,
    Unhealthy,
}

impl HealthStatus {
    /// Combines two statuses, keeping the more severe state.
    const fn worst(self, other: Self) -> Self {
        match (self, other) {
            (Self::Unhealthy, _) | (_, Self::Unhealthy) => Self::Unhealthy,
            (Self::Degraded, _) | (_, Self::Degraded) => Self::Degraded,
            (Self::Healthy, Self::Healthy) => Self::Healthy,
        }
    }

    /// Whether the instance may continue serving traffic.
    pub(crate) const fn is_serving(self) -> bool {
        !matches!(self, Self::Unhealthy)
    }
}

/// Health snapshot for a single named component (e.g. `blob`, `queue`, `admin`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ComponentReport {
    pub(crate) name: &'static str,
    pub(crate) status: HealthStatus,
    pub(crate) detail: Option<String>,
}

impl ComponentReport {
    pub(crate) fn healthy(name: &'static str) -> Self {
        Self {
            name,
            status: HealthStatus::Healthy,
            detail: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn degraded(name: &'static str, detail: impl Into<String>) -> Self {
        Self {
            name,
            status: HealthStatus::Degraded,
            detail: Some(detail.into()),
        }
    }

    #[cfg(test)]
    pub(crate) fn unhealthy(name: &'static str, detail: impl Into<String>) -> Self {
        Self {
            name,
            status: HealthStatus::Unhealthy,
            detail: Some(detail.into()),
        }
    }
}

/// Aggregated health report across all registered components.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct HealthReport {
    pub(crate) status: HealthStatus,
    pub(crate) components: Vec<ComponentReport>,
}

/// A single component health check registered with [`HealthRegistry`].
pub(crate) trait HealthProbe: Send + Sync {
    fn check(&self) -> ComponentReport;
}

/// Static healthy probe for a bound listener or initialized subsystem.
struct BoundComponentProbe {
    name: &'static str,
}

impl HealthProbe for BoundComponentProbe {
    fn check(&self) -> ComponentReport {
        ComponentReport::healthy(self.name)
    }
}

/// Registry aggregating component liveness and readiness probes.
#[derive(Clone, Default)]
pub(crate) struct HealthRegistry {
    probes: Arc<RwLock<Vec<Arc<dyn HealthProbe>>>>,
}

impl HealthRegistry {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Registers a bound service listener or subsystem as healthy.
    pub(crate) fn register_bound(&self, name: &'static str) {
        self.register(Arc::new(BoundComponentProbe { name }));
    }

    /// Registers a custom component probe.
    pub(crate) fn register(&self, probe: Arc<dyn HealthProbe>) {
        self.probes
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .push(probe);
    }

    /// Evaluates process liveness across registered probes.
    pub(crate) fn liveness(&self) -> HealthReport {
        self.evaluate()
    }

    /// Evaluates service readiness across registered probes.
    pub(crate) fn readiness(&self) -> HealthReport {
        self.evaluate()
    }

    fn evaluate(&self) -> HealthReport {
        let probes: Vec<Arc<dyn HealthProbe>> = self
            .probes
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let mut status = HealthStatus::Healthy;
        let mut components = Vec::with_capacity(probes.len());
        for probe in probes {
            let report = probe.check();
            status = status.worst(report.status);
            components.push(report);
        }
        HealthReport { status, components }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FixedProbe(ComponentReport);

    impl HealthProbe for FixedProbe {
        fn check(&self) -> ComponentReport {
            self.0.clone()
        }
    }

    #[test]
    fn health_registry_aggregates_worst_component_status() {
        let registry = HealthRegistry::new();
        registry.register_bound("admin");
        registry.register_bound("blob");
        assert_eq!(registry.liveness().status, HealthStatus::Healthy);
        assert!(registry.readiness().status.is_serving());

        registry.register(Arc::new(FixedProbe(ComponentReport::degraded(
            "jwks",
            "using cached keys",
        ))));
        let degraded = registry.readiness();
        assert_eq!(degraded.status, HealthStatus::Degraded);
        assert!(degraded.status.is_serving());
        assert_eq!(degraded.components.len(), 3);

        registry.register(Arc::new(FixedProbe(ComponentReport::unhealthy(
            "sqlite",
            "store unavailable",
        ))));
        let unhealthy = registry.readiness();
        assert_eq!(unhealthy.status, HealthStatus::Unhealthy);
        assert!(!unhealthy.status.is_serving());
    }
}
