use super::*;
use serde_json::{Value, json};

fn version(text: &str) -> ApiVersion {
    ApiVersion::parse(text).unwrap_or_else(|_| unreachable!("test version {text}"))
}

fn manifest() -> Value {
    serde_json::from_str(MANIFEST).unwrap_or_default()
}

fn rejected(edit: impl FnOnce(&mut Value)) -> String {
    let mut value = manifest();
    edit(&mut value);
    match Document::parse(&value.to_string()) {
        Ok(_) => String::new(),
        Err(error) => format!("{error:#}"),
    }
}

fn served(skip: bool, service: Service, requested: &str) -> Option<String> {
    let versions = Versions::load(skip).unwrap_or_else(|_| unreachable!("embedded manifest"));
    let requested = version(requested);
    versions.admit(service, &requested).map(str::to_owned)
}

#[test]
fn the_embedded_manifest_is_valid() {
    assert!(Document::parse(MANIFEST).is_ok());
    assert!(describe().is_ok());
}

#[test]
fn every_service_baseline_matches_its_conformance_manifest() {
    let manifests = [
        (
            Service::Blob,
            include_str!("../../../../specs/conformance/blob.json"),
        ),
        (
            Service::Dfs,
            include_str!("../../../../specs/conformance/dfs.json"),
        ),
        (
            Service::File,
            include_str!("../../../../specs/conformance/file.json"),
        ),
        (
            Service::Queue,
            include_str!("../../../../specs/conformance/queue.json"),
        ),
        (
            Service::Table,
            include_str!("../../../../specs/conformance/table.json"),
        ),
    ];
    let versions = Versions::load(false).unwrap_or_else(|_| unreachable!("embedded manifest"));
    for (service, text) in manifests {
        let manifest: Value = serde_json::from_str(text).unwrap_or_default();
        assert_eq!(
            manifest["api_version"].as_str(),
            Some(versions.baseline(service).as_str()),
            "{}",
            service.name()
        );
    }
}

#[test]
fn strict_mode_serves_published_versions_up_to_the_baseline() {
    for service in Service::ALL {
        for requested in ["2009-09-19", "2015-04-05", "2020-12-06", "2023-11-03"] {
            assert!(served(false, service, requested).is_some(), "{requested}");
        }
    }
}

#[test]
fn an_unpublished_date_is_refused_in_both_modes() {
    for skip in [false, true] {
        for service in Service::ALL {
            // Calendar-valid, between published versions, and never shipped.
            for requested in ["2021-01-01", "2023-11-02", "2012-02-13", "2009-09-18"] {
                assert!(
                    served(skip, service, requested).is_none(),
                    "{} {requested} skip={skip}",
                    service.name()
                );
            }
        }
        for service in [Service::Blob, Service::Dfs, Service::File, Service::Queue] {
            assert!(served(skip, service, "2026-10-05").is_none());
        }
    }
}

#[test]
fn strict_mode_admits_published_sdk_versions_without_changing_the_reported_baseline() {
    for service in [Service::Blob, Service::Dfs, Service::File, Service::Queue] {
        for requested in ["2024-02-04", "2025-07-05", "2026-04-06", "2026-10-06"] {
            assert_eq!(
                served(false, service, requested).as_deref(),
                Some("2023-11-03")
            );
        }
    }
    for service in [Service::Blob, Service::Dfs] {
        assert_eq!(
            served(false, service, "2026-12-06").as_deref(),
            Some("2023-11-03"),
            "{}",
            service.name()
        );
    }
    for service in [Service::File, Service::Queue, Service::Table] {
        assert!(served(false, service, "2026-12-06").is_none());
    }
    assert!(served(false, Service::Table, "2024-02-04").is_none());
}

#[test]
fn strict_mode_refuses_unknown_and_preview_versions() {
    for service in Service::ALL {
        for requested in ["2024-02-05", "2026-10-07", "2027-03-07", "2099-01-01"] {
            assert!(served(false, service, requested).is_none(), "{requested}");
        }
    }
}

#[test]
fn skipping_the_check_serves_a_newer_date_with_baseline_behavior() {
    for service in Service::ALL {
        for requested in ["2024-02-04", "2026-10-06", "2099-01-01"] {
            assert_eq!(
                served(true, service, requested).as_deref(),
                Some("2023-11-03"),
                "{} {requested}",
                service.name()
            );
        }
    }
}

#[test]
fn only_table_reports_an_older_requested_version() {
    for service in Service::ALL {
        let expected = if service == Service::Table {
            "2020-12-06"
        } else {
            "2023-11-03"
        };
        assert_eq!(
            served(false, service, "2020-12-06").as_deref(),
            Some(expected),
            "{}",
            service.name()
        );
    }
}

#[test]
fn a_newer_version_is_warned_about_once_and_the_set_is_bounded() {
    let versions = Versions::load(true).unwrap_or_else(|_| unreachable!("embedded manifest"));
    assert!(versions.first_sighting(Service::Blob, "2099-01-01"));
    assert!(!versions.first_sighting(Service::Blob, "2099-01-01"));
    assert!(versions.first_sighting(Service::Queue, "2099-01-01"));
    for day in 0..WARNED_LIMIT * 2 {
        versions.first_sighting(Service::Table, &format!("3000-01-{day}"));
    }
    let len = versions
        .warned
        .lock()
        .map_or(usize::MAX, |warned| warned.len());
    assert_eq!(len, WARNED_LIMIT);
    assert!(!versions.first_sighting(Service::Dfs, "2099-01-01"));
}

#[test]
fn feature_thresholds_come_from_the_manifest() {
    assert!(!feature_enabled(Feature::RequestIntent, "2021-12-02"));
    assert!(feature_enabled(Feature::RequestIntent, "2022-11-02"));
    assert!(!feature_enabled(Feature::NfsHardLinks, "2025-01-05"));
    assert!(feature_enabled(Feature::NfsHardLinks, "2025-05-05"));
    assert!(!feature_enabled(Feature::NfsSymlinks, "2025-01-05"));
    assert!(feature_enabled(Feature::NfsSymlinks, "2025-05-05"));
    assert!(feature_enabled(Feature::NfsSymlinks, "2026-10-06"));
    assert!(!feature_enabled(
        Feature::BinaryPermissionHeaders,
        "2024-08-04"
    ));
    assert!(feature_enabled(
        Feature::BinaryPermissionHeaders,
        "2024-11-04"
    ));
    assert!(feature_enabled(
        Feature::BinaryPermissionCreate,
        "2024-11-04"
    ));
}

#[test]
fn a_manifest_that_lists_versions_out_of_order_or_twice_is_refused() {
    let out_of_order =
        rejected(|v| v["published"] = json!(["2012-02-12", "2009-09-19", "2023-11-03"]));
    assert!(out_of_order.contains("sorted and unique"), "{out_of_order}");
    let twice = rejected(|v| v["published"] = json!(["2009-09-19", "2009-09-19", "2023-11-03"]));
    assert!(twice.contains("sorted and unique"), "{twice}");
}

#[test]
fn a_manifest_with_an_impossible_date_is_refused() {
    let error = rejected(|v| v["published"] = json!(["2009-09-19", "2023-02-29", "2023-11-03"]));
    assert!(error.contains("2023-02-29"), "{error}");
}

#[test]
fn a_baseline_must_be_published() {
    let error = rejected(|v| v["services"]["blob"]["baseline"] = json!("2021-01-01"));
    assert!(error.contains("blob: baseline 2021-01-01"), "{error}");
}

#[test]
fn a_strict_maximum_must_be_published_and_cover_the_baseline() {
    let unpublished = rejected(|v| v["services"]["blob"]["strict_max"] = json!("2026-12-07"));
    assert!(
        unpublished.contains("blob: strict_max 2026-12-07 is not a published version"),
        "{unpublished}"
    );
    let below = rejected(|v| v["services"]["queue"]["strict_max"] = json!("2023-08-03"));
    assert!(
        below.contains("queue: strict_max precedes the baseline"),
        "{below}"
    );
}

#[test]
fn every_service_needs_an_entry_and_unknown_ones_are_refused() {
    let error = rejected(|v| {
        if let Some(services) = v["services"].as_object_mut() {
            services.remove("queue");
        }
    });
    assert!(error.contains("no entry for queue"), "{error}");
    let error = rejected(|v| v["services"]["tables"] = v["services"]["table"].clone());
    assert!(error.contains("unknown service `tables`"), "{error}");
}

#[test]
fn only_table_may_report_the_requested_version() {
    let error = rejected(|v| v["services"]["blob"]["reports"] = json!("requested"));
    assert!(
        error.contains("only Table stamps the requested version"),
        "{error}"
    );
}

#[test]
fn feature_thresholds_must_be_complete_known_and_published() {
    let error = rejected(|v| {
        if let Some(features) = v["services"]["file"]["features"].as_object_mut() {
            features.remove("nfs_symlinks");
        }
    });
    assert!(
        error.contains("feature `nfs_symlinks` has no version"),
        "{error}"
    );
    let error = rejected(|v| v["services"]["file"]["features"]["nfs_quotas"] = json!("2025-07-05"));
    assert!(error.contains("unknown feature `nfs_quotas`"), "{error}");
    let error =
        rejected(|v| v["services"]["file"]["features"]["nfs_symlinks"] = json!("2025-07-06"));
    assert!(error.contains("unpublished version 2025-07-06"), "{error}");
    let error =
        rejected(|v| v["services"]["blob"]["features"] = json!({"nfs_symlinks": "2025-07-05"}));
    assert!(error.contains("blob: unknown feature"), "{error}");
}

#[test]
fn an_unknown_field_or_schema_is_refused() {
    assert!(!rejected(|v| v["extra"] = json!(1)).is_empty());
    assert!(rejected(|v| v["schema_version"] = json!(3)).contains("schema"));
}

#[test]
fn the_description_lists_every_service_and_renders_markdown() {
    let description = describe().unwrap_or_else(|_| unreachable!("embedded manifest"));
    let json = serde_json::to_value(&description).unwrap_or_default();
    assert_eq!(
        json["services"].as_object().map(serde_json::Map::len),
        Some(5)
    );
    assert_eq!(json["services"]["table"]["reports"], "requested");
    assert_eq!(
        json["services"]["file"]["features"]["nfs_hard_links"],
        "2025-05-05"
    );
    let mut text = Vec::new();
    assert!(description.write_markdown(&mut text).is_ok());
    let text = String::from_utf8_lossy(&text);
    assert!(text.contains("## API versions"));
    assert!(text.contains(
        "| table | `2023-11-03` | `2023-11-03` | the requested version, up to the baseline | - |"
    ));
    assert!(text.contains("`nfs_hard_links` from `2025-05-05`"));
}
