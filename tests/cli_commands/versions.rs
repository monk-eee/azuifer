//! `azuifer conformance export` reports the API version policy (ADR-0045).

use super::*;

#[test]
fn the_json_export_carries_the_version_policy() {
    let output = run(&["conformance", "export"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let report: serde_json::Value = serde_json::from_str(&stdout(&output)).unwrap();
    let versions = &report["api_versions"];
    let published = versions["published"].as_array().unwrap();
    assert_eq!(published.first().unwrap(), "2009-09-19");
    assert!(published.iter().any(|version| version == "2023-11-03"));
    assert!(
        versions["source"]
            .as_str()
            .unwrap()
            .starts_with("https://learn.microsoft.com/")
    );
    assert_eq!(versions["rules"].as_array().unwrap().len(), 3);
    for service in ["blob", "dfs", "queue", "table", "file"] {
        assert_eq!(
            versions["services"][service]["baseline"], "2023-11-03",
            "{service}"
        );
        assert_eq!(
            versions["services"][service]["strict_max"],
            match service {
                "blob" | "dfs" => "2026-12-06",
                "table" => "2023-11-03",
                _ => "2026-10-06",
            },
            "{service}"
        );
        assert_eq!(
            versions["services"][service]["reports"],
            if service == "table" {
                "requested"
            } else {
                "baseline"
            },
            "{service}"
        );
    }
    assert_eq!(
        versions["services"]["file"]["features"]["nfs_hard_links"],
        "2025-05-05"
    );
    assert_eq!(
        versions["services"]["blob"]["features"],
        serde_json::json!({})
    );
    // The export's blob `api_version` is the manifest's baseline.
    assert_eq!(
        report["api_version"],
        versions["services"]["blob"]["baseline"]
    );
}

#[test]
fn the_markdown_export_carries_the_version_policy() {
    let output = run(&["conformance", "export", "--format", "markdown"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("## API versions"), "{text}");
    assert!(text.contains(
        "| table | `2023-11-03` | `2023-11-03` | the requested version, up to the baseline | - |"
    ));
    assert!(text.contains(
        "| file | `2023-11-03` | `2026-10-06` | the baseline | `bearer_share_management` from `2024-11-04`"
    ));
    assert!(text.contains("--skip-api-version-check"));
}
