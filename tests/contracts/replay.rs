use super::{
    Service, cassette::Source, read_bounded, with_local_service_args, with_local_service_env,
};
use anyhow::{Context as _, Result, anyhow, ensure};
use azuniverse_testkit::ProjectedCassette;
use reqwest::{Url, blocking::Client};
use serde::{Serialize, de::DeserializeOwned};
use std::{
    collections::BTreeSet,
    fmt::{Debug, Display},
    fs::{self, File},
    path::{Path, PathBuf},
};

pub(super) fn fixture_path(stem: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/contracts/cassettes")
        .join(format!("{stem}.json"))
}

pub(super) fn local_case<C, T>(
    service: Service,
    env: &[(&str, &str)],
    case: C,
    observe: impl FnOnce(&Client, &Url, &str, Source, C) -> Result<T>,
) -> Result<T> {
    with_local_service_env(service, env, |client, endpoint, bearer| {
        observe(client, endpoint, bearer, Source::Synthetic, case)
    })
}

/// Only report the parse location, never the rejected fixture payload.
pub(super) fn decode<T: DeserializeOwned>(file: File, family: &str) -> Result<T> {
    serde_json::from_slice(&read_bounded(file)?)
        .map_err(|error| anyhow!("invalid {family} cassette at line {}", error.line()))
}

/// azuniverse-testkit locates each drifted field; both projections of a drifted
/// exchange are shown so a failing replay is diagnosable from the log.
pub(super) fn compare_exchanges<T: Debug + Serialize>(
    case: impl Display,
    expected: &[T],
    actual: &[T],
) -> Result<()> {
    let report = azuniverse_testkit::compare_exchanges(expected, actual, &[]);
    let fields: Vec<_> = report
        .differences
        .iter()
        .map(|d| format!("{:?} {} {:?}", d.exchange, d.field, d.kind))
        .collect();
    let drifted: BTreeSet<_> = report
        .differences
        .iter()
        .filter_map(|d| d.exchange)
        .collect();
    let shown: Vec<_> = drifted
        .into_iter()
        .map(|i| {
            format!(
                "{i}: expected {:#?}, observed {:#?}",
                expected[i], actual[i]
            )
        })
        .collect();
    ensure!(
        report.is_match(),
        "{case}: exchanges differ ({})\n{}",
        fields.join(", "),
        shown.join("\n")
    );
    Ok(())
}

/// Pretty JSON for a reviewed fixture, refused unless azuniverse-testkit's
/// backstop finds no credential, identifier or Azure host in it.
pub(super) fn encode_fixture(cassette: &impl Serialize) -> Result<Vec<u8>> {
    let mut json = serde_json::to_vec_pretty(cassette)?;
    json.push(b'\n');
    ProjectedCassette::<serde_json::Value>::from_json(json.as_slice())
        .and_then(|fixture| fixture.to_json(&[]))
        .map_err(|error| anyhow!("refusing to record the fixture: {error}"))?;
    Ok(json)
}

pub(super) fn save_fixture(stem: &str, cassette: &impl Serialize) -> Result<()> {
    let path = fixture_path(stem);
    fs::write(&path, encode_fixture(cassette)?)
        .with_context(|| format!("write {}", path.display()))?;
    println!("Wrote {}", path.display());
    Ok(())
}

#[test]
fn every_reviewed_cassette_decodes_and_passes_the_testkit_backstop() {
    let directory = fixture_path("any");
    let mut checked = 0;
    for entry in fs::read_dir(directory.parent().unwrap()).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|ext| ext == "json") {
            let fixture = ProjectedCassette::<serde_json::Value>::read(&path).unwrap();
            assert!(!fixture.exchanges.is_empty(), "{}", path.display());
            fixture.to_json(&[]).unwrap();
            checked += 1;
        }
    }
    assert_ne!(checked, 0);
}

#[test]
fn recording_refuses_a_projection_that_captured_an_identifier_or_azure_host() {
    for leak in [
        "3f2504e0-4f89-41d3-9a0c-0305e82c3301",
        "acct.z12.blob.storage.azure.net",
    ] {
        let cassette = serde_json::json!({
            "schema_version": 1, "source": "azure", "api_version": "2025-11-05",
            "responses": [{"step": "probe", "checks": {"value": leak}}],
        });
        let error = encode_fixture(&cassette).unwrap_err().to_string();
        assert!(!error.contains(leak), "{error}");
    }
}

/// The same with extra command-line arguments for the server.
pub(super) fn local_case_args<C, T>(
    service: Service,
    extra: &[&str],
    env: &[(&str, &str)],
    case: C,
    observe: impl FnOnce(&Client, &Url, &str, Source, C) -> Result<T>,
) -> Result<T> {
    with_local_service_args(service, extra, env, |client, endpoint, bearer| {
        observe(client, endpoint, bearer, Source::Synthetic, case)
    })
}
