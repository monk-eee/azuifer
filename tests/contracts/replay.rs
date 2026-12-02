use super::{
    Service, cassette::Source, read_bounded, with_local_service_args, with_local_service_env,
};
use anyhow::{Result, anyhow, ensure};
use reqwest::{Url, blocking::Client};
use serde::de::DeserializeOwned;
use std::{
    fmt::{Debug, Display},
    fs::File,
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

pub(super) fn compare_exchanges<T: Debug + PartialEq>(
    case: impl Display,
    expected: &[T],
    actual: &[T],
) -> Result<()> {
    ensure!(
        expected.len() == actual.len(),
        "{case}: exchange count differs ({} reviewed, {} observed)",
        expected.len(),
        actual.len()
    );
    let drifted: Vec<_> = expected
        .iter()
        .zip(actual)
        .filter(|(want, got)| want != got)
        .map(|(want, got)| format!("expected {want:#?}, observed {got:#?}"))
        .collect();
    ensure!(
        drifted.is_empty(),
        "{case}: {} exchanges differ:\n{}",
        drifted.len(),
        drifted.join("\n")
    );
    Ok(())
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
