//! CORS for Azure Files: the rules stored by Set File Service Properties are matched for
//! `OPTIONS` preflights and added to responses of requests that carry an `Origin`, with
//! the evaluation every service shares (ADR-0048). A preflight is answered before
//! authentication, version and compatibility checks, as Azure answers it anonymously.

use super::{App, error::Error, response::error_response};
use crate::cors::{self, Refusal};
use axum::{
    body::Body,
    http::{StatusCode, request::Parts},
    response::Response,
};

/// The account's stored rules; none when the account has no properties or they cannot
/// be read, as no rule can match then.
async fn rules(app: &App, parts: &Parts) -> Vec<crate::service_props::CorsRule> {
    let Some(account) = cors::account_of("file", parts) else {
        return Vec::new();
    };
    match app.store.service_properties(account).await {
        Ok(properties) => properties.cors().to_vec(),
        Err(_) => Vec::new(),
    }
}

/// Answers a browser preflight from the account's stored CORS rules.
pub(super) async fn preflight(app: &App, parts: &Parts) -> Response {
    let rules = rules(app, parts).await;
    match cors::answer(&parts.headers, &rules) {
        Ok(headers) => {
            let mut response = Response::new(Body::empty());
            *response.status_mut() = StatusCode::OK;
            response.headers_mut().extend(headers);
            response
        }
        Err(Refusal::Malformed(_)) => error_response(Error::MissingCorsHeader),
        Err(Refusal::NoRule) => error_response(Error::CorsPreflightFailure),
    }
}

/// Adds `Access-Control-*` headers when a rule allows the request's origin and method.
pub(super) async fn decorate(app: &App, parts: &Parts, response: &mut Response) {
    if !parts.headers.contains_key("origin") {
        return;
    }
    let rules = rules(app, parts).await;
    cors::decorate(
        &rules,
        &parts.headers,
        parts.method.as_str(),
        response.headers_mut(),
    );
}
