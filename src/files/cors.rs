//! CORS for Azure Files: the rules stored by Set File Service Properties are matched for
//! `OPTIONS` preflights and added to responses of requests that carry an `Origin`, with
//! the evaluation every service shares (ADR-0048). A preflight is answered before
//! authentication, version and compatibility checks, as Azure answers it anonymously.

use super::{App, error::Error, response::correlated_error_with};
use axum::{
    body::Body,
    http::{StatusCode, request::Parts},
    response::Response,
};
use azuifer_core::cors::{self, Refusal};

/// The account's stored rules; none when the account has no properties or they cannot
/// be read, as no rule can match then.
async fn rules(app: &App, parts: &Parts) -> Vec<azuifer_core::service_props::CorsRule> {
    let Some(account) = cors::account_of("file", parts) else {
        return Vec::new();
    };
    match app.store.service_properties(account).await {
        Ok(properties) => properties.cors().to_vec(),
        Err(_) => Vec::new(),
    }
}

/// Answers a browser preflight from the account's stored CORS rules.
pub(super) async fn preflight(app: &App, parts: &Parts, request_id: &str) -> Response {
    let rules = rules(app, parts).await;
    match cors::answer(&parts.headers, &rules) {
        Ok(headers) => {
            let mut response = Response::new(Body::empty());
            *response.status_mut() = StatusCode::OK;
            response.headers_mut().extend(headers);
            // Azure Files sends no Vary on a preflight, only on an actual request (live, F-32).
            response.headers_mut().remove("vary");
            response
        }
        // Azure names what is wrong in the body, as the Queue service does.
        Err(Refusal::Malformed(missing)) => correlated_error_with(
            Error::MissingCorsHeader,
            request_id,
            app.clock.now(),
            &[(
                "MessageDetails",
                &format!("Missing required CORS header {}", missing.name()),
            )],
        ),
        Err(Refusal::NoRule) => correlated_error_with(
            Error::CorsPreflightFailure,
            request_id,
            app.clock.now(),
            &[("MessageDetails", "No CORS rules matches this request")],
        ),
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
