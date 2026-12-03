//! Per-account service limits (ADR-0043): one middleware, attached to each storage listener,
//! answers a request for an account that is not enabled on that service the way every service
//! already answers an account it does not know.
//!
//! The account is read from the host (`{account}.{service}.{domain}`) or the first path
//! segment, the same two forms every service resolves. A request that names no configured
//! account is passed on untouched: the service rejects it as it always has.

use crate::config::{Config, Service};
use axum::{
    Router,
    extract::{Request, State},
    http::{HeaderValue, StatusCode},
    middleware::{self, Next},
    response::Response,
};
use azuifer_core::faults::{FaultSpec, error_response};
use azuifer_core::{address, domain::AccountName};
use std::sync::Arc;

/// What `service` answers when it does not know the account: the same status, code and text,
/// so a client cannot tell an account that is not enabled here from one that does not exist.
fn unknown_account(service: Service) -> FaultSpec {
    let (code, message) = match service {
        Service::Dfs => (
            "AuthorizationFailure",
            "This request is not authorized to perform this operation.",
        ),
        Service::Table | Service::Blob => (
            "AuthenticationFailed",
            "Server failed to authenticate the request. Make sure the value of Authorization header is formed correctly including the signature.",
        ),
        Service::Queue | Service::File => (
            "AuthenticationFailed",
            "Server failed to authenticate the request. Make sure the value of the Authorization header is formed correctly including the signature.",
        ),
    };
    FaultSpec::new(StatusCode::FORBIDDEN, code, message)
}

#[derive(Clone)]
struct Guard {
    config: Arc<Config>,
    service: Service,
    version: HeaderValue,
}

/// Wraps `router` when any account is limited to some services; otherwise returns it as is,
/// so a configuration without limits pays nothing.
pub(crate) fn attach(config: &Arc<Config>, router: Router, service: Service) -> Router {
    if config.account_services.is_empty() {
        return router;
    }
    let Ok(version) = HeaderValue::from_str(config.api_version.as_str()) else {
        return router;
    };
    let guard = Guard {
        config: config.clone(),
        service,
        version,
    };
    router.layer(middleware::from_fn_with_state(guard, check))
}

async fn check(State(guard): State<Guard>, request: Request, next: Next) -> Response {
    let (parts, body) = request.into_parts();
    let named = named_account(&guard.config, guard.service, &parts);
    if named.is_some_and(|account| !guard.config.serves(guard.service, &account)) {
        let client_request_id = parts
            .headers
            .get("x-ms-client-request-id")
            .filter(|value| value.as_bytes().len() <= 1024);
        azuifer_core::observability::record(
            azuifer_core::observability::AccountServiceDisabledEvent {
                service: guard.service.name(),
            },
        );
        let fault = unknown_account(guard.service);
        return error_response(
            guard.service,
            parts.method == axum::http::Method::HEAD,
            client_request_id,
            (&guard.version, std::time::SystemTime::now()),
            &fault,
        );
    }
    next.run(Request::from_parts(parts, body)).await
}

/// The configured account a request addresses, if it addresses one.
fn named_account(
    config: &Config,
    service: Service,
    parts: &axum::http::request::Parts,
) -> Option<AccountName> {
    let path = parts.uri.path();
    // The test clock lives on the Blob listener, not in any account.
    if path.starts_with("/_azuifer/") {
        return None;
    }
    let host = address::request_host(parts);
    // A static website host names the account but is served to the public; its path begins
    // with a container, not an account.
    if !config.disable_product_style_url && address::host_label("web", host).is_some() {
        return None;
    }
    let candidate = address::account_of_or_secondary_with_host(
        service.name(),
        parts,
        !config.disable_product_style_url,
    )?;
    config
        .accounts
        .contains_key(&candidate)
        .then_some(candidate)
}
