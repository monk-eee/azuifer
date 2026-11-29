//! CORS for the Queue service: the rules stored by Set Queue Service Properties, matched
//! by the evaluation every service shares (ADR-0048). Queue keeps its own rule record, so
//! it only supplies the `Rule` view and the error shapes.

use super::{
    error::{QueueError, Result},
    model::CorsRule,
    protocol::Preflight,
};
use crate::cors::{self, Rule};
use axum::{
    http::{HeaderMap, StatusCode},
    response::Response,
};

impl Rule for CorsRule {
    fn allowed_origins(&self) -> &str {
        &self.allowed_origins
    }
    fn allowed_methods(&self) -> &str {
        &self.allowed_methods
    }
    fn allowed_headers(&self) -> &str {
        &self.allowed_headers
    }
    fn exposed_headers(&self) -> &str {
        &self.exposed_headers
    }
    fn max_age_seconds(&self) -> u32 {
        self.max_age
    }
}

/// Answers an OPTIONS preflight from the stored rules, or fails like Azure does.
pub(super) fn preflight(rules: &[CorsRule], request: &Preflight) -> Result<Response> {
    let headers = request.headers.as_deref();
    let rule = cors::find(rules, &request.origin, &request.method, headers)
        .ok_or(QueueError::CorsPreflightFailure)?;
    let mut response = Response::new(axum::body::Body::empty());
    *response.status_mut() = StatusCode::OK;
    response.headers_mut().extend(cors::preflight(
        rule,
        &request.origin,
        &request.method,
        headers,
    ));
    Ok(response)
}

/// Adds the CORS response headers of the first rule matching a normal request.
pub(super) fn decorate(
    rules: &[CorsRule],
    request: &HeaderMap,
    method: &str,
    response: &mut Response,
) {
    cors::decorate(rules, request, method, response.headers_mut());
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn rule(origins: &str, methods: &str, headers: &str) -> CorsRule {
        CorsRule {
            allowed_origins: origins.into(),
            allowed_methods: methods.into(),
            max_age: 60,
            exposed_headers: "x-ms-*".into(),
            allowed_headers: headers.into(),
        }
    }

    fn request(origin: &str, method: &str, headers: &[&str]) -> Preflight {
        Preflight {
            origin: origin.into(),
            method: method.into(),
            headers: (!headers.is_empty()).then(|| headers.join(",")),
        }
    }

    #[test]
    fn preflight_matches_origin_method_and_header_patterns() {
        let rules = [rule(
            "http://a.example",
            "GET,PUT",
            "x-ms-meta-*,content-type",
        )];
        let ok = preflight(
            &rules,
            &request(
                "http://a.example",
                "put",
                &["X-MS-META-foo", "Content-Type"],
            ),
        )
        .unwrap();
        assert_eq!(ok.status(), 200);
        assert_eq!(
            ok.headers()["access-control-allow-origin"],
            "http://a.example"
        );
        assert_eq!(ok.headers()["access-control-max-age"], "60");
        assert_eq!(ok.headers()["access-control-allow-credentials"], "true");
        for bad in [
            request("http://b.example", "GET", &[]),
            // Origins match exactly, case included.
            request("HTTP://A.example", "GET", &[]),
            request("http://a.example", "DELETE", &[]),
            request("http://a.example", "GET", &["authorization"]),
        ] {
            assert_eq!(
                preflight(&rules, &bad).err(),
                Some(QueueError::CorsPreflightFailure)
            );
        }
        assert_eq!(
            preflight(&[], &request("http://a.example", "GET", &[])).err(),
            Some(QueueError::CorsPreflightFailure)
        );
    }

    #[test]
    fn wildcard_origin_answers_star_without_credentials() {
        let rules = [rule("*", "GET", "")];
        let mut headers = HeaderMap::new();
        headers.insert("origin", HeaderValue::from_static("http://any.example"));
        let mut response = Response::new(axum::body::Body::empty());
        response
            .headers_mut()
            .insert("x-ms-request-id", HeaderValue::from_static("id"));
        decorate(&rules, &headers, "GET", &mut response);
        assert_eq!(response.headers()["access-control-allow-origin"], "*");
        assert_eq!(
            response.headers()["access-control-expose-headers"],
            "x-ms-request-id"
        );
        assert!(
            !response
                .headers()
                .contains_key("access-control-allow-credentials")
        );
        let mut untouched = Response::new(axum::body::Body::empty());
        decorate(&rules, &headers, "DELETE", &mut untouched);
        assert!(untouched.headers().is_empty());
    }
}
