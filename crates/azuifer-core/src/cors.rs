//! CORS evaluation at the HTTP edge, shared by all five services (ADR-0019, ADR-0048).
//! Rules come from the account's stored service properties; a request without an
//! `Origin` header is untouched.

use crate::service_props::CorsRule;
use axum::{
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode},
    response::Response,
};

/// A stored CORS rule. Each service keeps its rules in its own record, so the matcher
/// reads them through this instead of fixing one layout.
pub trait Rule {
    fn allowed_origins(&self) -> &str;
    fn allowed_methods(&self) -> &str;
    fn allowed_headers(&self) -> &str;
    fn exposed_headers(&self) -> &str;
    fn max_age_seconds(&self) -> u32;
}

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
        self.max_age_seconds
    }
}

/// Marks a response, in its extensions, whose CORS headers come from a rule that admits every website.
#[derive(Clone, Copy)]
pub struct AnySite;

/// Whether an allowed origin leaves the host open: `*`, `http://*`, `https://*`, also with a port.
fn admits_any_site(allowed: &str) -> bool {
    allowed.split_once('*').is_some_and(|(scheme, port)| {
        ["http://", "https://"]
            .iter()
            .any(|full| full.starts_with(scheme))
            && (port.is_empty()
                || port
                    .strip_prefix(':')
                    .is_some_and(|digits| digits.bytes().all(|b| b.is_ascii_digit())))
    })
}

fn mark(rule: &impl Rule, response: &mut Response) {
    if listed(rule.allowed_origins()).any(admits_any_site) {
        response.extensions_mut().insert(AnySite);
    }
}

/// A required preflight header that the request lacks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Missing {
    Origin,
    RequestMethod,
}

impl Missing {
    /// The header's name as Azure's error detail spells it.
    pub fn name(self) -> &'static str {
        match self {
            Self::Origin => "Origin",
            Self::RequestMethod => "Access-Control-Request-Method",
        }
    }
}

/// What a browser's `OPTIONS` preflight asks.
pub struct Preflight<'a> {
    pub origin: &'a str,
    pub method: &'a str,
    pub headers: Option<&'a str>,
}

impl<'a> Preflight<'a> {
    /// `Origin` and `Access-Control-Request-Method` are required, and a request that
    /// lacks either is malformed rather than refused.
    pub fn parse(headers: &'a HeaderMap) -> Result<Self, Missing> {
        let text = |name: &str| headers.get(name).and_then(|value| value.to_str().ok());
        Ok(Self {
            origin: text("origin").ok_or(Missing::Origin)?,
            method: text("access-control-request-method").ok_or(Missing::RequestMethod)?,
            headers: text("access-control-request-headers"),
        })
    }

    pub fn response<R: Rule>(&self, rules: &[R]) -> Option<Response> {
        let rule = find(rules, self.origin, self.method, self.headers)?;
        let mut response = crate::wire::empty(StatusCode::OK);
        response
            .headers_mut()
            .extend(preflight(rule, self.origin, self.method, self.headers));
        mark(rule, &mut response);
        Some(response)
    }
}

fn listed(text: &str) -> impl Iterator<Item = &str> {
    text.split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
}

/// An exact (case-insensitive) match, `*`, or a `prefix*` pattern.
fn pattern_matches(pattern: &str, name: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => name
            .get(..prefix.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(prefix)),
        None => pattern.eq_ignore_ascii_case(name),
    }
}

/// Whether an allowed origin admits `origin`: `*`, an exact case-sensitive match, or a
/// pattern with one `*` standing for a subdomain, such as `http://*.contoso.com`.
fn origin_matches(allowed: &str, origin: &str) -> bool {
    if allowed == "*" || allowed == origin {
        return true;
    }
    allowed.split_once('*').is_some_and(|(prefix, suffix)| {
        origin.len() > prefix.len() + suffix.len()
            && origin.starts_with(prefix)
            && origin.ends_with(suffix)
    })
}

/// The rule that serves `origin` using `method` with the requested headers.
///
/// As Learn describes it, the first rule whose origin and method match is the one: if it
/// does not allow every requested header the request fails, and later rules are not tried.
pub fn find<'a, R: Rule>(
    rules: &'a [R],
    origin: &str,
    method: &str,
    requested_headers: Option<&str>,
) -> Option<&'a R> {
    let rule = rules.iter().find(|rule| {
        listed(rule.allowed_origins()).any(|allowed| origin_matches(allowed, origin))
            && listed(rule.allowed_methods()).any(|allowed| allowed.eq_ignore_ascii_case(method))
    })?;
    let permitted = requested_headers.is_none_or(|requested| {
        listed(requested).all(|name| {
            listed(rule.allowed_headers()).any(|pattern| pattern_matches(pattern, name))
        })
    });
    permitted.then_some(rule)
}

fn allow_origin(rule: &impl Rule, origin: &str) -> (&'static str, String, bool) {
    let wildcard = listed(rule.allowed_origins()).any(|allowed| allowed == "*");
    (
        "access-control-allow-origin",
        if wildcard {
            "*".into()
        } else {
            origin.to_owned()
        },
        !wildcard,
    )
}

fn insert(headers: &mut HeaderMap, name: &'static str, value: &str) {
    if let Ok(value) = HeaderValue::from_str(value) {
        headers.insert(HeaderName::from_static(name), value);
    }
}

/// Adds the headers for a non-preflight request that a rule allows.
fn apply(rule: &impl Rule, origin: &str, headers: &mut HeaderMap) {
    let (name, value, specific) = allow_origin(rule, origin);
    insert(headers, name, &value);
    if specific {
        insert(headers, "access-control-allow-credentials", "true");
        headers.append("vary", HeaderValue::from_static("Origin"));
    }
    let exposed: Vec<String> = headers
        .keys()
        .map(|name| name.as_str().to_owned())
        .filter(|name| {
            !name.starts_with("access-control-")
                && listed(rule.exposed_headers()).any(|pattern| pattern_matches(pattern, name))
        })
        .collect();
    if !exposed.is_empty() {
        insert(headers, "access-control-expose-headers", &exposed.join(","));
    }
}

/// The headers of a successful preflight response.
fn preflight(rule: &impl Rule, origin: &str, method: &str, requested: Option<&str>) -> HeaderMap {
    let mut headers = HeaderMap::new();
    let (name, value, specific) = allow_origin(rule, origin);
    insert(&mut headers, name, &value);
    insert(&mut headers, "access-control-allow-methods", method);
    if let Some(requested) = requested {
        insert(&mut headers, "access-control-allow-headers", requested);
    }
    insert(
        &mut headers,
        "access-control-max-age",
        &rule.max_age_seconds().to_string(),
    );
    if specific {
        insert(&mut headers, "access-control-allow-credentials", "true");
        headers.append("vary", HeaderValue::from_static("Origin"));
    }
    headers
}

/// Why a preflight was not answered with `200`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    /// A required header is missing: `400`.
    Malformed(Missing),
    /// CORS is off or no rule matches: `403`.
    NoRule,
}

/// Evaluates a preflight against `rules` and returns the `200` answer.
pub fn respond<R: Rule>(headers: &HeaderMap, rules: &[R]) -> Result<Response, Refusal> {
    Preflight::parse(headers)
        .map_err(Refusal::Malformed)?
        .response(rules)
        .ok_or(Refusal::NoRule)
}

/// Adds the headers a rule allows to the response of an actual request. A request without
/// `Origin`, or that no rule's origin and method admit, is left as it is.
pub fn decorate<R: Rule>(rules: &[R], request: &HeaderMap, method: &str, response: &mut Response) {
    let Some(origin) = request.get("origin").and_then(|value| value.to_str().ok()) else {
        return;
    };
    if let Some(rule) = find(rules, origin, method, None) {
        apply(rule, origin, response.headers_mut());
        mark(rule, response);
    }
}

/// The account a request names, for the services whose rules are looked up by account:
/// the host label of a host-style request, else the first path segment.
pub fn account_of(
    service: &str,
    parts: &axum::http::request::Parts,
) -> Option<crate::domain::AccountName> {
    let (path, _) = crate::address::resolve(service, parts);
    crate::domain::AccountName::parse(path.strip_prefix('/')?.split('/').next()?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(origins: &str, methods: &str, allowed: &str, exposed: &str) -> CorsRule {
        CorsRule {
            allowed_origins: origins.into(),
            allowed_methods: methods.into(),
            allowed_headers: allowed.into(),
            exposed_headers: exposed.into(),
            max_age_seconds: 60,
        }
    }

    #[test]
    fn rules_match_origin_method_and_requested_headers() {
        let rules = [rule(
            "https://a.test",
            "GET,PUT",
            "x-ms-meta-*,content-type",
            "x-ms-*",
        )];
        assert!(find(&rules, "https://a.test", "GET", None).is_some());
        assert!(find(&rules, "https://b.test", "GET", None).is_none());
        assert!(find(&rules, "https://a.test", "DELETE", None).is_none());
        assert!(
            find(
                &rules,
                "https://a.test",
                "PUT",
                Some("Content-Type, x-ms-meta-owner")
            )
            .is_some()
        );
        assert!(find(&rules, "https://a.test", "PUT", Some("authorization")).is_none());
        assert!(find(&[rule("*", "GET", "", "")], "https://any.test", "get", None).is_some());
    }

    #[test]
    fn responses_echo_the_origin_unless_the_rule_is_a_wildcard() {
        let specific = rule("https://a.test", "GET", "", "x-ms-meta-*,etag");
        let mut headers = HeaderMap::new();
        headers.insert("etag", HeaderValue::from_static("\"1\""));
        headers.insert("x-ms-meta-a", HeaderValue::from_static("1"));
        headers.insert("x-ms-request-id", HeaderValue::from_static("id"));
        apply(&specific, "https://a.test", &mut headers);
        assert_eq!(headers["access-control-allow-origin"], "https://a.test");
        assert_eq!(headers["access-control-allow-credentials"], "true");
        assert_eq!(headers["vary"], "Origin");
        let exposed = headers["access-control-expose-headers"].to_str().unwrap();
        assert!(
            exposed.contains("etag")
                && exposed.contains("x-ms-meta-a")
                && !exposed.contains("request-id")
        );
        let wildcard = preflight(
            &rule("*", "GET", "*", ""),
            "https://z.test",
            "GET",
            Some("x-any"),
        );
        assert_eq!(wildcard["access-control-allow-origin"], "*");
        assert_eq!(wildcard["access-control-allow-headers"], "x-any");
        assert_eq!(wildcard["access-control-max-age"], "60");
        assert!(!wildcard.contains_key("access-control-allow-credentials"));
    }

    #[test]
    fn a_preflight_needs_an_origin_and_a_method_and_is_otherwise_refused_or_granted() {
        let rules = [rule("https://a.test", "GET", "x-ms-*", "")];
        let ask = |pairs: &[(&'static str, &'static str)]| {
            let mut headers = HeaderMap::new();
            for (name, value) in pairs {
                headers.insert(*name, HeaderValue::from_static(value));
            }
            respond(&headers, &rules).map(|response| response.headers().clone())
        };
        let origin = ("origin", "https://a.test");
        let method = ("access-control-request-method", "GET");
        assert_eq!(
            ask(&[method]).err(),
            Some(Refusal::Malformed(Missing::Origin))
        );
        assert_eq!(
            ask(&[origin]).err(),
            Some(Refusal::Malformed(Missing::RequestMethod))
        );
        assert_eq!(
            ask(&[("origin", "https://b.test"), method]).err(),
            Some(Refusal::NoRule)
        );
        let granted = ask(&[origin, method]).unwrap();
        assert_eq!(granted["access-control-allow-origin"], "https://a.test");
        assert!(!granted.contains_key("access-control-allow-headers"));
        assert_eq!(
            Missing::RequestMethod.name(),
            "Access-Control-Request-Method"
        );
    }

    #[test]
    fn an_actual_request_without_an_origin_or_a_matching_rule_is_untouched() {
        let rules = [rule("https://a.test", "GET", "", "*")];
        let mut request = HeaderMap::new();
        let mut response = crate::wire::empty(StatusCode::OK);
        let etag = HeaderValue::from_static("\"1\"");
        response.headers_mut().insert("etag", etag);
        decorate(&rules, &request, "GET", &mut response);
        request.insert("origin", HeaderValue::from_static("https://a.test"));
        decorate(&rules, &request, "DELETE", &mut response);
        assert_eq!(response.headers().len(), 1);
        decorate(&rules, &request, "GET", &mut response);
        let headers = response.headers();
        assert_eq!(headers["access-control-allow-origin"], "https://a.test");
        assert!(
            headers["access-control-expose-headers"]
                .to_str()
                .unwrap()
                .contains("etag")
        );
    }

    #[test]
    fn the_first_rule_matching_origin_and_method_decides_as_learn_describes() {
        // The three rules and three requests of Learn's CORS rule-evaluation example.
        let rules = [
            rule(
                "http://www.contoso.com",
                "PUT,HEAD",
                "x-ms-blob-content-type, x-ms-blob-content-disposition",
                "x-ms-*",
            ),
            rule(
                "*",
                "PUT,GET",
                "x-ms-blob-content-type, x-ms-blob-content-disposition",
                "x-ms-*",
            ),
            rule(
                "http://www.contoso.com",
                "GET",
                "x-ms-client-request-id",
                "x-ms-*",
            ),
        ];
        let contoso = "http://www.contoso.com";
        assert!(find(&rules, contoso, "PUT", Some("x-ms-blob-content-type")).is_some());
        assert!(find(&rules, contoso, "GET", Some("x-ms-blob-content-type")).is_some());
        assert!(
            find(&rules, contoso, "GET", Some("x-ms-client-request-id")).is_none(),
            "the second rule is chosen and refuses the header; the third is not tried"
        );
    }

    #[test]
    fn origins_match_exactly_or_by_a_subdomain_wildcard() {
        let rules = [rule(
            "http://*.contoso.com, http://www.fabrikam.com",
            "GET",
            "",
            "",
        )];
        for allowed in ["http://a.contoso.com", "http://www.fabrikam.com"] {
            assert!(find(&rules, allowed, "GET", None).is_some(), "{allowed}");
        }
        for refused in [
            "http://contoso.com",
            "http://.contoso.com",
            "https://a.contoso.com",
            "http://a.contoso.com.evil.test",
            "http://WWW.fabrikam.com",
            "http://blog.fabrikam.com",
        ] {
            assert!(find(&rules, refused, "GET", None).is_none(), "{refused}");
        }
    }

    #[test]
    fn an_answer_is_marked_when_its_rule_admits_every_website() {
        for (origins, marked) in [
            ("*", true),
            ("http*", true),
            ("https://*", true),
            ("https://*:8443", true),
            ("https://a.test, https://*", true),
            ("https://a.test", false),
            ("https://*.test", false),
            ("https://a*", false),
        ] {
            let origin = if origins.contains("8443") {
                "https://a.test:8443"
            } else {
                "https://a.test"
            };
            let mut request = HeaderMap::new();
            request.insert("origin", HeaderValue::from_static(origin));
            let rules = [rule(origins, "GET", "", "")];
            let mut actual = crate::wire::empty(StatusCode::OK);
            decorate(&rules, &request, "GET", &mut actual);
            let method = HeaderValue::from_static("GET");
            request.insert("access-control-request-method", method);
            for response in [actual, respond(&request, &rules).unwrap()] {
                let headers = response.headers();
                assert!(headers.contains_key("access-control-allow-origin"));
                let found = response.extensions().get::<AnySite>().is_some();
                assert_eq!(found, marked, "{origins}");
            }
        }
    }
}
