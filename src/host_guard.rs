//! Which `Host`, and on the admin listener which `Origin`, a request may carry (ADR-0087).
//!
//! This is not authentication: a local program can send whatever it likes.
//!
//! The admin rule is the one `azuniverse-runtime` plans to share between products; when it is
//! published, [`AdminAccess`] can be replaced by it.

use crate::{
    config::{Config, Service},
    error::{Result, ensure},
};
use axum::{
    Router,
    extract::{Request, State},
    http::{
        HeaderMap, HeaderValue, Method, StatusCode, Uri,
        header::{ACCESS_CONTROL_ALLOW_ORIGIN, HOST, ORIGIN},
    },
    middleware::{self, Next},
    response::{IntoResponse as _, Response},
};
use azuifer_core::faults::{FaultSpec, error_response};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{Arc, Once},
};

/// Names under which nobody can publish an address in the public DNS.
const PRIVATE_SUFFIXES: [&str; 5] = [".localhost", ".internal", ".local", ".test", ".invalid"];
/// What the storage listeners accept besides: home networks (RFC 8375), and Azure's own storage
/// domain, where only Azure can publish.
const DATA_SUFFIXES: [&str; 2] = [".home.arpa", ".core.windows.net"];

const ADMIN_HOST: &str = "This admin API does not answer to the name in the Host header. Use localhost, 127.0.0.1 or [::1], or start Azuifer with --allow-admin-host NAME if you trust the name.";
const ADMIN_ORIGIN: &str = "This admin API refuses requests from other websites.";
const DATA_HOST: &str = "Azuifer does not answer to the name in the Host header. To use a name you trust, start Azuifer with --allow-host NAME.";

/// Names given by the user. An entry is an exact name or, for data, `*.domain`.
#[derive(Clone, Default)]
pub(crate) struct Names(Vec<String>);

impl Names {
    pub(crate) fn parse(flag: &str, entries: &[String], wildcards: bool) -> Result<Self> {
        let mut names = Vec::new();
        for entry in entries.iter().map(|entry| entry.trim()) {
            if entry.is_empty() {
                continue;
            }
            let name = match entry.strip_prefix("*.") {
                Some(domain) if wildcards => domain,
                _ => entry,
            };
            ensure!(
                is_name(name),
                "{flag} `{entry}` is not a host name: leave out the scheme, port and path{}",
                if wildcards { "" } else { ", and wildcards" }
            );
            names.push(entry.trim_start_matches('*').to_ascii_lowercase());
        }
        Ok(Self(names))
    }

    /// `name` must be in lower case.
    fn contain(&self, name: &str) -> bool {
        self.0
            .iter()
            .any(|entry| name == entry || (entry.starts_with('.') && name.ends_with(entry)))
    }
}

fn is_name(name: &str) -> bool {
    name.len() <= 253
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
}

/// The one name and port the client addressed. HTTP/2 and absolute-form requests carry them in the
/// URI; a `Host` header must then agree.
fn target<'a>(uri: &'a Uri, headers: &'a HeaderMap) -> Option<(&'a str, u16)> {
    let mut hosts = headers.get_all(HOST).iter();
    let header = match hosts.next() {
        Some(value) => Some(split_authority(value.to_str().ok()?)?),
        None => None,
    };
    if hosts.next().is_some() {
        return None;
    }
    let Some(authority) = uri.authority() else {
        return header;
    };
    let addressed = split_authority(authority.as_str())?;
    header
        .is_none_or(|(name, port)| name.eq_ignore_ascii_case(addressed.0) && port == addressed.1)
        .then_some(addressed)
}

/// Splits `name[:port]`. The name keeps any user info, so it matches nothing.
fn split_authority(value: &str) -> Option<(&str, u16)> {
    let end = if value.starts_with('[') {
        value.find(']')? + 1
    } else {
        value.find(':').unwrap_or(value.len())
    };
    let (name, rest) = value.split_at_checked(end)?;
    if rest.is_empty() {
        return Some((name, 80));
    }
    let digits = rest.strip_prefix(':')?;
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port = digits.parse().ok().filter(|port| *port != 0)?;
    Some((name, port))
}

fn ipv6(name: &str) -> Option<Ipv6Addr> {
    name.strip_prefix('[')?.strip_suffix(']')?.parse().ok()
}

/// Whether `name`, in lower case, is an IP address, has no dots (a container or Compose service) or
/// is private. No website can have such a name.
fn is_private(name: &str) -> bool {
    ipv6(name).is_some()
        || is_name(name)
            && (!name.contains('.')
                || name.parse::<Ipv4Addr>().is_ok()
                || PRIVATE_SUFFIXES.iter().any(|suffix| name.ends_with(suffix)))
}

/// Guards the admin routes, wherever they are served.
#[derive(Clone)]
pub(crate) struct AdminAccess {
    names: Arc<Names>,
    private_names: bool,
}

impl AdminAccess {
    /// A `listener` that is not on loopback is there for other containers or machines, so it also
    /// answers to private names.
    pub(crate) fn new(names: &Names, listener: IpAddr) -> Self {
        Self {
            names: Arc::new(names.clone()),
            private_names: !listener.to_canonical().is_loopback(),
        }
    }

    /// Checks every request, including those for unknown paths, before it is routed.
    pub(crate) fn protect(self, router: Router) -> Router {
        router.layer(middleware::from_fn_with_state(
            self,
            |State(access): State<Self>, request: Request, next: Next| async move {
                match access.refusal(request.uri(), request.headers()) {
                    Some(text) => admin_refusal(text),
                    None => next.run(request).await,
                }
            },
        ))
    }

    fn refusal(&self, uri: &Uri, headers: &HeaderMap) -> Option<&'static str> {
        let mut origins = headers.get_all(ORIGIN).iter();
        let origin = origins.next();
        // Container probes address a service name or a pod address, and the answer is one word.
        if origin.is_none() && matches!(uri.path(), "/healthz" | "/readyz") {
            return None;
        }
        let Some((name, port)) = target(uri, headers) else {
            return Some(ADMIN_HOST);
        };
        let loopback = name.eq_ignore_ascii_case("localhost")
            || name.parse::<Ipv4Addr>().is_ok_and(|ip| ip.is_loopback())
            || ipv6(name).is_some_and(|ip| ip.is_loopback());
        let lower = name.to_ascii_lowercase();
        if !(loopback || self.private_names && is_private(&lower) || self.names.contain(&lower)) {
            return Some(ADMIN_HOST);
        }
        let origin = origin?;
        let same = origins.next().is_none()
            && origin
                .to_str()
                .ok()
                .and_then(|value| value.strip_prefix("http://"))
                .and_then(split_authority)
                .is_some_and(|(n, p)| n.eq_ignore_ascii_case(name) && p == port);
        (!same).then_some(ADMIN_ORIGIN)
    }
}

fn admin_refusal(text: &str) -> Response {
    let body = serde_json::json!({ "error": "forbidden", "error_description": text });
    (StatusCode::FORBIDDEN, axum::Json(body)).into_response()
}

/// Whether a storage listener answers to `name`: a private or Azure name, or one the user added.
/// `Origin` is left to the storage CORS rules, as in Azure.
fn is_data_host(name: &str, names: &Names) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
    is_private(&name)
        || is_name(&name)
            && (DATA_SUFFIXES.iter().any(|suffix| name.ends_with(suffix)) || names.contain(&name))
}

struct DataGuard {
    names: Names,
    admin: AdminAccess,
    service: Service,
    version: HeaderValue,
    public_key: bool,
}

/// Guards one storage listener, and deals with bodies that were not read when the answer is known
/// (`wire::drain_unread_body`). The test clock, which also answers on the Blob listener, keeps the
/// admin rule there.
pub(crate) fn attach(
    router: Router,
    service: Service,
    version: HeaderValue,
    config: &Config,
    admin: &AdminAccess,
) -> Router {
    let guard = Arc::new(DataGuard {
        names: config.data_hosts.clone(),
        admin: admin.clone(),
        service,
        version,
        public_key: config.public_dev_key,
    });
    // One layer for both, because axum copies every inner layer for each layer of each request.
    router.layer(middleware::from_fn_with_state(
        guard,
        |State(guard): State<Arc<DataGuard>>, request: Request, next: Next| {
            azuifer_core::wire::drain_unread_body(request, move |request| {
                check(guard, request, next)
            })
        },
    ))
}

async fn check(guard: Arc<DataGuard>, request: Request, next: Next) -> Response {
    let (uri, headers) = (request.uri(), request.headers());
    if uri.path().starts_with("/_azuifer/") {
        if let Some(text) = guard.admin.refusal(uri, headers) {
            return admin_refusal(text);
        }
    } else if !target(uri, headers).is_some_and(|(name, _)| is_data_host(name, &guard.names)) {
        // What Azure answers when the storage firewall refuses a request.
        let fault = FaultSpec::new(StatusCode::FORBIDDEN, "AuthorizationFailure", DATA_HOST);
        return error_response(
            guard.service,
            request.method() == Method::HEAD,
            headers
                .get("x-ms-client-request-id")
                .filter(|value| value.as_bytes().len() <= 1024),
            (&guard.version, std::time::SystemTime::now()),
            &fault,
        );
    }
    let response = next.run(request).await;
    // A CORS rule can come from a client or an earlier run; what it answers shows it either way.
    if guard.public_key
        && response
            .headers()
            .get(ACCESS_CONTROL_ALLOW_ORIGIN)
            .is_some_and(|origin| origin == "*")
    {
        static WARNED: Once = Once::new();
        WARNED.call_once(|| {
            azuifer_core::observability::record(
                azuifer_core::observability::DevKeyAnyOriginEvent {
                    service: guard.service.name(),
                },
            );
        });
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(entries: &[&str], wildcards: bool) -> Result<Names> {
        let entries: Vec<_> = entries.iter().map(|entry| (*entry).to_owned()).collect();
        Names::parse("--flag", &entries, wildcards)
    }

    fn headers(values: &[(&'static str, &str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in values {
            headers.append(*name, HeaderValue::from_str(value).unwrap());
        }
        headers
    }

    #[test]
    fn a_data_listener_answers_to_local_private_and_azure_names_only() {
        let extra = names(&["storage.example.com", "*.example.org", ""], true).unwrap();
        for (host, accepted) in [
            ("127.0.0.1", true),
            ("192.168.1.20", true),
            ("[fd00::1]", true),
            ("localhost", true),
            ("LOCALHOST", true),
            ("azuifer", true),
            ("azuifer_1", true),
            ("account.blob.localhost", true),
            ("host.docker.internal", true),
            ("azuifer.default.svc.cluster.local", true),
            ("azuifer.default.svc.cluster.local.", true),
            ("account.blob.core.windows.net", true),
            ("Storage.Example.com", true),
            ("account.blob.example.org", true),
            ("example.org", false),
            ("other.example.com", false),
            ("x.storage.example.com", false),
            ("azuifer.test", true),
            ("devstoreaccount1.example.com", false),
            ("account.blob.core.windows.net.example.com", false),
            ("core.windows.net", false),
            ("notcore.windows.net", false),
            ("localhost.example.com", false),
            ("127.0.0.1.example.com", false),
            ("user@127.0.0.1", false),
            ("[::1", false),
            ("", false),
            (".", false),
            ("a..localhost", false),
        ] {
            assert_eq!(is_data_host(host, &extra), accepted, "{host}");
        }
    }

    #[test]
    fn a_request_must_name_exactly_one_host() {
        let own = ("host", "127.0.0.1:10000");
        let path = Uri::from_static("/account");
        let absolute = Uri::from_static("http://127.0.0.1:10000/account");
        for (uri, values, named) in [
            (&path, vec![own], true),
            (&path, vec![("host", "127.0.0.1")], true),
            (&path, vec![], false),
            (&path, vec![own, own], false),
            (&path, vec![("host", "127.0.0.1:")], false),
            (&path, vec![("host", "127.0.0.1:0")], false),
            (&path, vec![("host", "127.0.0.1:99999")], false),
            (&path, vec![("host", "[::1]x")], false),
            (&absolute, vec![], true),
            (&absolute, vec![own], true),
            (&absolute, vec![("host", "other.example:10000")], false),
        ] {
            let headers = headers(&values);
            assert_eq!(target(uri, &headers).is_some(), named, "{uri} {values:?}");
        }
    }

    #[test]
    fn the_admin_listener_needs_a_loopback_or_added_name_and_its_own_origin() {
        let extra = names(&["storage.example.com"], false).unwrap();
        let access = AdminAccess::new(&extra, Ipv4Addr::LOCALHOST.into());
        let refusal = |path: &'static str, values: &[(&'static str, &str)]| {
            access.refusal(&Uri::from_static(path), &headers(values))
        };
        for host in [
            "localhost:1",
            "127.0.0.1:1",
            "[::1]:1",
            "Storage.example.com:1",
        ] {
            assert_eq!(refusal("/status", &[("host", host)]), None, "{host}");
            let origin = format!("http://{host}");
            let own = [("host", host), ("origin", origin.as_str())];
            assert_eq!(refusal("/status", &own), None, "{host}");
        }
        for host in [
            "other:1",
            "10.0.0.1:1",
            "0.0.0.0:1",
            "localhost.:1",
            "a.localhost:1",
        ] {
            assert_eq!(
                refusal("/status", &[("host", host)]),
                Some(ADMIN_HOST),
                "{host}"
            );
            assert_eq!(refusal("/readyz", &[("host", host)]), None, "{host}");
        }
        assert_eq!(refusal("/status", &[]), Some(ADMIN_HOST));
        assert_eq!(refusal("/healthz", &[]), None);
        assert_eq!(refusal("/readyz/", &[]), Some(ADMIN_HOST));
        for origin in [
            "null",
            "",
            "http://localhost:2",
            "https://localhost:1",
            "http://other:1",
        ] {
            for path in ["/status", "/readyz"] {
                let sent = [("host", "localhost:1"), ("origin", origin)];
                assert_eq!(refusal(path, &sent), Some(ADMIN_ORIGIN), "{path} {origin}");
            }
        }
    }

    #[test]
    fn an_admin_listener_on_any_loopback_address_keeps_to_loopback_names() {
        for listener in ["127.0.0.1", "127.0.0.2", "::1", "::ffff:127.0.0.1"] {
            let access = AdminAccess::new(&Names::default(), listener.parse().unwrap());
            for (host, accepted) in [
                ("localhost", true),
                ("azuifer", false),
                ("azuifer.test", false),
            ] {
                let sent = headers(&[("host", host)]);
                let refusal = access.refusal(&Uri::from_static("/status"), &sent);
                assert_eq!(refusal.is_none(), accepted, "{listener} {host}");
            }
        }
    }

    #[test]
    fn an_admin_listener_for_other_machines_also_answers_to_private_names() {
        let access = AdminAccess::new(&Names::default(), Ipv4Addr::UNSPECIFIED.into());
        for (host, accepted) in [
            ("azuifer:10005", true),
            ("192.168.1.20:10005", true),
            ("[fd00::1]:10005", true),
            ("host.docker.internal", true),
            ("localhost", true),
            ("other.example", false),
            ("azuifer.test", true),
            ("azuifer.example.com", false),
            ("account.blob.core.windows.net", false),
        ] {
            let sent = headers(&[("host", host)]);
            let refusal = access.refusal(&Uri::from_static("/status"), &sent);
            assert_eq!(refusal.is_none(), accepted, "{host}");
        }
    }

    #[test]
    fn an_added_name_is_a_plain_host_name() {
        for bad in ["*", "http://a", "a:1", "a/b", "-a", "a b", "*.*.a", "a..b"] {
            assert!(names(&[bad], true).is_err(), "{bad}");
        }
        assert!(names(&["*.a"], false).is_err());
    }
}
